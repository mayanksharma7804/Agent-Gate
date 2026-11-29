"""Command-line interface: `agentgate wrap | approve | pins | forget | logs | version`."""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from agentgate import __version__
from agentgate.approvals import make_approver
from agentgate.audit import AuditLog
from agentgate.detectors.classifier import HFClassifier
from agentgate.detectors.manifest_guard import PinStore
from agentgate.detectors.taint import TaintStore
from agentgate.pipeline import Pipeline
from agentgate.policy import Policy, load_policy
from agentgate.sinks import HecSink

app = typer.Typer(
    help="AgentGate: runtime security gateway for MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
# stdout belongs to the MCP protocol in `wrap`; human output goes to stderr.
err = Console(stderr=True)


def make_classifier(pol: Policy) -> HFClassifier | None:
    c = pol.classifier
    return HFClassifier(c.model, c.injection_label, revision=c.revision) if c.enabled else None


def home() -> Path:
    return Path(os.environ.get("AGENTGATE_HOME", Path.home() / ".agentgate"))


def pins_path() -> Path:
    return home() / "pins.db"


def audit_path() -> Path:
    return Path(os.environ.get("AGENTGATE_AUDIT", home() / "audit.jsonl"))


@app.command(context_settings={"allow_interspersed_args": False})
def wrap(
    command: Annotated[list[str], typer.Argument(help="Server command, after `--`.")],
    server: Annotated[str, typer.Option("--server", "-s", help="Logical server name.")],
    policy: Annotated[Path | None, typer.Option(help="Policy YAML file.")] = None,
    client: Annotated[str, typer.Option(help="Client name recorded in audit logs.")] = "unknown",
    audit: Annotated[str | None, typer.Option(help="Audit sink: file path or 'stderr'.")] = None,
) -> None:
    """Run an MCP stdio server behind AgentGate.

    Example:
    agentgate wrap --server fs -- npx -y @modelcontextprotocol/server-filesystem ~/projects
    """
    from agentgate.transport.stdio import run_stdio_proxy

    pol = load_policy(policy)
    session = uuid.uuid4().hex[:12]
    hec = HecSink.from_env()
    log = AuditLog(
        audit or audit_path(),
        session=session,
        server=server,
        client=client,
        extra_sinks=[hec] if hec else None,
    )
    store = PinStore(pins_path())
    taint = TaintStore(home() / "taint.db")
    pipe = Pipeline(
        pol, server, store, log, make_approver(pol.defaults.approvals), taint, make_classifier(pol)
    )
    try:
        code = asyncio.run(run_stdio_proxy(command, pipe))
    finally:
        store.close()
        taint.close()
        log.close()
        if hec:
            hec.close()
    raise typer.Exit(code)


@app.command()
def approve(
    server: str,
    tool: Annotated[str | None, typer.Option(help="Approve only this tool.")] = None,
) -> None:
    """Approve pending (new or changed) tool definitions for a server."""
    store = PinStore(pins_path())
    pending = [
        p
        for p in store.all(server)
        if p.status.value == "pending" and (tool is None or p.tool == tool)
    ]
    if not pending:
        err.print(f"No pending tools for [bold]{server}[/]" + (f"/{tool}" if tool else ""))
        raise typer.Exit(1)
    for p in pending:
        err.print(f"\n[bold yellow]{server}/{p.tool}[/] pending definition:")
        err.print_json(json.dumps(p.pending_manifest))
    if not typer.confirm(f"Approve {len(pending)} tool definition(s)?", err=True):
        raise typer.Exit(1)
    done = store.approve(server, tool)
    err.print(f"[green]Approved:[/] {', '.join(done)}")


@app.command()
def pins(server: Annotated[str | None, typer.Argument()] = None) -> None:
    """List pinned tool definitions and their status."""
    store = PinStore(pins_path())
    t = Table("server", "tool", "status", "approved hash", "updated")
    for p in store.all(server):
        style = "green" if p.status.value == "approved" else "yellow"
        t.add_row(
            p.server,
            p.tool,
            f"[{style}]{p.status.value}[/]",
            (p.approved_hash or "-")[:12],
            datetime.fromtimestamp(p.updated_at).strftime("%Y-%m-%d %H:%M"),
        )
    Console().print(t)


@app.command()
def forget(server: str) -> None:
    """Delete all pins for a server (it will be treated as first seen next time)."""
    n = PinStore(pins_path()).forget(server)
    err.print(f"Removed {n} pin(s) for {server}")


@app.command()
def logs(
    tail: Annotated[int, typer.Option("--tail", "-n")] = 20,
    only_findings: Annotated[
        bool, typer.Option("--findings", help="Only events with findings")
    ] = False,
) -> None:
    """Show recent audit events."""
    path = audit_path()
    if not path.exists():
        err.print(f"No audit log at {path}")
        raise typer.Exit(1)
    lines = path.read_text(encoding="utf-8").splitlines()
    events = [json.loads(x) for x in lines if x.strip()]
    if only_findings:
        events = [e for e in events if e.get("findings")]
    t = Table("ts", "server", "event", "tool", "decision", "rule")
    colors = {"deny": "red", "flag": "yellow", "allow": "green", "drop": "red"}
    for e in events[-tail:]:
        d = e.get("decision", "")
        t.add_row(
            e["ts"][11:23],
            e.get("server", ""),
            e["event"],
            e.get("tool", ""),
            f"[{colors.get(d, 'white')}]{d}[/]",
            e.get("rule") or "",
        )
    Console().print(t)


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command("scan-config")
def scan_config(
    paths: Annotated[
        list[Path] | None, typer.Argument(help="Config files (default: known)")
    ] = None,
    sarif: Annotated[Path | None, typer.Option(help="Write SARIF 2.1.0 to this file.")] = None,
) -> None:
    """Statically audit MCP client config files (Claude Desktop, Cursor, VS Code, ...)."""
    from agentgate.config_audit import audit_file, default_config_paths, to_sarif

    files = [p for p in (paths or default_config_paths()) if p.is_file()]
    findings = [f for p in files for f in audit_file(p)]
    t = Table("severity", "rule", "server", "file", "message")
    colors = {"high": "red", "critical": "red", "medium": "yellow"}
    for f in findings:
        sev = f.severity.value
        t.add_row(
            f"[{colors.get(sev, 'white')}]{sev}[/]", f.rule, f.server, Path(f.file).name, f.message
        )
    out = Console()
    out.print(f"Scanned {len(files)} config file(s): " + ", ".join(str(p) for p in files))
    out.print(t)
    if sarif:
        sarif.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
        out.print(f"SARIF written to {sarif}")
    raise typer.Exit(1 if any(f.severity.value in ("high", "critical") for f in findings) else 0)


@app.command()
def serve(
    upstream: Annotated[
        str, typer.Option(help="Upstream MCP endpoint, e.g. http://localhost:8000/mcp")
    ],
    server: Annotated[str, typer.Option("--server", "-s", help="Logical server name.")],
    host: Annotated[str, typer.Option(help="Interface to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port to listen on.")] = 8765,
    policy: Annotated[Path | None, typer.Option(help="Policy YAML file.")] = None,
    client: Annotated[str, typer.Option(help="Client name recorded in audit logs.")] = "unknown",
) -> None:
    """Run a Streamable HTTP MCP server behind AgentGate (reverse proxy).

    Point the client at http://HOST:PORT/ instead of the upstream URL.
    """
    try:
        import uvicorn

        from agentgate.transport.http import HttpGateway
    except ImportError:
        err.print("The HTTP proxy needs extras: pip install 'agentgate-mcp[http]'", markup=False)
        raise typer.Exit(2) from None

    pol = load_policy(policy)
    store = PinStore(pins_path())
    taint = TaintStore(home() / "taint.db")
    approver = make_approver(pol.defaults.approvals)
    hec = HecSink.from_env()
    clf = make_classifier(pol)

    def make_pipeline(session: str) -> Pipeline:
        log = AuditLog(
            audit_path(),
            session=f"http-{uuid.uuid4().hex[:8]}",
            server=server,
            client=client,
            extra_sinks=[hec] if hec else None,
        )
        return Pipeline(pol, server, store, log, approver, taint, clf)

    gw = HttpGateway(upstream, make_pipeline)
    err.print(f"AgentGate: http://{host}:{port}/  ->  {upstream}  (server={server})")
    try:
        uvicorn.run(gw.app, host=host, port=port, log_level="warning")
    finally:
        store.close()
        taint.close()
        if hec:
            hec.close()
