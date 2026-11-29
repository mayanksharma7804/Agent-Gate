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
from agentgate.detectors.judge import LLMJudge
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
        pol,
        server,
        store,
        log,
        make_approver(pol.defaults.approvals),
        taint,
        make_classifier(pol),
        LLMJudge.from_policy(pol.judge, home()),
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
    llm = LLMJudge.from_policy(pol.judge, home())

    def make_pipeline(session: str) -> Pipeline:
        log = AuditLog(
            audit_path(),
            session=f"http-{uuid.uuid4().hex[:8]}",
            server=server,
            client=client,
            extra_sinks=[hec] if hec else None,
        )
        return Pipeline(pol, server, store, log, approver, taint, clf, llm)

    gw = HttpGateway(upstream, make_pipeline)
    err.print(f"AgentGate: http://{host}:{port}/  ->  {upstream}  (server={server})")
    try:
        uvicorn.run(gw.app, host=host, port=port, log_level="warning")
    finally:
        store.close()
        taint.close()
        if hec:
            hec.close()


@app.command()
def check(
    server: Annotated[str, typer.Option("--server", "-s", help="Logical server name.")],
    message: Annotated[
        str | None, typer.Option("--input", help="JSON message; default stdin")
    ] = None,
    manifest: Annotated[
        Path | None, typer.Option(help="A tools/list result (JSON) to scan instead of a call")
    ] = None,
    policy: Annotated[Path | None, typer.Option(help="Policy YAML file.")] = None,
) -> None:
    """Test a tool call or a tool manifest against the policy, without running a proxy.

    Exit code 0 = allowed, 1 = denied or needs approval, 2 = bad input. Stateless: no pins,
    no taint history (use the proxy for those).
    """
    import sys

    from agentgate.detectors import args_policy, poisoning, secrets
    from agentgate.findings import Action
    from agentgate.protocol import models as proto

    pol = load_policy(policy)
    out = Console()
    try:
        if manifest is not None:
            doc = json.loads(manifest.read_text(encoding="utf-8"))
            tools = doc.get("tools", doc) if isinstance(doc, dict) else doc
            worst = Action.ALLOW
            for tool in tools:
                fs = poisoning.scan_tool(tool)
                decision, rule = pol.decide(Action.ALLOW, fs)
                worst = Action.strictest(worst, decision)
                mark = {
                    "allow": "[green]ALLOW[/]",
                    "ask": "[yellow]ASK  [/]",
                    "deny": "[red]DENY [/]",
                }[decision.value]
                out.print(f"{mark} {tool.get('name')}" + (f"  ({rule})" if rule else ""))
                for f in fs:
                    out.print(f"       {f.id} {f.severity.value}: {f.evidence[:160]}", markup=False)
            raise typer.Exit(0 if worst is Action.ALLOW else 1)
        msg = proto.parse((message or sys.stdin.read()).strip())
    except (OSError, ValueError, proto.ProtocolError) as e:
        err.print(f"bad input: {e}", markup=False)
        raise typer.Exit(2) from None
    if msg.method != "tools/call":
        err.print("expected a tools/call request")
        raise typer.Exit(2)
    name = str(msg.params.get("name", ""))
    arguments = msg.params.get("arguments") or {}
    findings = args_policy.check(pol, server, name, arguments)
    findings += secrets.scan(proto.iter_string_args(arguments), "outgoing")
    decision, rule = pol.decide(pol.base_action(server, name), findings)
    color = {"allow": "green", "ask": "yellow", "deny": "red"}[decision.value]
    out.print(
        f"[{color}]{decision.value.upper()}[/] {server}/{name}" + (f"  ({rule})" if rule else "")
    )
    for f in findings:
        out.print(f"  {f.id} {f.severity.value}: {f.evidence[:200]}", markup=False)
    raise typer.Exit(0 if decision is Action.ALLOW else 1)


@app.command("pins-export")
def pins_export(
    server: Annotated[str | None, typer.Argument()] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Export approved tool definitions (with SHA-256) as JSON, e.g. to review in git."""
    data = json.dumps(
        {"version": 1, "pins": PinStore(pins_path()).export(server)},
        indent=2,
        ensure_ascii=False,
        sort_keys=True,
    )
    if output:
        output.write_text(data + "\n", encoding="utf-8")
        err.print(f"Wrote {output}")
    else:
        typer.echo(data)


@app.command("pins-import")
def pins_import(path: Path) -> None:
    """Import approved tool definitions. Combined with `defaults.first_seen_tool: deny`, only
    tools in the file are ever shown to the model (an allowlist)."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        n = PinStore(pins_path()).import_pins(doc["pins"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        err.print(f"import failed: {e}", markup=False)
        raise typer.Exit(1) from None
    err.print(f"Imported {n} approved tool definition(s)")


@app.command()
def install(
    client: Annotated[
        str, typer.Option(help="claude-desktop | cursor | windsurf | vscode | claude-code")
    ],
    config: Annotated[Path | None, typer.Option(help="Config file (default: the client's)")] = None,
    do_apply: Annotated[
        bool, typer.Option("--apply", help="Write the change (default: show diff)")
    ] = False,
) -> None:
    """Route every stdio MCP server of a client through `agentgate wrap`.

    Shows the change as a diff; with --apply, writes it and keeps a .bak copy.
    """
    from agentgate.install import apply, client_config_path, diff, plan_install

    try:
        path = config or client_config_path(client)
        old, new, wrapped = plan_install(path, client)
    except (OSError, ValueError) as e:
        err.print(f"install: {e}", markup=False)
        raise typer.Exit(1) from None
    if not wrapped:
        err.print(f"Nothing to do: every stdio server in {path} is already wrapped (or remote).")
        raise typer.Exit(0)
    Console().print(diff(old, new, path.name), markup=False, highlight=False)
    if not do_apply:
        err.print(
            f"Would wrap {len(wrapped)} server(s): {', '.join(wrapped)}. Re-run with --apply."
        )
        raise typer.Exit(0)
    backup = apply(path, new)
    err.print(f"Wrapped {', '.join(wrapped)}. Backup: {backup}. Restart {client} to take effect.")


@app.command()
def report(
    since: Annotated[float | None, typer.Option(help="Only the last N hours")] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write Markdown here")
    ] = None,
) -> None:
    """Summarise the audit log as Markdown: decisions, top findings, blocked actions by session."""
    from agentgate.report import load_events, render

    path = audit_path()
    if not path.exists():
        err.print(f"No audit log at {path}")
        raise typer.Exit(1)
    text = render(load_events(path, since))
    if output:
        output.write_text(text, encoding="utf-8")
        err.print(f"Wrote {output}")
    else:
        typer.echo(text)
