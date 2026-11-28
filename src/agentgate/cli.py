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
from agentgate.detectors.manifest_guard import PinStore
from agentgate.detectors.taint import TaintStore
from agentgate.pipeline import Pipeline
from agentgate.policy import load_policy

app = typer.Typer(
    help="AgentGate: runtime security gateway for MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
# stdout belongs to the MCP protocol in `wrap`; human output goes to stderr.
err = Console(stderr=True)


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
    log = AuditLog(audit or audit_path(), session=session, server=server, client=client)
    store = PinStore(pins_path())
    taint = TaintStore(home() / "taint.db")
    pipe = Pipeline(pol, server, store, log, make_approver(pol.defaults.approvals), taint)
    try:
        code = asyncio.run(run_stdio_proxy(command, pipe))
    finally:
        store.close()
        taint.close()
        log.close()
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
