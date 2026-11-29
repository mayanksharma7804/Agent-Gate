"""`agentgate report`: a Markdown summary of the audit log, for people without a SIEM."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

NOTABLE = (
    "tool_call",
    "tool_result",
    "tool_manifest",
    "server_instructions",
    "prompt_manifest",
    "prompt_result",
    "posture",
    "internal_error",
)


def load_events(path: Path, since_hours: float | None = None) -> list[dict[str, Any]]:
    cutoff = (datetime.now(UTC) - timedelta(hours=since_hours)) if since_hours else None
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if cutoff is not None:
            try:
                if datetime.fromisoformat(e["ts"].replace("Z", "+00:00")) < cutoff:
                    continue
            except (KeyError, ValueError):
                continue
        events.append(e)
    return events


def render(events: list[dict[str, Any]], title: str = "AgentGate report") -> str:
    by_server: dict[str, Counter[str]] = defaultdict(Counter)
    findings: Counter[tuple[str, str]] = Counter()
    sessions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        if e.get("event") not in NOTABLE:
            continue
        by_server[e.get("server", "?")][e.get("decision", "?")] += 1
        for f in e.get("findings") or []:
            if f.get("severity") not in ("info", "low"):
                findings[(f.get("id", "?"), f.get("owasp") or "-")] += 1
        if e.get("decision") in ("deny", "flag"):
            sessions[e.get("session", "?")].append(e)

    ts = [e["ts"] for e in events if "ts" in e]
    lines = [f"# {title}", ""]
    if ts:
        lines += [
            f"Events {min(ts)} → {max(ts)} · {len(events)} audit events · "
            f"{len({e.get('session') for e in events})} sessions",
            "",
        ]
    lines += ["## Decisions by server", "", "| Server | allow | flag | deny |", "|---|---|---|---|"]
    for server, c in sorted(by_server.items()):
        lines.append(
            f"| {server} | {c.get('allow', 0)} | {c.get('flag', 0)} | {c.get('deny', 0)} |"
        )
    lines += ["", "## Top findings (medium and above)", ""]
    if findings:
        lines += ["| Finding | OWASP MCP | Count |", "|---|---|---|"]
        lines += [f"| {fid} | {owasp} | {n} |" for (fid, owasp), n in findings.most_common(15)]
    else:
        lines.append("None.")
    lines += ["", "## Blocked or flagged, by session", ""]
    if not sessions:
        lines.append("Nothing was blocked or flagged.")
    for sid, evs in sessions.items():
        lines += [
            f"### Session `{sid}`",
            "",
            "| Time | Server | Event | Tool | Decision | Rule |",
            "|---|---|---|---|---|---|",
        ]
        for e in evs[:50]:
            lines.append(
                f"| {e.get('ts', '')[11:19]} | {e.get('server', '')} | {e.get('event')} | "
                f"{e.get('tool', '')} | {e.get('decision')} | {e.get('rule') or ''} |"
            )
        lines.append("")
    return "\n".join(lines) + "\n"
