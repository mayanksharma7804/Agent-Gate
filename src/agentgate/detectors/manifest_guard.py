"""D1: manifest guard. Pins every tool definition (SHA-256 of canonical JSON) in SQLite,
blocks changed tools (rug pulls) until re-approved, and flags cross-server tool shadowing."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from agentgate.findings import Action, Finding, Severity

OWASP_POISONING = "MCP03"
# MITRE ATLAS ids verified against mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml
ATLAS_TOOL_DEF = "AML.T0110.000"  # AI Agent Tool Poisoning: Definition and Instructions
ATLAS_SUPPLY_TOOL = "AML.T0010.005"  # Supply Chain Compromise: AI Agent Tool
PIN_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


class PinStatus(StrEnum):
    APPROVED = "approved"
    PENDING = "pending"  # first seen with findings, or changed since approval


def canonical(tool: dict[str, Any]) -> dict[str, Any]:
    return {k: tool[k] for k in PIN_FIELDS if k in tool}


def tool_hash(tool: dict[str, Any]) -> str:
    blob = json.dumps(canonical(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass
class Pin:
    server: str
    tool: str
    status: PinStatus
    approved_hash: str | None
    approved_manifest: dict[str, Any] | None
    pending_hash: str | None
    pending_manifest: dict[str, Any] | None
    first_seen: float
    updated_at: float


class PinStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists()
        # Used from one event-loop thread at a time; calls are synchronous, so no interleaving.
        self.db = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        if new:
            _chmod_private(self.path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS pins (
            server TEXT NOT NULL, tool TEXT NOT NULL, status TEXT NOT NULL,
            approved_hash TEXT, approved_manifest TEXT,
            pending_hash TEXT, pending_manifest TEXT,
            first_seen REAL NOT NULL, updated_at REAL NOT NULL,
            PRIMARY KEY (server, tool))""")
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def get(self, server: str, tool: str) -> Pin | None:
        row = self.db.execute(
            "SELECT * FROM pins WHERE server=? AND tool=?", (server, tool)
        ).fetchone()
        return _row_to_pin(row) if row else None

    def all(self, server: str | None = None) -> list[Pin]:
        q: str = "SELECT * FROM pins"
        args: tuple[str, ...] = ()
        if server:
            q, args = q + " WHERE server=?", (server,)
        return [_row_to_pin(r) for r in self.db.execute(q + " ORDER BY server, tool", args)]

    def tools_of_other_servers(self, server: str) -> dict[str, str]:
        """tool name -> server, for every pinned tool not on `server`."""
        rows = self.db.execute("SELECT tool, server FROM pins WHERE server != ?", (server,))
        return {t: s for t, s in rows}

    def upsert(self, pin: Pin) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO pins VALUES (?,?,?,?,?,?,?,?,?)",
            (
                pin.server,
                pin.tool,
                pin.status.value,
                pin.approved_hash,
                _j(pin.approved_manifest),
                pin.pending_hash,
                _j(pin.pending_manifest),
                pin.first_seen,
                pin.updated_at,
            ),
        )
        self.db.commit()

    def approve(self, server: str, tool: str | None = None) -> list[str]:
        """Promote pending definitions to approved. Returns the tool names approved."""
        done = []
        for pin in self.all(server):
            if pin.status is PinStatus.PENDING and (tool is None or pin.tool == tool):
                pin.approved_hash, pin.approved_manifest = pin.pending_hash, pin.pending_manifest
                pin.pending_hash = pin.pending_manifest = None
                pin.status, pin.updated_at = PinStatus.APPROVED, time.time()
                self.upsert(pin)
                done.append(pin.tool)
        return done

    def export(self, server: str | None = None) -> list[dict[str, Any]]:
        """Approved definitions, for review and sharing (policy-as-code)."""
        return [
            {
                "server": p.server,
                "tool": p.tool,
                "sha256": p.approved_hash,
                "manifest": p.approved_manifest,
            }
            for p in self.all(server)
            if p.approved_hash is not None
        ]

    def import_pins(self, entries: list[dict[str, Any]]) -> int:
        """Load approved definitions. Each manifest is re-hashed; a mismatch is rejected."""
        now, n = time.time(), 0
        for e in entries:
            manifest = e["manifest"]
            h = tool_hash(manifest)
            if h != e["sha256"]:
                raise ValueError(f"hash mismatch for {e['server']}/{e['tool']}: file was edited")
            old = self.get(e["server"], e["tool"])
            self.upsert(
                Pin(
                    e["server"],
                    e["tool"],
                    PinStatus.APPROVED,
                    h,
                    canonical(manifest),
                    None,
                    None,
                    old.first_seen if old else now,
                    now,
                )
            )
            n += 1
        return n

    def forget(self, server: str) -> int:
        cur = self.db.execute("DELETE FROM pins WHERE server=?", (server,))
        self.db.commit()
        return cur.rowcount


@dataclass
class ToolCheck:
    tool: str
    state: str  # "new" | "same" | "changed"
    blocked: bool
    findings: list[Finding]


def check_tools(
    store: PinStore,
    server: str,
    tools: list[dict[str, Any]],
    *,
    extra_findings: dict[str, list[Finding]],
    blocking: set[str],
    first_seen_action: Action,
    changed_action: Action,
) -> list[ToolCheck]:
    """Compare a tools/list result against the pins and update them.

    extra_findings: per-tool findings from other detectors (e.g. poisoning).
    blocking: tool names whose findings already demand blocking; these are pinned as pending.
    """
    now = time.time()
    results: list[ToolCheck] = []
    for tool in tools:
        name = str(tool.get("name", ""))
        h, manifest = tool_hash(tool), canonical(tool)
        pin = store.get(server, name)
        findings = list(extra_findings.get(name, []))
        flagged = name in blocking

        if pin is None:
            status = (
                PinStatus.PENDING
                if flagged or first_seen_action is not Action.ALLOW
                else PinStatus.APPROVED
            )
            store.upsert(
                Pin(
                    server,
                    name,
                    status,
                    h if status is PinStatus.APPROVED else None,
                    manifest if status is PinStatus.APPROVED else None,
                    None if status is PinStatus.APPROVED else h,
                    None if status is PinStatus.APPROVED else manifest,
                    now,
                    now,
                )
            )
            findings.append(
                Finding(
                    "AG-PIN-001",
                    "manifest_guard",
                    Severity.INFO,
                    1.0,
                    f"first seen tool {server}/{name} pinned as {status.value}",
                    owasp=OWASP_POISONING,
                )
            )
            results.append(ToolCheck(name, "new", status is PinStatus.PENDING, findings))
            continue

        if h == pin.approved_hash:
            if pin.status is PinStatus.PENDING:  # server reverted to the approved version
                pin.status, pin.pending_hash, pin.pending_manifest = PinStatus.APPROVED, None, None
                pin.updated_at = now
                store.upsert(pin)
            # Approved and unchanged: an explicit approval overrides detector findings, which
            # are still returned so they get logged.
            results.append(ToolCheck(name, "same", False, findings))
            continue

        # Changed (or still-pending first-seen definition).
        diff = _diff(pin.approved_manifest or pin.pending_manifest or {}, manifest)
        if pin.approved_hash is not None:
            findings.append(
                Finding(
                    "AG-PIN-002",
                    "manifest_guard",
                    Severity.HIGH,
                    1.0,
                    f"tool definition changed since approval (possible rug pull): {server}/{name}\n"
                    + diff,
                    owasp=OWASP_POISONING,
                    atlas=ATLAS_SUPPLY_TOOL,
                    recommended_action=changed_action,
                )
            )
        pin.status, pin.pending_hash, pin.pending_manifest = PinStatus.PENDING, h, manifest
        pin.updated_at = now
        store.upsert(pin)
        results.append(ToolCheck(name, "changed" if pin.approved_hash else "new", True, findings))
    return results


_TOOL_MENTION = re.compile(r"`?\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b`?")


def shadowing(name: str, tool: dict[str, Any], others: dict[str, str]) -> list[Finding]:
    """others: tool name -> server for tools pinned on other servers."""
    out: list[Finding] = []
    norm = _norm(name)
    for other, other_server in others.items():
        if other == name or (len(norm) > 4 and _levenshtein(norm, _norm(other)) <= 2):
            out.append(
                Finding(
                    "AG-SHADOW-001",
                    "manifest_guard",
                    Severity.MEDIUM,
                    0.7,
                    f"tool name {name!r} collides with {other!r} on server {other_server!r}",
                    owasp=OWASP_POISONING,
                    atlas=ATLAS_TOOL_DEF,
                )
            )
    desc = str(tool.get("description") or "")
    for mention in set(_TOOL_MENTION.findall(desc)):
        if mention in others and mention != name:
            out.append(
                Finding(
                    "AG-SHADOW-002",
                    "manifest_guard",
                    Severity.HIGH,
                    0.8,
                    f"description of {name!r} references tool {mention!r} of server "
                    f"{others[mention]!r} (cross-server shadowing)",
                    owasp=OWASP_POISONING,
                    atlas=ATLAS_TOOL_DEF,
                )
            )
    return out


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _diff(old: dict[str, Any], new: dict[str, Any]) -> str:
    a = json.dumps(old, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
    b = json.dumps(new, indent=2, sort_keys=True, ensure_ascii=False).splitlines()
    return "\n".join(difflib.unified_diff(a, b, "approved", "current", lineterm="", n=1))


def _j(v: dict[str, Any] | None) -> str | None:
    return None if v is None else json.dumps(v, sort_keys=True, ensure_ascii=False)


def _row_to_pin(r: tuple[Any, ...]) -> Pin:
    return Pin(
        r[0],
        r[1],
        PinStatus(r[2]),
        r[3],
        json.loads(r[4]) if r[4] else None,
        r[5],
        json.loads(r[6]) if r[6] else None,
        r[7],
        r[8],
    )


def _chmod_private(p: Path) -> None:
    if os.name != "nt":
        os.chmod(p, 0o600)
