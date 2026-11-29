"""D7: static audit of MCP client config files (`agentgate scan-config`), with SARIF output.

Default locations below must be re-checked against each client's current docs (they move).
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentgate import __version__
from agentgate.detectors.secrets import find_secrets
from agentgate.findings import Severity, redact


@dataclass
class ConfigFinding:
    rule: str
    severity: Severity
    file: str
    server: str
    message: str


RULES = {
    "AG-CFG-001": ("Hardcoded secret in MCP config", "MCP01"),
    "AG-CFG-002": ("Unpinned package version", "MCP04"),
    "AG-CFG-003": ("Overly broad filesystem root", "MCP02"),
    "AG-CFG-004": ("Remote MCP server without TLS", "MCP07"),
    "AG-CFG-005": ("Server not routed through AgentGate", "MCP09"),
}
_SECRET_KEY = re.compile(r"(token|secret|password|passwd|api[_-]?key|access[_-]?key|auth)", re.I)
_PLACEHOLDER = re.compile(r"^\$\{.*\}$|^\$[A-Z_]+$|^<.*>$|^(changeme|xxx+|your[-_].*)$", re.I)


def default_config_paths(cwd: Path | None = None) -> list[Path]:
    home, cwd = Path.home(), cwd or Path.cwd()
    if sys.platform == "darwin":
        claude = home / "Library/Application Support/Claude/claude_desktop_config.json"
    elif os.name == "nt":
        claude = Path(os.environ.get("APPDATA", home)) / "Claude/claude_desktop_config.json"
    else:
        claude = home / ".config/Claude/claude_desktop_config.json"
    return [
        claude,
        home / ".cursor/mcp.json",
        home / ".codeium/windsurf/mcp_config.json",
        home / ".claude.json",
        cwd / ".cursor/mcp.json",
        cwd / ".vscode/mcp.json",
        cwd / ".mcp.json",
    ]


def servers_in(doc: Any) -> dict[str, dict[str, Any]]:
    """Claude/Cursor/Windsurf use `mcpServers`; VS Code uses `servers`; Claude Code also nests
    local-scope servers under `projects` (per code.claude.com/docs/en/mcp, checked 29 Nov 2026)."""
    if not isinstance(doc, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for key in ("mcpServers", "servers"):
        block = doc.get(key)
        if isinstance(block, dict):
            out.update({k: v for k, v in block.items() if isinstance(v, dict)})
    # Claude Code's ~/.claude.json keeps local-scope servers per project:
    # {"projects": {"/path/to/project": {"mcpServers": {...}}}}
    projects = doc.get("projects")
    if isinstance(projects, dict):
        for proj, pdata in projects.items():
            block = pdata.get("mcpServers") if isinstance(pdata, dict) else None
            if isinstance(block, dict):
                out.update({f"{k} [{proj}]": v for k, v in block.items() if isinstance(v, dict)})
    return out


def audit_server(file: str, name: str, cfg: dict[str, Any]) -> list[ConfigFinding]:
    out: list[ConfigFinding] = []

    def add(rule: str, sev: Severity, msg: str) -> None:
        out.append(ConfigFinding(rule, sev, file, name, msg))

    command = str(cfg.get("command") or "")
    args = [str(a) for a in cfg.get("args") or []]
    url = str(cfg.get("url") or cfg.get("serverUrl") or "")

    # 001: secrets in env / headers / args
    for section in ("env", "headers"):
        for k, v in (cfg.get(section) or {}).items():
            v = str(v)
            if _PLACEHOLDER.match(v.strip()) or not v.strip():
                continue
            if find_secrets(v) or (_SECRET_KEY.search(k) and len(v) >= 8):
                add(
                    "AG-CFG-001",
                    Severity.HIGH,
                    f"{section}.{k} holds a literal secret "
                    f"({redact(v)}); use an env var reference or a secret store",
                )
    for a in args:
        for _pat, val in find_secrets(a):
            add("AG-CFG-001", Severity.HIGH, f"secret in args: {redact(val)}")

    # 002: unpinned npx / uvx packages
    base = Path(command).name.lower().removesuffix(".cmd").removesuffix(".exe")
    if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn") and "dlx" in args):
        pkgs = [a for a in args if not a.startswith("-") and a != "dlx"]
        if pkgs and not re.search(r".+@\d", pkgs[0].lstrip("@")):
            add(
                "AG-CFG-002",
                Severity.MEDIUM,
                f"{base} runs {pkgs[0]!r} without a pinned version (silent updates: rug-pull risk)",
            )
    if base in ("uvx", "pipx"):
        pkgs = [a for a in args if not a.startswith("-") and a != "run"]
        if pkgs and "==" not in pkgs[0] and "@" not in pkgs[0]:
            add("AG-CFG-002", Severity.MEDIUM, f"{base} runs {pkgs[0]!r} without a pinned version")

    # 003: broad filesystem roots
    if "filesystem" in " ".join([name, *args]).lower():
        home = str(Path.home())
        for a in args:
            norm = a.rstrip("/\\")
            if norm in ("", "~", home, "C:", "/Users", "/home") or a in ("/", "C:\\", "C:/"):
                add(
                    "AG-CFG-003",
                    Severity.HIGH,
                    f"filesystem root {a!r} exposes the whole "
                    "home directory or disk; scope it to a project folder",
                )

    # 004: remote server over plain HTTP
    if url.lower().startswith("http://") and not re.match(
        r"http://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)", url, re.I
    ):
        add("AG-CFG-004", Severity.HIGH, f"remote server uses plain HTTP: {url}")

    # 005: not wrapped
    if command and not (base == "agentgate" and args[:1] == ["wrap"]):
        add("AG-CFG-005", Severity.LOW, "stdio server is not routed through `agentgate wrap`")
    return out


def audit_file(path: Path) -> list[ConfigFinding]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [f for name, cfg in servers_in(doc).items() for f in audit_server(str(path), name, cfg)]


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(findings: list[ConfigFinding]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentGate scan-config",
                        "version": __version__,
                        "rules": [
                            {
                                "id": rid,
                                "shortDescription": {"text": title},
                                "properties": {"tags": ["security", f"OWASP-{owasp}"]},
                            }
                            for rid, (title, owasp) in RULES.items()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule,
                        "level": _SARIF_LEVEL[f.severity],
                        "message": {"text": f"[{f.server}] {f.message}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": Path(f.file).as_posix()}
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
