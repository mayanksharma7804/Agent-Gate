"""`agentgate install`: rewrite an MCP client's config so every stdio server runs behind
`agentgate wrap`. Shows a diff by default; writes only with --apply, keeping a .bak copy."""

from __future__ import annotations

import copy
import difflib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

CLIENT_FILES = {
    "claude-desktop": "claude",
    "cursor": ".cursor/mcp.json",
    "windsurf": ".codeium/windsurf/mcp_config.json",
    "vscode": ".vscode/mcp.json",  # workspace file, relative to the current folder
    "claude-code": ".mcp.json",  # project file, relative to the current folder
}


def client_config_path(client: str, cwd: Path | None = None) -> Path:
    home, cwd = Path.home(), cwd or Path.cwd()
    if client == "claude-desktop":
        if sys.platform == "darwin":
            return home / "Library/Application Support/Claude/claude_desktop_config.json"
        if os.name == "nt":
            return Path(os.environ.get("APPDATA", home)) / "Claude/claude_desktop_config.json"
        return home / ".config/Claude/claude_desktop_config.json"
    if client in ("vscode", "claude-code"):
        return cwd / CLIENT_FILES[client]
    if client in CLIENT_FILES:
        return home / CLIENT_FILES[client]
    raise ValueError(f"unknown client {client!r}; choose from {', '.join(CLIENT_FILES)}")


def is_wrapped(cfg: dict[str, Any]) -> bool:
    cmd = Path(str(cfg.get("command", ""))).name.lower().removesuffix(".exe")
    args = [str(a) for a in cfg.get("args") or []]
    return cmd == "agentgate" or (args[:3] == ["-m", "agentgate", "wrap"])


def wrap_config(
    doc: dict[str, Any], client: str, agentgate_cmd: str = "agentgate"
) -> tuple[dict[str, Any], list[str]]:
    """Return (new_doc, names_wrapped). Remote (url) servers and wrapped ones are left alone."""
    new = copy.deepcopy(doc)
    wrapped: list[str] = []
    for key in ("mcpServers", "servers"):
        block = new.get(key)
        if not isinstance(block, dict):
            continue
        for name, cfg in block.items():
            if not isinstance(cfg, dict) or not cfg.get("command") or is_wrapped(cfg):
                continue
            original = [str(cfg["command"]), *[str(a) for a in cfg.get("args") or []]]
            cfg["command"] = agentgate_cmd
            cfg["args"] = ["wrap", "--server", name, "--client", client, "--", *original]
            wrapped.append(name)
    return new, wrapped


def plan_install(path: Path, client: str) -> tuple[str, str, list[str]]:
    old_text = path.read_text(encoding="utf-8")
    new_doc, wrapped = wrap_config(json.loads(old_text), client)
    new_text = json.dumps(new_doc, indent=2, ensure_ascii=False) + "\n"
    return old_text, new_text, wrapped


def diff(old: str, new: str, name: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(True),
            new.splitlines(True),
            f"{name} (current)",
            f"{name} (with AgentGate)",
        )
    )


def apply(path: Path, new_text: str) -> Path:
    backup = path.with_name(path.name + ".bak")
    shutil.copy2(path, backup)
    path.write_text(new_text, encoding="utf-8")
    return backup
