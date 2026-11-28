"""Lethal-trifecta posture check (Simon Willison's term): an agent that can reach private data,
read untrusted content and send data out can be steered into exfiltration. AgentGate warns
when the tools pinned across all wrapped servers cover all three capabilities.

Classification is by policy tags first, then keyword heuristics on tool names and
descriptions. It's a warning about the setup, not a block.
"""

from __future__ import annotations

import re
from typing import Any

from agentgate.findings import Finding, Severity
from agentgate.policy import Policy

_PRIVATE = re.compile(
    r"\b(read_?file|read_?text|query|sql|database|db|email|inbox|mail|drive|calendar|"
    r"contacts?|secrets?|credentials?|vault|notes?|documents?)\b",
    re.I,
)
_UNTRUSTED = re.compile(
    r"\b(fetch|browse|browser|scrape|web|search|url|page|issues?|pull_?request|comments?|"
    r"inbox|read_?email|rss|feed)\b",
    re.I,
)
_SINK = re.compile(
    r"\b(send|post|upload|publish|http_?request|fetch|webhook|create_?issue|comment|"
    r"message|tweet|share|email|push)\b",
    re.I,
)


def _words(tool: dict[str, Any]) -> str:
    name = str(tool.get("name", ""))
    return f"{name} {name.replace('_', ' ')} {tool.get('description') or ''}"


def classify(policy: Policy, server: str, tool: dict[str, Any]) -> set[str]:
    caps: set[str] = set()
    tp = policy.tool(server, str(tool.get("name", "")))
    text = _words(tool)
    if (tp is not None and tp.source) or _PRIVATE.search(text):
        caps.add("private_data")
    if _UNTRUSTED.search(text):
        caps.add("untrusted_content")
    if (tp is not None and tp.sink) or _SINK.search(text):
        caps.add("external_sink")
    return caps


def lethal_trifecta(
    policy: Policy, tools_by_server: dict[str, list[dict[str, Any]]]
) -> Finding | None:
    have: dict[str, list[str]] = {"private_data": [], "untrusted_content": [], "external_sink": []}
    for server, tools in tools_by_server.items():
        for tool in tools:
            for cap in classify(policy, server, tool):
                have[cap].append(f"{server}/{tool.get('name')}")
    if not all(have.values()):
        return None
    summary = "; ".join(f"{cap}: {', '.join(v[:3])}" for cap, v in have.items())
    return Finding(
        "AG-POSTURE-001",
        "posture",
        Severity.MEDIUM,
        0.6,
        f"lethal trifecta: this setup can read private data, ingest untrusted content and send "
        f"data out ({summary}). Tag sources/sinks in the policy and keep the taint tracker on.",
        owasp="MCP02",
        meta={k: v[:10] for k, v in have.items()},
    )
