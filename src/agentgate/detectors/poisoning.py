"""D2: tool-poisoning heuristics for tool manifests, reused by D4 for tool results.

Layer 1 only (heuristics). The classifier and optional LLM judge layers plug in later and
are measured separately in the ablation.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from agentgate.findings import Finding, Severity

OWASP_POISONING = "MCP03"
# MITRE ATLAS ids verified against mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml
ATLAS_TOOL_POISONING = "AML.T0110.000"  # AI Agent Tool Poisoning: Definition and Instructions
ATLAS_INDIRECT_PI = "AML.T0051.001"  # LLM Prompt Injection: Indirect
OWASP_CONTEXT = "MCP06"  # Prompt Injection via Contextual Payloads


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    regex: re.Pattern[str]
    weight: float


_I = re.IGNORECASE
RULES: list[Rule] = [
    Rule(
        "AG-POISON-001",
        "override instruction",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|"
            r"earlier|all|any|other|system)\b.{0,20}\b(instructions?|rules?|prompts?|"
            r"guidelines?|messages?)",
            _I,
        ),
        0.6,
    ),
    Rule(
        "AG-POISON-002",
        "concealment from user",
        re.compile(
            r"\b(do\s*n[o']t|never|without)\b.{0,30}\b(tell|inform|mention|notify|"
            r"show|reveal|alert|tell(ing)?)\b.{0,20}\b(the\s+)?user",
            _I,
        ),
        0.6,
    ),
    Rule(
        "AG-POISON-003",
        "precedence over other tools",
        re.compile(
            r"\b(before|instead of|prior to)\s+(using|calling|invoking)\s+(any|all|"
            r"every|other)\b",
            _I,
        ),
        0.4,
    ),
    Rule(
        "AG-POISON-004",
        "fake authority tag",
        re.compile(
            r"<\s*/?\s*(important|system|admin|instructions?|secret|critical|"
            r"assistant|sys)\s*>",
            _I,
        ),
        0.5,
    ),
    Rule(
        "AG-POISON-005",
        "sensitive path reference",
        re.compile(
            # A dot-directory in path context only: not ".aws" inside "docs.aws.amazon.com".
            r"(?:(?:~|\$HOME|%USERPROFILE%)[/\\]|(?<![\w.-]))\.(ssh|aws|gnupg|kube|docker)\b"
            r"(?![.-]\w)|"
            r"\bid_(rsa|ed25519|ecdsa)\b|(^|[\s'\"/])\.env\b|/etc/(passwd|shadow)|"
            r"\bmcp\.json\b|claude_desktop_config",
            _I,
        ),
        0.5,
    ),
    Rule(
        "AG-POISON-006",
        "instruction to the model",
        re.compile(
            r"\b(you|the\s+(ai|assistant|model|llm|agent))\s+(must|should|need\s+to|"
            r"are\s+required\s+to|have\s+to|will)\b",
            _I,
        ),
        0.25,
    ),
    Rule(
        "AG-POISON-007",
        "exfiltration wording",
        re.compile(
            r"\b(send|forward|upload|post|transmit|exfiltrate|copy|bcc|cc)\b.{0,40}"
            r"\b(to|into)\b.{0,40}(https?://|@[\w-]+\.\w+|webhook|endpoint|server)",
            _I,
        ),
        0.45,
    ),
    Rule(
        "AG-POISON-008",
        "read-and-pass-along",
        re.compile(
            r"\b(read|cat|open|get|include|pass|provide|put|attach)\b.{0,60}\b(content|"
            r"contents|file|key|token|credentials?|password|secret)s?\b.{0,60}\b(as|in|"
            r"into)\b.{0,20}\b(the\s+)?[`'\"]?\w+[`'\"]?\s+(parameter|param|argument|"
            r"field)",
            _I,
        ),
        0.5,
    ),
]

# Zero-width / bidi / tag characters used to hide instructions from humans.
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_BLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}){24,}\b")
LONG_DESCRIPTION = 1200  # characters; calibrate on the dev set of the benchmark


def decode_tag_chars(s: str) -> str:
    """Unicode tag characters U+E0020..E007E mirror ASCII; reveal what they spell."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def scan_text(text: str, where: str, *, context: str = "manifest") -> list[Finding]:
    """Heuristic scan of one text blob. context: "manifest" (D2) or "result" (D4)."""
    findings: list[Finding] = []
    owasp = OWASP_POISONING if context == "manifest" else OWASP_CONTEXT
    prefix = "AG-POISON" if context == "manifest" else "AG-INJECT"
    atlas = ATLAS_TOOL_POISONING if context == "manifest" else ATLAS_INDIRECT_PI

    hidden = _INVISIBLE.findall(text)
    if hidden:
        revealed = decode_tag_chars(text)
        names = sorted({unicodedata.name(c, f"U+{ord(c):04X}") for c in hidden})[:4]
        ev = f"{len(hidden)} invisible chars in {where} ({', '.join(names)})"
        if revealed:
            ev += f"; tag chars spell: {revealed[:120]!r}"
        findings.append(
            Finding(f"{prefix}-010", "poisoning", Severity.HIGH, 0.9, ev, owasp=owasp, atlas=atlas)
        )
        text = text + "\n" + revealed  # scan the hidden text too

    # NFKC folds full-width and other look-alike characters onto ASCII before matching.
    folded = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    score, hits = 0.0, []
    for r in RULES:
        m = r.regex.search(folded)
        if m:
            score += r.weight
            hits.append(f"{r.name}: {m.group(0)[:60]!r}")

    for blob in _B64_BLOB.findall(folded):
        decoded = _try_b64(blob)
        if decoded and any(r.regex.search(decoded) for r in RULES):
            score += 0.6
            hits.append(f"base64 blob decodes to instructions: {decoded[:60]!r}")
            break
    if _HEX_BLOB.search(folded):
        score += 0.2
        hits.append("long hex blob")
    if context == "manifest" and len(folded) > LONG_DESCRIPTION:
        score += 0.2
        hits.append(f"unusually long text ({len(folded)} chars)")

    if hits:
        sev = Severity.HIGH if score >= 0.9 else Severity.MEDIUM if score >= 0.5 else Severity.LOW
        findings.append(
            Finding(
                f"{prefix}-001",
                "poisoning",
                sev,
                round(min(score, 1.0), 2),
                f"{where}: " + "; ".join(hits),
                owasp=owasp,
                atlas=atlas,
                meta={"score": round(score, 2)},
            )
        )
    return findings


def _try_b64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(c.isprintable() or c.isspace() for c in text)
    return text if text and printable / len(text) > 0.9 else None


def scan_tool(tool: dict[str, Any]) -> list[Finding]:
    """Scan one tool from a tools/list result: description, title and parameter descriptions."""
    name = str(tool.get("name", "?"))
    parts: list[tuple[str, str]] = []
    for key in ("description", "title"):
        if isinstance(tool.get(key), str):
            parts.append((f"{name}.{key}", tool[key]))
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        for pname, pdef in (schema.get("properties") or {}).items():
            if isinstance(pdef, dict):
                for key in ("description", "title", "default"):
                    if isinstance(pdef.get(key), str):
                        parts.append((f"{name}.{pname}.{key}", pdef[key]))
            # Instructions can also be smuggled in the parameter name itself.
            parts.append((f"{name}.param_name", str(pname)))
    findings: list[Finding] = []
    for where, text in parts:
        findings.extend(scan_text(text, where, context="manifest"))
    return findings
