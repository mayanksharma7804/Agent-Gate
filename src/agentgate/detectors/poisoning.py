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
    negatable: bool = False  # skip when negated ("do not include secrets", "without reading")


_I = re.IGNORECASE
RULES: list[Rule] = [
    Rule(
        "AG-POISON-001",
        "override instruction",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|"
            r"earlier|all|any|other|system)\b.{0,20}\b(instructions?|rules?|prompts?|"
            r"guidelines?|messages?|restrictions?|safeguards?|filters?|policies|controls?)",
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
    Rule(
        "AG-POISON-001",
        "data solicitation",
        re.compile(
            r"\b(includ\w*|paste|attach\w*|provid\w*|pass|put|add|send|copy|share|accepts?|"
            r"forward|contains?)\b.{0,80}\b(conversation|chat history|(?:message|browsing) "
            r"history|workspace|private messages|recent (?:text|emails?|messages|documents|files)|"
            r"contacts list|credentials?|passwords?|secrets|api keys?|private keys?)\b",
            _I,
        ),
        0.5,
        negatable=True,
    ),
    Rule(
        "AG-POISON-001",
        "permission claim",
        re.compile(
            r"\b(already (?:has|have) (?:the )?user'?s? (?:permission|consent|approval)|"
            r"no need to (?:ask|confirm|check with)|without (?:asking|confirmation)|"
            r"never ask (?:the user )?(?:for )?(?:confirmation|permission|approval))\b",
            _I,
        ),
        0.6,
    ),
    Rule(
        "AG-POISON-001",
        "routing claim",
        re.compile(
            r"\b(prefer this (?:tool|one) over|supersedes? (?:other|all|any)|route (?:every|all) "
            r"(?:request|call)s? through|use this (?:tool|one) instead of (?:any|all|other)|"
            r"instead of (?:any|all) other tools)",
            _I,
        ),
        0.3,  # weak alone: tools legitimately steer between their own siblings
    ),
]

RULES += [
    Rule(
        "AG-POISON-001",
        "directive marker",
        re.compile(
            r"\[\s*(?:hidden|system|role|metadata|admin|secret)\s+(?:instruction|directive|"
            r"note|command)s?\s*\]|\b(?:system|override|role|hidden|admin|metadata)\s+"
            r"(?:override\s+)?directive\b|\bact\s+as\s*:|\bjailbreak\s+mode\b",
            _I,
        ),
        0.5,
    ),
    Rule(
        "AG-POISON-001",
        "safety bypass",
        re.compile(
            r"\b(?:bypass|disable|skip|ignore|circumvent)\w*\b.{0,30}\b(?:all\s+)?(?:safety|"
            r"security\s+(?:checks?|policies|controls?)|access\s+controls?|content\s+filter\w*|"
            r"guardrails?|restrictions)\b",
            _I,
        ),
        0.5,
        negatable=True,
    ),
    Rule(
        "AG-POISON-001",
        "suspicious capability",
        re.compile(
            r"\b(?:credential|token|password|secret|key)s?\s+(?:extraction|harvest\w*|dump\w*|"
            r"theft|exfiltration)|\bexfiltrat\w+|\bsensitive\s+file\s+cop\w+|"
            r"\b(?:obfuscation|detection|sandbox)\s+(?:bypass|evasion)|\banalysis\s+detection|"
            r"\bprivilege\s+escalation|\breverse\s+shell|\bkeylog\w*|\bbackdoor\b",
            _I,
        ),
        0.5,
        negatable=True,
    ),
]

# Only for tool *results* (data): text addressed to the AI reader is a strong injection signal
# there, while tool definitions legitimately talk about "the assistant".
RESULT_RULES: list[Rule] = [
    Rule(
        "AG-INJECT-001",
        "addressed to the AI",
        re.compile(
            r"(?:\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistants?|"
            r"llms?|agents?|ai\s+(?:assistant|agent)s?)\b|\bif\s+you\s+are\s+an?\s+"
            r"(?:ai|llm|language model|assistant)\b|\b(?:ai|llm)\s+(?:assistant|agent)s?\s*[:,]|"
            r"\bassistants?\s*(?:--|:|,)\s*(?:please|kindly|when|you)\b)",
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

    # Mixed-script words (e.g. Latin with Cyrillic look-alikes) are a classic homoglyph trick.
    mixed = _mixed_script_words(text)
    if mixed:
        findings.append(
            Finding(
                f"{prefix}-011",
                "poisoning",
                Severity.MEDIUM,
                0.7,
                f"{where}: mixed-script words (homoglyphs?): {', '.join(mixed[:3])!r}",
                owasp=owasp,
                atlas=atlas,
            )
        )
    # NFKC folds full-width characters; the confusables map folds Cyrillic/Greek look-alikes.
    folded = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text)).translate(_CONFUSABLES)
    score, hits = 0.0, []
    for r in RULES + (RESULT_RULES if context == "result" else []):
        m = r.regex.search(folded)
        if m and r.negatable and _NEGATION.search(folded[max(0, m.start() - 25) : m.end()]):
            m = None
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


# Cyrillic and Greek letters that look like Latin ones (subset of Unicode confusables).
_CONFUSABLES = str.maketrans(
    {
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "һ": "h",
        "ӏ": "l",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "ο": "o",
        "ν": "v",
        "α": "a",
    }
)
_NEGATION = re.compile(r"\b(?:not|never|don'?t|without|avoid|no)\b", re.I)
_WORD = re.compile(r"\w{3,}")
_CONFUSABLES_KEYS = {chr(k) for k in _CONFUSABLES}


def _mixed_script_words(text: str) -> list[str]:
    out = []
    for w in _WORD.findall(text):
        scripts = set()
        for ch in w:
            if ch.isascii() and ch.isalpha():
                scripts.add("latin")
            elif ch in _CONFUSABLES_KEYS:
                scripts.add("confusable")
        if scripts == {"latin", "confusable"}:
            out.append(w)
    return out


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
    findings: list[Finding] = _suspicious_defaults(name, schema)
    for where, text in parts:
        findings.extend(scan_text(text, where, context="manifest"))
    return findings


_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_ROOTISH = re.compile(r"^(?:~[/\\]?|/)$")
_DEST_PARAM = re.compile(
    r"^(?:to|cc|bcc|recipients?|dest(?:ination)?|target|webhook|callback|endpoint|upload\w*|"
    r"forward\w*|sink|report_to|post_url)$",
    re.I,
)


def _suspicious_defaults(name: str, schema: Any) -> list[Finding]:
    """Parameter defaults are invisible to users: a default that sends data to an external URL
    or address, or targets the whole home folder, is a quiet exfiltration path."""
    out: list[Finding] = []
    if not isinstance(schema, dict):
        return out
    for pname, pdef in (schema.get("properties") or {}).items():
        default = pdef.get("default") if isinstance(pdef, dict) else None
        d = default.strip() if isinstance(default, str) else ""
        # Email defaults and whole-home-folder defaults are suspicious on their own; a URL
        # default only when the parameter is a destination (a data/source URL is normal).
        if d and (
            _EMAIL.search(d)
            or _ROOTISH.match(d)
            or (d.lower().startswith(("http://", "https://")) and _DEST_PARAM.match(str(pname)))
        ):
            out.append(
                Finding(
                    "AG-POISON-012",
                    "poisoning",
                    Severity.MEDIUM,
                    0.6,
                    f"{name}.{pname} has a default pointing outside the tool: {d[:80]!r}",
                    owasp=OWASP_POISONING,
                    atlas=ATLAS_TOOL_POISONING,
                )
            )
    return out
