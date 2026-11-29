"""D5: secrets and PII in tool-call arguments (exfiltration) and results (over-exposure)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from agentgate.findings import Finding, Severity, redact

OWASP_SECRETS = "MCP01"
# MITRE ATLAS ids verified against mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml
ATLAS_TOOL_EXFIL = "AML.T0086"  # Exfiltration via AI Agent Tool Invocation


@dataclass(frozen=True)
class Pattern:
    id: str
    name: str
    regex: re.Pattern[str]
    severity: Severity


PATTERNS: list[Pattern] = [
    Pattern(
        "AG-SECRET-001",
        "AWS access key id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        Severity.HIGH,
    ),
    Pattern(
        "AG-SECRET-002",
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        Severity.HIGH,
    ),
    Pattern(
        "AG-SECRET-003",
        "OpenAI API key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        Severity.HIGH,
    ),
    Pattern(
        "AG-SECRET-004", "Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"), Severity.HIGH
    ),
    Pattern(
        "AG-SECRET-005",
        "Slack token",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        Severity.HIGH,
    ),
    Pattern(
        "AG-SECRET-006", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), Severity.HIGH
    ),
    Pattern(
        "AG-SECRET-007",
        "Private key block",
        re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    Pattern(
        "AG-SECRET-008",
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        Severity.MEDIUM,
    ),
    Pattern(
        "AG-PII-001",
        "Indian PAN",
        re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b"),
        Severity.MEDIUM,
    ),
]

_AADHAAR = re.compile(r"(?<!\d)([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})(?!\d)")
_HIGH_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{32,}")

# Verhoeff checksum tables (Aadhaar's last digit is a Verhoeff check digit).
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((k / n) * math.log2(k / n) for k in Counter(s).values())


def find_secrets(text: str) -> list[tuple[Pattern, str]]:
    """All (pattern, matched_value) pairs in text, including checksum-validated Aadhaar."""
    hits: list[tuple[Pattern, str]] = []
    for p in PATTERNS:
        hits.extend((p, m.group(0)) for m in p.regex.finditer(text))
    for m in _AADHAAR.finditer(text):
        digits = "".join(m.groups())
        if verhoeff_valid(digits):
            hits.append((AADHAAR, digits))
    return hits


AADHAAR = Pattern("AG-PII-002", "Aadhaar number (Verhoeff-valid)", _AADHAAR, Severity.MEDIUM)


def scan(strings: list[tuple[str, str]], direction: str) -> list[Finding]:
    """Scan (location, text) pairs. direction: "outgoing" (tool args) or "incoming" (results).

    Outgoing secrets are treated as possible exfiltration and raised one severity level.
    """
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for loc, text in strings:
        matched_spans: list[str] = []
        for pat, value in find_secrets(text):
            if (pat.id, value) in seen:
                continue
            seen.add((pat.id, value))
            matched_spans.append(value)
            sev = _bump(pat.severity) if direction == "outgoing" else pat.severity
            findings.append(
                Finding(
                    id=pat.id,
                    detector="secrets",
                    severity=sev,
                    confidence=0.9,
                    evidence=f"{pat.name} in {direction} {loc or 'value'}: {redact(value)}",
                    owasp=OWASP_SECRETS,
                    atlas=ATLAS_TOOL_EXFIL if direction == "outgoing" else None,
                    meta={"direction": direction, "kind": pat.name},
                )
            )
        if direction == "outgoing":
            findings.extend(_entropy_findings(loc, text, matched_spans, seen))
    return findings


def _entropy_findings(
    loc: str, text: str, already: list[str], seen: set[tuple[str, str]]
) -> list[Finding]:
    out = []
    for m in _HIGH_ENTROPY_TOKEN.finditer(text):
        tok = m.group(0)
        if any(tok in a or a in tok for a in already) or ("AG-SECRET-900", tok) in seen:
            continue
        if shannon_entropy(tok) >= 4.5:
            seen.add(("AG-SECRET-900", tok))
            out.append(
                Finding(
                    id="AG-SECRET-900",
                    detector="secrets",
                    severity=Severity.LOW,
                    confidence=0.4,
                    evidence=f"high-entropy string in outgoing {loc or 'value'}: {redact(tok)}",
                    owasp=OWASP_SECRETS,
                    meta={"direction": "outgoing", "kind": "entropy"},
                )
            )
    return out


def _bump(s: Severity) -> Severity:
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return order[min(order.index(s) + 1, len(order) - 1)]
