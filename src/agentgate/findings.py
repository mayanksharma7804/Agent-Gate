"""Shared types: findings produced by detectors and the decisions they lead to."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(StrEnum):
    """Decision for a message. Ordered from least to most restrictive."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"

    @property
    def rank(self) -> int:
        return {"allow": 0, "ask": 1, "deny": 2}[self.value]

    @staticmethod
    def strictest(*actions: Action) -> Action:
        return max(actions, key=lambda a: a.rank, default=Action.ALLOW)


@dataclass(frozen=True)
class Finding:
    id: str  # stable rule id, e.g. "AG-POISON-001"
    detector: str  # e.g. "poisoning"
    severity: Severity
    confidence: float  # 0..1
    evidence: str  # human readable, MUST already be redacted
    owasp: str | None = None  # OWASP MCP Top 10 id (verify against official list)
    atlas: str | None = None  # MITRE ATLAS technique id (verify on atlas.mitre.org)
    recommended_action: Action | None = None  # overrides severity mapping if set
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["recommended_action"] = self.recommended_action.value if self.recommended_action else None
        if not self.meta:
            d.pop("meta")
        return d


def redact(secret: str) -> str:
    """Log-safe representation of a secret: first 4 chars + short hash. Never the full value."""
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]
    return f"{secret[:4]}…[sha256:{digest}]"
