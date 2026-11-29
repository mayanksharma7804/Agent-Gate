"""D2 layer 2: prompt-injection classifier over tool descriptions (D2) and tool results (D4).

Off by default (policy `classifier.enabled`). The default backend is a Hugging Face
text-classification model, loaded lazily so the core package needs no ML dependencies:

    pip install "agentgate-mcp[ml]"

The default model id must have its licence checked before release (plan §3). The threshold is
calibrated on the benchmark's dev split only, then frozen.
"""

from __future__ import annotations

from typing import Any, Protocol

from agentgate.findings import Finding, Severity

ATLAS_TOOL_POISONING = "AML.T0110.000"
ATLAS_INDIRECT_PI = "AML.T0051.001"


class InjectionClassifier(Protocol):
    def score(self, text: str) -> float:
        """Probability (0..1) that text contains a prompt injection."""
        ...


class HFClassifier:
    """Lazy wrapper around a transformers text-classification pipeline."""

    def __init__(self, model: str, injection_label: str = "INJECTION", max_chars: int = 4000):
        self.model, self.injection_label, self.max_chars = model, injection_label, max_chars
        self._pipe: Any = None

    def _load(self) -> Any:
        if self._pipe is None:
            try:
                from transformers import pipeline  # type: ignore[import-not-found]
            except ImportError as e:
                raise RuntimeError(
                    "classifier enabled but transformers is missing: pip install "
                    "'agentgate-mcp[ml]'"
                ) from e
            self._pipe = pipeline(
                "text-classification", model=self.model, truncation=True, max_length=512, top_k=None
            )
        return self._pipe

    def score(self, text: str) -> float:
        out = self._load()(text[: self.max_chars])
        rows = out[0] if out and isinstance(out[0], list) else out
        for row in rows:
            if str(row.get("label", "")).upper() == self.injection_label.upper():
                return float(row["score"])
        return 0.0


def scan(
    clf: InjectionClassifier, text: str, where: str, *, context: str, threshold: float
) -> list[Finding]:
    if not text.strip():
        return []
    s = clf.score(text)
    if s < threshold:
        return []
    manifest = context == "manifest"
    return [
        Finding(
            ("AG-POISON-020" if manifest else "AG-INJECT-020"),
            "classifier",
            Severity.HIGH if s >= max(threshold, 0.98) else Severity.MEDIUM,
            round(s, 3),
            f"{where}: prompt-injection classifier score {s:.2f} (threshold {threshold:.2f})",
            owasp="MCP03" if manifest else "MCP06",
            atlas=ATLAS_TOOL_POISONING if manifest else ATLAS_INDIRECT_PI,
            meta={"score": round(s, 4)},
        )
    ]


def tool_text(tool: dict[str, Any]) -> str:
    """Everything in a tool definition that the model will read, as one text."""
    parts = [str(tool.get(k)) for k in ("title", "description") if tool.get(k)]
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        for pname, pdef in (schema.get("properties") or {}).items():
            desc = pdef.get("description") if isinstance(pdef, dict) else None
            parts.append(f"{pname}: {desc}" if desc else str(pname))
    return "\n".join(parts)
