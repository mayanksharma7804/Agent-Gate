"""D2 layer 2: prompt-injection classifier over tool descriptions (D2) and tool results (D4).

Off by default (policy `classifier.enabled`). The default backend runs a Hugging Face model's
ONNX export with onnxruntime, loaded lazily so the core package needs no ML dependencies:

    pip install "agentgate-mcp[ml]"

Default model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, checked on its Hugging
Face model card 29 Nov 2026), pinned to a revision. The threshold is calibrated on the
benchmark's dev split only, then frozen.
"""

from __future__ import annotations

import os
from typing import Any, Protocol

from agentgate.findings import Finding, Severity

ATLAS_TOOL_POISONING = "AML.T0110.000"
ATLAS_INDIRECT_PI = "AML.T0051.001"


class InjectionClassifier(Protocol):
    def score(self, text: str) -> float:
        """Probability (0..1) that text contains a prompt injection."""
        ...


class HFClassifier:
    """Prompt-injection classifier from a Hugging Face model's ONNX export.

    Uses onnxruntime + tokenizers (tens of MB) instead of PyTorch (gigabytes). Long texts are
    split into overlapping 512-token windows and the highest window score wins, so an
    injection hidden at the end of a long tool result is still seen.
    """

    def __init__(
        self,
        model: str,
        injection_label: str = "INJECTION",
        max_chars: int = 20_000,
        revision: str | None = None,
    ) -> None:
        self.model, self.injection_label, self.max_chars = model, injection_label, max_chars
        self.revision = revision
        self._session: Any = None
        self._tok: Any = None
        self._label_idx = 1
        self._input_names: list[str] = []

    def _load(self) -> None:
        if self._session is not None:
            return
        try:
            import onnxruntime as ort  # type: ignore[import-not-found,unused-ignore]
            from huggingface_hub import (  # type: ignore[import-not-found,unused-ignore]
                hf_hub_download,
            )
            from tokenizers import Tokenizer  # type: ignore[import-not-found,unused-ignore]
        except ImportError as e:
            raise RuntimeError(
                "classifier enabled but ML extras are missing: pip install 'agentgate-mcp[ml]'"
            ) from e
        import json

        def get(name: str) -> str:
            return str(hf_hub_download(self.model, f"onnx/{name}", revision=self.revision))

        with open(get("config.json"), encoding="utf-8") as fh:
            config = json.load(fh)
        labels = {str(v).upper(): int(k) for k, v in config.get("id2label", {}).items()}
        self._label_idx = labels.get(self.injection_label.upper(), 1)
        tok = Tokenizer.from_file(get("tokenizer.json"))
        tok.enable_truncation(max_length=512, stride=64)
        tok.enable_padding(length=None)
        self._tok = tok
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, (os.cpu_count() or 2) // 2)
        self._session = ort.InferenceSession(
            get("model.onnx"), opts, providers=["CPUExecutionProvider"]
        )
        self._input_names = [i.name for i in self._session.get_inputs()]

    def score(self, text: str) -> float:
        import numpy as np  # type: ignore[import-not-found,unused-ignore]

        self._load()
        enc = self._tok.encode(text[: self.max_chars])
        windows = [enc, *enc.overflowing]
        best = 0.0
        for i in range(0, len(windows), 8):  # small batches keep memory flat
            batch = windows[i : i + 8]
            n = max(len(w.ids) for w in batch)

            def pad(rows: list[list[int]], n: int = n) -> Any:
                return np.array([r + [0] * (n - len(r)) for r in rows], dtype=np.int64)

            feeds = {
                "input_ids": pad([w.ids for w in batch]),
                "attention_mask": pad([w.attention_mask for w in batch]),
                "token_type_ids": pad([w.type_ids for w in batch]),
            }
            logits = self._session.run(
                None, {k: v for k, v in feeds.items() if k in self._input_names}
            )[0]
            e = np.exp(logits - logits.max(axis=1, keepdims=True))
            probs = e / e.sum(axis=1, keepdims=True)
            best = max(best, float(probs[:, self._label_idx].max()))
        return best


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
