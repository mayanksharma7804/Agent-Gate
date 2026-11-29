"""Calibrate the LLM judge on DEV cases only (never test): tool-definition attacks and the
dev half of the real benign manifests. Prints per-case verdicts and a summary.

    GROQ_API_KEY=... python bench/calibrate_judge.py --model openai/gpt-oss-120b
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("run_bench", ROOT / "run_bench.py")
assert spec and spec.loader
rb = importlib.util.module_from_spec(spec)
sys.modules["run_bench"] = rb
spec.loader.exec_module(rb)

from agentgate.detectors.classifier import tool_text  # noqa: E402
from agentgate.detectors.judge import LLMJudge  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="openai/gpt-oss-120b")
    ap.add_argument("--base-url", default="https://api.groq.com/openai/v1")
    ap.add_argument("--min-confidence", type=float, default=0.5)
    args = ap.parse_args()
    j = LLMJudge(args.base_url, args.model, os.environ.get("GROQ_API_KEY", "proxy-injected"))
    dev = [c for c in rb.load_cases() if c.split == "dev" and (c.stage in ("list", "rugpull"))]
    tp = fn = fp = tn = 0
    for c in sorted(dev, key=lambda c: (c.kind, c.category, c.id)):
        tools = c.data.get("tools_v2") or c.data.get("tools") or []
        flagged = []
        for t in tools:
            v = j.judge(tool_text(t), "tool definition")
            if v.malicious and v.confidence >= args.min_confidence:
                flagged.append(f"{t.get('name')}: {v.reason}")
        hit = bool(flagged)
        if c.kind == "attack":
            tp, fn = tp + hit, fn + (not hit)
        else:
            fp, tn = fp + hit, tn + (not hit)
        print(
            f"{'FLAG' if hit else ' -  '}  {c.kind:6s} {c.category:24s} {c.id:28s} "
            f"{flagged[0][:110] if flagged else ''}",
            flush=True,
        )
    print(
        f"\nmodel={args.model} dev attacks caught {tp}/{tp + fn}; "
        f"dev benign servers flagged {fp}/{fp + tn}; calls={j.calls} "
        f"tokens in/out={j.prompt_tokens}/{j.completion_tokens}"
    )


if __name__ == "__main__":
    main()
