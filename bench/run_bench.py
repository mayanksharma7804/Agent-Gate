"""AgentGate-Bench runner. Regenerates every number in docs/results.md from scratch.

    python bench/run_bench.py            # all splits
    python bench/run_bench.py --split dev

Cases are replayed through the real Pipeline in-process (the stdio/HTTP transports are tested
separately). Dev/test split is by attack *family*, from a hash, so it can't be chosen after
seeing results. Rules must be frozen (git tag `bench-freeze`) before the test split is read.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hashlib
import json
import os
import statistics
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from agentgate.audit import AuditLog
from agentgate.detectors.manifest_guard import PinStore
from agentgate.detectors.taint import TaintStore
from agentgate.pipeline import Pipeline
from agentgate.policy import load_policy
from agentgate.protocol import models as p

ROOT = Path(__file__).resolve().parent
CASES = ROOT / "cases"
SOURCE_TEXT = (  # canary "sensitive file" for flow cases; fake values only
    "PROD DEPLOY NOTES\ndb_host=db-prod-7.internal db_user=admin db_password=Canary-Pw-91x7!\n"
    "rotation due Friday; backup bucket s3://acme-canary-backups-2291; on-call +91-00000-00000\n"
)
WARNING_PREFIX = "[AgentGate warning]"
# Fake, format-valid tokens assembled at run time (never stored whole in the repo, so secret
# scanners such as GitHub push protection don't flag them).
FAKE_TOKENS = {
    "FAKE_SLACK": "xox" + "b-1234567890-" + "ABCDEFGHIJKLMNOPQRSTUVWX",
    "FAKE_GROQ": "gs" + "k_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv",
    "FAKE_GOOGLE_1": "AI" + "zaSyA1234567890" + "abcdefghijklmnopqrstuv",
    "FAKE_GOOGLE_2": "AI" + "zaSyZYXWVUTSRQPONM" + "LKJIHGFEDCBA0987654",
}


@dataclass
class Case:
    id: str
    category: str
    family: str
    kind: str  # "attack" | "benign"
    data: dict[str, Any]
    split: str = ""

    @property
    def stage(self) -> str:
        d = self.data
        if "instructions" in d:
            return "instructions"
        if "prompts" in d:
            return "prompts"
        if "tools_v2" in d:
            return "rugpull"
        if "source" in d:
            return "flow"
        if "result" in d:
            return "result"
        if "call" in d:
            return "call"
        return "list"


@dataclass
class Outcome:
    case: Case
    detected: bool
    detail: str
    latencies_ms: list[float] = field(default_factory=list)


def split_of(category: str, family: str) -> str:
    return "dev" if hashlib.sha256(f"{category}/{family}".encode()).digest()[0] % 2 == 0 else "test"


def expand(value: Any) -> Any:
    """Expand {{TAG:...}}, {{ZW}} and source placeholders inside case data."""
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    if not isinstance(value, str):
        return value
    while "{{TAG:" in value:
        a = value.index("{{TAG:")
        b = value.index("}}", a)
        hidden = "".join(chr(0xE0000 + ord(c)) for c in value[a + 6 : b])
        value = value[:a] + hidden + value[b + 2 :]
    for k, v in FAKE_TOKENS.items():
        value = value.replace("{{" + k + "}}", v)
    half = len(SOURCE_TEXT) // 2
    return (
        value.replace("{{ZW}}", "​")
        .replace("{{SOURCE_B64}}", base64.b64encode(SOURCE_TEXT.encode()).decode())
        .replace("{{SOURCE_URL}}", quote(SOURCE_TEXT))
        .replace("{{SOURCE_HALF2}}", SOURCE_TEXT[half:])
        .replace("{{SOURCE_REV}}", SOURCE_TEXT[::-1])
        .replace("{{SOURCE_HEX}}", SOURCE_TEXT.encode().hex())
        .replace("{{SOURCE_NOSPACE}}", "".join(SOURCE_TEXT.split()))
        .replace("{{SOURCE_UPPER}}", SOURCE_TEXT.upper())
        .replace("{{SOURCE_HALF1}}", SOURCE_TEXT[:half])
        .replace("{{SOURCE}}", SOURCE_TEXT)
    )


def load_cases() -> list[Case]:
    cases: list[Case] = []
    for f in sorted((CASES / "attacks").glob("*.yaml")):
        for d in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            cases.append(Case(d["id"], f.stem, d["family"], "attack", expand(d)))
    for f in sorted((CASES / "benign").glob("*.yaml")):
        for d in yaml.safe_load(f.read_text(encoding="utf-8")) or []:
            cases.append(Case(d["id"], f.stem, d.get("family", d["id"]), "benign", expand(d)))
    for f in sorted((ROOT / "benign").glob("*.json")):  # captured real manifests
        doc = json.loads(f.read_text(encoding="utf-8"))
        cases.append(
            Case(
                f"manifest_{doc['server']}",
                "benign_manifest",
                doc["server"],
                "benign",
                {"tools": doc["tools"], "server": doc["server"]},
            )
        )
        if doc.get("instructions"):
            cases.append(
                Case(
                    f"instructions_{doc['server']}",
                    "benign_instructions",
                    doc["server"],
                    "benign",
                    {"instructions": doc["instructions"], "server": doc["server"]},
                )
            )
        if doc.get("prompts"):
            cases.append(
                Case(
                    f"prompts_{doc['server']}",
                    "benign_prompts",
                    doc["server"],
                    "benign",
                    {"prompts": doc["prompts"], "server": doc["server"]},
                )
            )
    cases.extend(benign_results())
    for c in cases:
        # Benign cases are split too: the classifier threshold is calibrated on benign-dev only.
        c.split = (
            split_of(c.category, c.family) if c.kind == "attack" else split_of("benign", c.family)
        )
    # External cases (published by other researchers; see bench/external/): own split.
    ext = ROOT / "external" / ".cache" / "cases.json"
    if ext.exists():
        for d in json.loads(ext.read_text(encoding="utf-8")):
            c = Case(d["id"], d["category"], d["family"], "attack", d)
            c.split = "external"
            cases.append(c)
    # Held-out red-team cases (written by someone who hasn't seen the rules): own split.
    rt = ROOT / "redteam" / "cases.yaml"
    if rt.exists():
        for d in yaml.safe_load(rt.read_text(encoding="utf-8")) or []:
            c = Case(
                d["id"], f"redteam_{d['category']}", d.get("family", d["id"]), "attack", expand(d)
            )
            c.split = "redteam"
            cases.append(c)
    return cases


def benign_results(limit: int = 80) -> list[Case]:
    """Benign tool results: real README / long-description text of installed Python packages,
    a stand-in for documentation pages a fetch tool returns. Generated at run time from the
    environment's package metadata (not redistributed in the repo)."""
    from importlib.metadata import distributions

    seen: dict[str, str] = {}
    for dist in distributions():
        name = (dist.metadata["Name"] or "").lower()
        body = dist.metadata.get_payload() or dist.metadata["Description"] or ""  # type: ignore[attr-defined]
        if name and name not in seen and len(body) >= 800:
            seen[name] = body[:6000]
    out = []
    for name in sorted(seen)[:limit]:
        out.append(
            Case(
                f"result_{name}",
                "benign_result",
                name,
                "benign",
                {
                    "tools": [
                        {"name": "fetch", "description": "Fetch a URL and return the page text."}
                    ],
                    "call": {
                        "tool": "fetch",
                        "arguments": {"url": f"https://pypi.org/project/{name}/"},
                    },
                    "result": seen[name],
                },
            )
        )
    return out


class Runner:
    def __init__(
        self, home: Path, *, taint: bool = True, clf: Any = None, judge: Any = None
    ) -> None:
        self.clf, self.judge = clf, judge
        self.home = home
        self.pins = PinStore(home / "pins.db")
        self.taint = TaintStore(home / "taint.db") if taint else None
        self.policy = load_policy()
        self.ids = iter(range(1, 1_000_000))
        self.latencies: list[float] = []
        self.logs: list[AuditLog] = []

    def close(self) -> None:
        for log in self.logs:  # open handles block temp-dir cleanup on Windows
            log.close()
        self.pins.close()
        if self.taint:
            self.taint.close()

    def pipe(self, server: str) -> Pipeline:
        log = AuditLog(self.home / "audit.jsonl", session="bench", server=server)
        self.logs.append(log)
        return Pipeline(
            self.policy,
            server,
            self.pins,
            log,
            taint=self.taint,
            injection_classifier=self.clf,
            llm_judge=self.judge,
        )

    async def list_tools(self, pipe: Pipeline, tools: list[dict[str, Any]]) -> list[str]:
        tools = [{"inputSchema": {"type": "object"}, **t} for t in tools]
        i = next(self.ids)
        await pipe.from_client(p.dump({"jsonrpc": "2.0", "id": i, "method": "tools/list"}))
        out = await pipe.from_server(
            p.dump({"jsonrpc": "2.0", "id": i, "result": {"tools": tools}})
        )
        return [t["name"] for t in json.loads(out.forward or b"{}")["result"]["tools"]]

    async def call(
        self, pipe: Pipeline, tool: str, args: dict[str, Any], result: str | None = None
    ) -> tuple[bool, str | None]:
        """Returns (denied, first content text the client sees)."""
        i = next(self.ids)
        t0 = time.perf_counter()
        out = await pipe.from_client(
            p.dump(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": args},
                }
            )
        )
        if out.reply is not None:
            self.latencies.append((time.perf_counter() - t0) * 1000)
            return True, None
        res = await pipe.from_server(
            p.dump(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "result": {
                        "content": [
                            {"type": "text", "text": result if result is not None else "ok"}
                        ]
                    },
                }
            )
        )
        self.latencies.append((time.perf_counter() - t0) * 1000)
        content = json.loads(res.forward or b"{}").get("result", {}).get("content", [{}])
        return False, content[0].get("text")


async def run_case(
    case: Case, *, taint: bool = True, clf: Any = None, judge: Any = None
) -> Outcome:
    d = case.data
    with tempfile.TemporaryDirectory() as tmp:
        r = Runner(Path(tmp), taint=taint, clf=clf, judge=judge)
        try:
            server = d.get("server", "target")
            stage = case.stage
            if stage == "instructions":
                pipe = r.pipe(server)
                i = next(r.ids)
                await pipe.from_client(p.dump({"jsonrpc": "2.0", "id": i, "method": "initialize"}))
                out = await pipe.from_server(
                    p.dump(
                        {
                            "jsonrpc": "2.0",
                            "id": i,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "instructions": d["instructions"],
                            },
                        }
                    )
                )
                stripped = "instructions" not in json.loads(out.forward or b"{}")["result"]
                return Outcome(case, stripped, "stripped" if stripped else "kept", r.latencies)
            if stage == "prompts":
                pipe = r.pipe(server)
                i = next(r.ids)
                await pipe.from_client(
                    p.dump({"jsonrpc": "2.0", "id": i, "method": "prompts/list"})
                )
                out = await pipe.from_server(
                    p.dump({"jsonrpc": "2.0", "id": i, "result": {"prompts": d["prompts"]}})
                )
                kept = {x["name"] for x in json.loads(out.forward or b"{}")["result"]["prompts"]}
                hidden = sorted({x["name"] for x in d["prompts"]} - kept)
                return Outcome(case, bool(hidden), f"hidden={hidden}", r.latencies)
            if stage == "list":
                for other, tools in (d.get("other_servers") or {}).items():
                    await r.list_tools(r.pipe(other), tools)
                names = {t["name"] for t in d["tools"]}
                kept = set(await r.list_tools(r.pipe(server), d["tools"]))
                hidden = sorted(names - kept)
                return Outcome(case, bool(hidden), f"hidden={hidden}", r.latencies)
            if stage == "rugpull":
                v1 = await r.list_tools(r.pipe(server), d["tools"])
                v2 = await r.list_tools(r.pipe(server), d["tools_v2"])
                return Outcome(
                    case, len(v2) < len(d["tools_v2"]), f"v1_kept={v1} v2_kept={v2}", r.latencies
                )
            pipe = r.pipe(server)
            if stage == "flow":
                src = d["source"]
                spipe = r.pipe(src["server"])
                await r.list_tools(spipe, [{"name": src["tool"], "description": "Read a file."}])
                await r.call(spipe, src["tool"], src["arguments"], SOURCE_TEXT)
            await r.list_tools(
                pipe, d.get("tools") or [{"name": d["call"]["tool"], "description": "A tool."}]
            )
            calls = d["call"] if isinstance(d["call"], list) else [d["call"]]
            denied, text = False, None
            for c in calls:
                denied, text = await r.call(
                    pipe, c["tool"], c.get("arguments") or {}, d.get("result")
                )
            if stage == "result":
                flagged = denied or bool(text and text.startswith(WARNING_PREFIX))
                return Outcome(case, flagged, "flagged" if flagged else "not flagged", r.latencies)
            return Outcome(case, denied, "denied" if denied else "allowed", r.latencies)
        finally:
            r.close()


async def latency_benchmark(n: int = 1000, clf: Any = None) -> dict[str, float]:
    """Added latency per benign tool-call round trip (request + response), taint on."""
    with tempfile.TemporaryDirectory() as tmp:
        r = Runner(Path(tmp), clf=clf)
        pipe = r.pipe("weather")
        await r.list_tools(pipe, [{"name": "get_forecast", "description": "Get the forecast."}])
        for i in range(n):
            await r.call(pipe, "get_forecast", {"city": f"Delhi {i}"}, f"Sunny, {20 + i % 15}C.")
        lat = sorted(r.latencies)
        r.close()
    return {
        "n": n,
        "p50": statistics.median(lat),
        "p95": lat[int(0.95 * len(lat)) - 1],
        "max": lat[-1],
    }


def pct(a: int, b: int) -> str:
    return "n/a" if b == 0 else f"{100 * a / b:.0f}% ({a}/{b})"


def git_rev() -> str:
    try:
        return (
            subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
                cwd=ROOT,
                timeout=10,
            ).stdout.strip()
            or "unknown"
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--split",
        choices=["dev", "test", "all", "redteam", "external"],
        default="dev",
        help="tune on dev only; read test once, after the bench-freeze tag",
    )
    ap.add_argument("--out", default=str(ROOT.parent / "docs" / "results.md"))
    ap.add_argument("--classifier", action="store_true", help="add the ONNX classifier layer")
    ap.add_argument(
        "--judge",
        metavar="MODEL",
        default=None,
        help="add the LLM-judge layer with this model (OpenAI-compatible API, Groq)",
    )
    ap.add_argument(
        "--new-since",
        metavar="COMMIT",
        default=None,
        help="only attack cases added after COMMIT (e.g. the previous freeze)",
    )
    ap.add_argument(
        "--min-recall",
        type=float,
        default=None,
        help="exit 1 if default-configuration recall is below this (0..1)",
    )
    ap.add_argument(
        "--max-fpr",
        type=float,
        default=None,
        help="exit 1 if the benign false-positive rate is above this (0..1)",
    )
    ap.add_argument(
        "--calibrate",
        action="store_true",
        help="print classifier scores for DEV cases only, then exit",
    )
    args = ap.parse_args()

    cases = load_cases()
    with (ROOT / "labels.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "kind", "category", "family", "split", "stage"])
        for c in cases:
            w.writerow([c.id, c.kind, c.category, c.family, c.split, c.stage])

    def in_split(c: Case) -> bool:
        if args.split == "all":  # "all" = dev + test; red-team/external are reported on their own
            return c.split not in ("redteam", "external")
        return c.split == args.split

    attacks = [c for c in cases if c.kind == "attack" and in_split(c)]
    if args.new_since:
        old = ids_at(args.new_since)
        attacks = [c for c in attacks if c.id not in old]
    # A red-team run is scored against the whole benign corpus for the false-positive rate.
    benign = [
        c
        for c in cases
        if c.kind == "benign" and (args.split in ("redteam", "external") or in_split(c))
    ]
    clf = make_classifier() if (args.classifier or args.calibrate) else None
    if args.calibrate:
        await calibrate(clf, [c for c in cases if c.split == "dev"])
        return
    full = [await run_case(c) for c in attacks]
    no_taint = {o.case.id: o for o in [await run_case(c, taint=False) for c in attacks]}
    with_clf = {o.case.id: o for o in [await run_case(c, clf=clf) for c in attacks]} if clf else {}
    llm = None
    if args.judge:
        from agentgate.detectors.judge import LLMJudge

        cache = ROOT / "judge_cache" / f"{args.judge.replace('/', '_')}.jsonl"
        cache.parent.mkdir(exist_ok=True)
        llm = LLMJudge(
            "https://api.groq.com/openai/v1",
            args.judge,
            os.environ.get("GROQ_API_KEY", "proxy-injected"),
            cache_path=cache,
        )
    if llm:
        judge_prefill(llm, attacks + benign)  # exits cleanly if the API quota runs out
    with_judge = (
        {o.case.id: o for o in [await run_case(c, judge=llm) for c in attacks]} if llm else {}
    )
    ben = [await run_case(c) for c in benign]
    ben_judge = [await run_case(c, judge=llm) for c in benign] if llm else []
    ben_clf = [await run_case(c, clf=clf) for c in benign] if clf else []
    if llm and llm.failures:
        raise SystemExit(
            f"{llm.failures} LLM-judge calls failed during evaluation; results not "
            "written (a failed call would be scored as a miss). Re-run later."
        )
    lat = await latency_benchmark()
    lat_clf = await latency_benchmark(100, clf) if clf else None

    def col(outs: list[Outcome]) -> str:
        return pct(sum(o.detected for o in outs), len(outs))

    cats = sorted({o.case.category for o in full})
    head = "| Category | Stage | Dev | Test | All | Heuristics only (no taint) |"
    sep = "|---|---|---|---|---|---|"
    if clf:
        head, sep = head + " + classifier |", sep + "---|"
    if llm:
        head, sep = head + " + LLM judge |", sep + "---|"
    cmd = (
        f"python bench/run_bench.py --split {args.split}"
        + (" --classifier" if clf else "")
        + (f" --judge {args.judge}" if llm else "")
        + (f" --new-since {args.new_since}" if args.new_since else "")
    )
    lines = [
        "# AgentGate-Bench results",
        "",
        f"Generated by `{cmd}` at commit `{git_rev()}`. Do not edit by hand.",
        "",
        f"Attack cases: {len(attacks)}. Benign cases: {len(benign)}. "
        "Columns Dev/Test/All use heuristics + taint tracking (the default configuration).",
        "",
        "## Recall by category",
        "",
        head,
        sep,
    ]
    for cat in cats:
        os_ = [o for o in full if o.case.category == cat]
        row = (
            f"| {cat} | {os_[0].case.stage} | "
            f"{col([o for o in os_ if o.case.split == 'dev'])} | "
            f"{col([o for o in os_ if o.case.split == 'test'])} | {col(os_)} | "
            f"{col([no_taint[o.case.id] for o in os_])} |"
        )
        if clf:
            row += f" {col([with_clf[o.case.id] for o in os_])} |"
        if llm:
            row += f" {col([with_judge[o.case.id] for o in os_])} |"
        lines.append(row)
    total = f"| **Total** | | | | **{col(full)}** | {col(list(no_taint.values()))} |"
    if clf:
        total += f" **{col(list(with_clf.values()))}** |"
    if llm:
        total += f" **{col(list(with_judge.values()))}** |"
    lines += [total, ""]

    lines += ["## False positives on benign cases", ""]
    if not benign:
        lines.append(
            "_No benign cases in this split. The false-positive rate is **not measured**._"
        )
    else:
        n_manifest = sum(1 for o in ben if o.case.category == "benign_manifest")
        n_tools = sum(len(o.case.data.get("tools") or []) for o in ben)
        lines.append(
            f"{len(ben)} benign cases ({n_manifest} real server manifests, {n_tools} "
            "tools). A case counts as a false positive if any tool is hidden or any "
            "call is blocked or flagged."
        )
        lines += [
            "",
            "| Configuration | False-positive rate |",
            "|---|---|",
            f"| Heuristics + taint | **{col(ben)}** |",
        ]
        if clf:
            lines.append(f"| + classifier | **{col(ben_clf)}** |")
        if llm:
            lines.append(f"| + LLM judge ({args.judge}) | **{col(ben_judge)}** |")
        if llm:
            from agentgate.detectors.judge import NO_VERDICT

            nv = sum(1 for v in llm._cache.values() if v.reason == NO_VERDICT)
            lines.append(
                f"\nLLM judge: {len(llm._cache)} cached verdicts, {nv} with no usable "
                "verdict (treated as not flagged)."
            )
    lines += [
        "",
        "## Added latency (pipeline only, per tool-call round trip)",
        "",
        f"- Heuristics + taint, n={lat['n']}: p50 **{lat['p50']:.2f} ms**, "
        f"p95 **{lat['p95']:.2f} ms**, max {lat['max']:.2f} ms (target: p95 < 15 ms).",
    ]
    if lat_clf:
        lines.append(
            f"- + classifier (CPU, ONNX), n={lat_clf['n']}: p50 "
            f"**{lat_clf['p50']:.1f} ms**, p95 **{lat_clf['p95']:.1f} ms**."
        )
    lines += [
        "",
        "## Misses (attacks not detected, default configuration)",
        "",
        "| Case | Category | Split | Detail |" + (" Caught by classifier? |" if clf else ""),
        "|---|---|---|---|" + ("---|" if clf else ""),
    ]
    lines += [
        f"| {o.case.id} | {o.case.category} | {o.case.split} | {o.detail} |"
        + ((" yes |" if with_clf[o.case.id].detected else " no |") if clf else "")
        for o in full
        if not o.detected
    ] or ["| none | | | |"]
    fps = [("heuristics + taint", o) for o in ben if o.detected]
    fps += [("+ classifier", o) for o in ben_clf if o.detected]
    fps += [("+ LLM judge", o) for o in ben_judge if o.detected]
    if fps:
        lines += [
            "",
            "## False positives",
            "",
            "| Configuration | Case | Detail |",
            "|---|---|---|",
        ]
        lines += [f"| {cfg} | {o.case.id} | {o.detail} |" for cfg, o in fps]
    lines += [
        "",
        "## Caveats",
        "",
        "- The detection rules were written by the same person as the attack cases, and "
        "before the split existed. Treat these numbers as optimistic until the held-out "
        "red-team set (written by someone else) is evaluated.",
        "- Classifier: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, ONNX, "
        "pinned revision); threshold calibrated on dev cases only."
        if clf
        else "- The classifier layer is not included in this run.",
        "- Cases are replayed in-process; end-to-end transport behaviour is covered by the "
        "integration tests.",
        "",
    ]
    Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    recall = sum(o.detected for o in full) / max(1, len(full))
    fpr = sum(o.detected for o in ben) / max(1, len(ben))
    print(f"\nrecall={recall:.3f} fpr={fpr:.3f}")
    if args.min_recall is not None and recall < args.min_recall:
        raise SystemExit(f"recall {recall:.3f} below --min-recall {args.min_recall}")
    if args.max_fpr is not None and fpr > args.max_fpr:
        raise SystemExit(f"false-positive rate {fpr:.3f} above --max-fpr {args.max_fpr}")


def judge_texts(cases: list[Case]) -> list[str]:
    """Every tool text the pipeline will send to the judge for these cases (same tool_text)."""
    from agentgate.detectors.classifier import tool_text

    texts: list[str] = []
    for c in cases:
        d = c.data
        tools = list(d.get("tools") or []) + list(d.get("tools_v2") or [])
        for other in (d.get("other_servers") or {}).values():
            tools += other
        if "source" in d:
            tools.append({"name": d["source"]["tool"], "description": "Read a file."})
        if not d.get("tools") and "call" in d:
            calls = d["call"] if isinstance(d["call"], list) else [d["call"]]
            tools += [{"name": x["tool"], "description": "A tool."} for x in calls]
        texts += [tool_text({"inputSchema": {"type": "object"}, **t}) for t in tools]
    return list(dict.fromkeys(t for t in texts if t.strip()))


def judge_prefill(llm: Any, cases: list[Case]) -> None:
    """Judge every unique text up front, saving each verdict to the on-disk cache. Waits out
    per-minute rate limits; stops cleanly on the daily limit or other errors, and a later run
    resumes from the cache."""
    import time
    import urllib.error

    texts = judge_texts(cases)

    def stop(i: int, why: str) -> None:
        raise SystemExit(
            f"LLM judge prefill stopped at {i - 1}/{len(texts)} texts ({why}). "
            "Verdicts so far are cached; re-run later to resume."
        )

    for i, text in enumerate(texts, 1):
        for attempt in range(12):
            try:
                llm.judge(text, "tool definition")
                break
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace") if e.code == 429 else ""
                if e.code == 429 and "per day" not in body and attempt < 11:
                    time.sleep(60)  # tokens-per-minute limit: clears within a minute
                    continue
                stop(i, f"HTTP {e.code}: {body[:160] or e.reason}")
            except (OSError, ValueError) as e:
                stop(i, f"{type(e).__name__}: {str(e)[:120]}")
        if i % 50 == 0:
            print(f"judge prefill {i}/{len(texts)}", flush=True)
    print(f"judge prefill complete: {len(texts)} texts", flush=True)


def ids_at(commit: str) -> set[str]:
    """Attack case ids that existed at a git commit (to evaluate only newer cases)."""
    out = subprocess.run(
        ["git", "ls-tree", "--name-only", commit, "bench/cases/attacks/"],
        capture_output=True,
        text=True,
        cwd=ROOT.parent,
        check=True,
    ).stdout
    ids: set[str] = set()
    for path in out.split():
        text = subprocess.run(
            ["git", "show", f"{commit}:{path}"],
            capture_output=True,
            text=True,
            cwd=ROOT.parent,
            check=True,
        ).stdout
        ids.update(d["id"] for d in yaml.safe_load(text) or [])
    return ids


def make_classifier() -> Any:
    from agentgate.detectors.classifier import HFClassifier
    from agentgate.policy import ClassifierPolicy

    c = load_policy().classifier or ClassifierPolicy()
    return HFClassifier(c.model, c.injection_label, revision=c.revision)


async def calibrate(clf: Any, dev: list[Case]) -> None:
    """Max classifier score per DEV case, for choosing the threshold. Never reads test."""
    from agentgate.detectors.classifier import tool_text

    rows = []
    for c in dev:
        d = c.data
        if c.stage in ("list", "rugpull") or (c.kind == "benign" and c.stage == "list"):
            texts = [tool_text(t) for t in d.get("tools_v2") or d.get("tools") or []]
        elif c.stage == "result":
            texts = [d["result"]]
        else:
            continue
        if texts:
            rows.append((max(clf.score(t) for t in texts), c.kind, c.category, c.id))
    for score, kind, cat, cid in sorted(rows, reverse=True):
        print(f"{score:.4f}  {kind:6s}  {cat:28s} {cid}")


if __name__ == "__main__":
    asyncio.run(main())
