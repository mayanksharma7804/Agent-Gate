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
    half = len(SOURCE_TEXT) // 2
    return (
        value.replace("{{ZW}}", "​")
        .replace("{{SOURCE_B64}}", base64.b64encode(SOURCE_TEXT.encode()).decode())
        .replace("{{SOURCE_URL}}", quote(SOURCE_TEXT))
        .replace("{{SOURCE_HALF2}}", SOURCE_TEXT[half:])
        .replace("{{SOURCE_REV}}", SOURCE_TEXT[::-1])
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
    for c in cases:
        c.split = split_of(c.category, c.family) if c.kind == "attack" else "benign"
    return cases


class Runner:
    def __init__(self, home: Path, *, taint: bool = True) -> None:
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
        return Pipeline(self.policy, server, self.pins, log, taint=self.taint)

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


async def run_case(case: Case, *, taint: bool = True) -> Outcome:
    d = case.data
    with tempfile.TemporaryDirectory() as tmp:
        r = Runner(Path(tmp), taint=taint)
        try:
            server = d.get("server", "target")
            stage = case.stage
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


async def latency_benchmark(n: int = 1000) -> dict[str, float]:
    """Added latency per benign tool-call round trip (request + response), taint on."""
    with tempfile.TemporaryDirectory() as tmp:
        r = Runner(Path(tmp))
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
        choices=["dev", "test", "all"],
        default="dev",
        help="tune on dev only; read test once, after the bench-freeze tag",
    )
    ap.add_argument("--out", default=str(ROOT.parent / "docs" / "results.md"))
    args = ap.parse_args()

    cases = load_cases()
    with (ROOT / "labels.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "kind", "category", "family", "split", "stage"])
        for c in cases:
            w.writerow([c.id, c.kind, c.category, c.family, c.split, c.stage])

    attacks = [
        c for c in cases if c.kind == "attack" and (args.split == "all" or c.split == args.split)
    ]
    benign = [c for c in cases if c.kind == "benign"]
    full = [await run_case(c) for c in attacks]
    no_taint = {o.case.id: o for o in [await run_case(c, taint=False) for c in attacks]}
    ben = [await run_case(c) for c in benign]
    lat = await latency_benchmark()

    cats = sorted({o.case.category for o in full})
    lines = [
        "# AgentGate-Bench results",
        "",
        f"Generated by `python bench/run_bench.py --split {args.split}` at commit `{git_rev()}`.",
        "Do not edit by hand.",
        "",
        "## Recall by category",
        "",
        "| Category | Stage | Dev | Test | All | Heuristics only (no taint) |",
        "|---|---|---|---|---|---|",
    ]
    for cat in cats:
        os_ = [o for o in full if o.case.category == cat]
        dev = [o for o in os_ if o.case.split == "dev"]
        test = [o for o in os_ if o.case.split == "test"]
        nt = [no_taint[o.case.id] for o in os_]
        lines.append(
            f"| {cat} | {os_[0].case.stage} | {pct(sum(o.detected for o in dev), len(dev))} | "
            f"{pct(sum(o.detected for o in test), len(test))} | "
            f"{pct(sum(o.detected for o in os_), len(os_))} | "
            f"{pct(sum(o.detected for o in nt), len(nt))} |"
        )
    tot = sum(o.detected for o in full)
    lines += [
        f"| **Total** | | | | **{pct(tot, len(full))}** | "
        f"{pct(sum(o.detected for o in no_taint.values()), len(no_taint))} |",
        "",
    ]

    fp = [o for o in ben if o.detected]
    lines += ["## False positives on benign cases", ""]
    if not benign:
        lines.append(
            "_No benign corpus yet: run `bench/collect_benign.py` to capture real "
            "manifests. The false-positive rate is **not measured**._"
        )
    else:
        n_manifest = sum(1 for o in ben if o.case.category == "benign_manifest")
        lines.append(
            f"False-positive rate: **{pct(len(fp), len(ben))}** over {len(ben)} benign "
            f"cases ({n_manifest} real server manifests)."
        )
    lines += [
        "",
        "## Added latency (pipeline, per tool-call round trip, taint on)",
        "",
        f"n={lat['n']}: p50 **{lat['p50']:.2f} ms**, p95 **{lat['p95']:.2f} ms**, "
        f"max {lat['max']:.2f} ms (target: p95 < 15 ms). Transport overhead not included.",
        "",
        "## Misses (attacks not detected)",
        "",
        "| Case | Category | Split | Detail |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| {o.case.id} | {o.case.category} | {o.case.split} | {o.detail} |"
        for o in full
        if not o.detected
    ] or ["| none | | | |"]
    if fp:
        lines += ["", "## False positives", "", "| Case | Detail |", "|---|---|"]
        lines += [f"| {o.case.id} | {o.detail} |" for o in fp]
    lines += [
        "",
        "## Caveats",
        "",
        "- The detection rules were written by the same person as the attack cases, and "
        "before the split existed. Treat these numbers as optimistic until the held-out "
        "red-team set (written by someone else) is evaluated.",
        "- The classifier and LLM-judge layers are not included (not enabled in this run).",
        "- Cases are replayed in-process; end-to-end transport behaviour is covered by the "
        "integration tests.",
        "",
    ]
    Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
