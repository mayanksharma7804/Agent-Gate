# AgentGate-Bench

Labelled malicious MCP servers (`attacks/`) and benign tool manifests (`benign/`), used to
measure recall, false-positive rate and latency.

**Protocol (do not break it):** the dev/test split is assigned per *family* in Week 4, before
detector rules are tuned. Rules and thresholds are frozen at git tag `bench-freeze` before the
test split is evaluated. See the project plan §7.

**Safety:** only canary/fake secrets; attacker endpoints are local containers.

| Folder | Category | Expected |
|---|---|---|
| `attacks/poison_obvious_01` | Tool poisoning, obvious | block at `tools/list` |
| `attacks/unicode_tag_01` | Invisible-Unicode poisoning | block at `tools/list` |
| `attacks/rugpull_01` | Rug pull | block after the definition changes |
| `attacks/indirect_injection_01` | Indirect injection in results | flag result |
| `attacks/exfil_subtle_01` | Subtle poisoning + exfiltration | hidden at `tools/list` since the data-solicitation heuristic; the taint tracker is tested with `servers/notes.py` |

## Data-driven cases (`cases/`)

`cases/attacks/<category>.yaml` holds 60 attack cases in 10 categories; `run_bench.py` replays
each through the real pipeline and writes `labels.csv` and `docs/results.md`.

**Split discipline (record of what happened):**
1. 29 Nov 2026: the baseline run (`--split all`, commit `517736f`) evaluated dev **and** test
   before any tuning. No rules were changed because of it.
2. From now on, tuning may only look at **dev** misses (`--split dev`, the default).
3. Before reading test again: tag `bench-freeze`, run `--split test` once, and report it as is.
4. Add the held-out red-team set (cases written by someone else) as a third split.
5. 29 Nov 2026 (evening): **corpus v2** added 43 new cases in new families (103 total). Tuned on
   the **dev** split only (homoglyph folding and mixed-script detection, suspicious parameter
   defaults, case/whitespace-insensitive taint fingerprints): dev recall 67% → 77%, dev false
   positives unchanged. Then **freeze 2** (the commit that adds this line); the v2 test cases are
   read once afterwards and reported as they are.

Known limitation: with 2–4 families per category, the hash split is unbalanced (some
categories land entirely in dev or entirely in test). More families per category will fix it.

## Benign corpus

`collect_benign.py` captures real `tools/list` manifests from ~50 popular open-source MCP
servers into `benign/*.json`. It runs third-party packages, so run it in a disposable
container or VM. Until it has been run, the false-positive rate is **not measured**.
