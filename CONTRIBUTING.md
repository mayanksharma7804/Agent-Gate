# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q && ruff check . && ruff format --check . && mypy
```

## Ground rules

- **Fail closed.** A detector bug must lead to a denial, never to a silent allow.
- **Never log secrets.** Evidence strings go through `findings.redact()`.
- **No `shell=True`**, and no network calls from detectors (the optional LLM judge is the one
  explicit exception, and it's off by default).
- **Benchmark discipline.** Tune detectors on the **dev** split only
  (`python bench/run_bench.py --split dev`). Never tune against the test split or the
  red-team set. CI fails if dev recall drops below 0.70 or the false-positive rate rises above
  0.08.
- New attack cases go in `bench/cases/attacks/<category>.yaml` with a `family`; the family
  decides the dev/test split, so give a new idea a new family.

## Adding a detector

1. Add `src/agentgate/detectors/<name>.py` returning `list[Finding]` with a stable rule ID,
   an OWASP MCP Top 10 ID and, where one fits, a verified MITRE ATLAS ID.
2. Call it from `pipeline.py` through `self._guard(...)` so crashes fail closed.
3. Add positive and negative unit tests; keep detector coverage above 80%.
4. Add a Sigma rule in `detections/sigma/` if it produces a new finding ID, and run
   `detections/build.sh`.

## Security issues

Please don't open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
