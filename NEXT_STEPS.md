# Where we stopped (28 Nov 2026)

## Done
- Scaffold: pyproject (PyPI name `agentgate-mcp`, since `agentgate` is taken), CI, ruff, strict mypy, pytest
- stdio relay, JSON-RPC framing, fail-closed errors, JSONL audit log
- Policy engine (allow/deny/ask), manifest pinning + rug-pull diff + shadowing,
  poisoning heuristics, args policy (globs/SSRF/shell), secrets + Aadhaar/PAN, result scanner
- 4 attack servers in bench/attacks, 2 benign toy servers
- 38 tests passing (unit + end-to-end with the official MCP client)

- docs/owasp_mapping.md and docs/threat_model.md (Week 0)
- docs/related_work.md (Cisco MCP Scanner and Snyk Agent Scan, from their READMEs)
- 29 Nov evening: taint key=value secrets + token matching; intent heuristics (negation-aware);
  Telegram approvals; pin export/import (team allowlist); Wazuh rules verified with wazuh-logtest;
  server instructions + prompts scanned; corpus v3 (instructions/prompt poisoning, 110 cases);
  benign corpus now includes real instructions (7) and prompts (8). Dev: 86% recall, 3.0% FPR
- Corpus v2 (103 cases), freeze 2 (c69015d): unseen v2 test recall 50% vs dev 77%; post-freeze-2
  fixes (IPv4 shorthand, sensitive-file args, hex taint, narrower defaults rule)
- Red-team kit (bench/redteam/README.md, --split redteam); CI benchmark gate; CONTRIBUTING;
  article and LinkedIn drafts (docs/article_draft.md, docs/posts_draft.md)
- Real-LLM demo (docs/demo.md): canary leaked 6/7 unprotected, 0/7 with AgentGate
- LLM-judge layer, ONNX classifier, `agentgate check`, result redaction, 95% detector coverage, v0.1.0 prepared
- Three-way comparison with Cisco MCP Scanner and mcpwall (docs/comparison.md); mcpwall in related work
- Frozen benchmark run: 77% recall, 5% FPR on 42 real servers + docs, 0.26 ms p95; error analysis written
- ONNX classifier backend (Apache-2.0 model, pinned); dev calibration; manifest scanning opt-in
- AgentGate-Bench: 60 attack cases, run_bench.py, baseline results (77% recall, 0.19 ms p95)
- Splunk lab run end to end: 10 of 12 searches fire incl. both correlations (pySigma temporal bug patched)
- Splunk HEC sink, 15 Sigma rules (incl. 2 correlations) -> SPL, dashboard, docker lab
- MITRE ATLAS IDs on findings (verified against atlas-data 2026.11)
- Classifier layer (pluggable; real HF model untested here: huggingface.co is blocked)
- Streamable HTTP proxy (`agentgate serve`), e2e tested in JSON and SSE modes
- Hypothesis fuzz tests: random bytes and malformed JSON-RPC never crash the pipeline
- `agentgate scan-config` (D7): AG-CFG-001..005, SARIF 2.1.0 output; config paths need re-checking per client docs
- Lethal-trifecta posture warning (AG-POSTURE-001)
- End-to-end exfil test across two wrapped servers (bench/attacks/exfil_subtle_01)
- D6 taint tracker: winnowed fingerprints + exact secrets in a shared SQLite store, so flows are
  caught across servers (separate wrap processes); URL/base64 decoding before matching

## Next
00. RESUME HERE: LLM-judge evaluation, now resumable across days.
    Groq free tier = 200k tokens/day for gpt-oss-120b; the full run needs ~335k (725 unique
    tool texts), so it spans ~2 days. run_bench.py prefills verdicts into
    bench/judge_cache/openai_gpt-oss-120b.jsonl and stops cleanly when the quota runs out;
    it refuses to write results if any judge call failed. Each session: re-run
      GROQ_API_KEY=proxy-injected python bench/run_bench.py --split all \
        --judge openai/gpt-oss-120b --out docs/results_judge.md
    and commit the cache. When the prefill completes, add the judge column to README,
    results, error analysis and the article draft (label it post-freeze).
0. v0.1.0 release: version bumped, CHANGELOG written, wheel verified. To publish: add a PyPI
   trusted publisher (repo Agent-Gate, workflow release.yml, environment pypi), then
   `git tag v0.1.0 && git push origin v0.1.0` (tag pushes are blocked from the cloud session)
1. (done: `agentgate check`, results.secrets: redact) Next idea: an LLM-judge layer for subtle poisoning
2. (done: regex fix, post-freeze FPR 4%) Consider reversed-text fingerprints and an LLM judge
   for subtle poisoning; measure only on the held-out red-team set from now on
3. Push the bench-freeze tag yourself (the session's git proxy refused tag pushes):
   git tag -a bench-freeze ba3c71f -m 'freeze' && git push origin bench-freeze
3b. scan-config paths: Claude Code verified (code.claude.com docs, incl. per-project servers in
    ~/.claude.json). Claude Desktop / VS Code / Cursor / Windsurf docs weren't reachable from the
    session (hosts not allowed); re-check when online.
3c. Dockerfile (central HTTP gateway) written but NOT build-tested yet: Docker Hub returned 429
    for python:3.12-slim on 29 Nov. Retry: docker build -t agentgate .
4. Held-out red-team cases from a friend (the next clean measurement)
5. Snyk Agent Scan comparison needs a SNYK_TOKEN (cloud API); Cisco comparison done
