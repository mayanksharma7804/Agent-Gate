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
00. RESUME HERE: LLM-judge evaluation. Dev calibration done (bench/calibrate_judge.py):
    gpt-oss-120b caught 9/14 dev tool-definition attacks (3/4 subtle poisoning) and flagged
    3/23 dev benign servers; gpt-oss-safeguard-20b was weaker (7/14, 1/4 subtle).
    29 Nov: the full run hit a 55-min timeout (Groq free-tier rate limits; ~780 judge calls)
    and wrote nothing, because run_bench.py only writes at the end. Before re-running:
      a) persist judge verdicts to a disk cache (e.g. bench/.judge_cache.json, keyed by the
         same hash LLMJudge uses) so a restart resumes instead of starting over;
      b) run without a short timeout:
         GROQ_API_KEY=proxy-injected python bench/run_bench.py --split all \
           --judge openai/gpt-oss-120b --out docs/results_judge.md
    then add the judge column to README, results, error analysis and the article draft
    (docs/article_draft.md has a TODO for it); label it post-freeze.
0. v0.1.0 release: version bumped, CHANGELOG written, wheel verified. To publish: add a PyPI
   trusted publisher (repo Agent-Gate, workflow release.yml, environment pypi), then
   `git tag v0.1.0 && git push origin v0.1.0` (tag pushes are blocked from the cloud session)
1. (done: `agentgate check`, results.secrets: redact) Next idea: an LLM-judge layer for subtle poisoning
2. (done: regex fix, post-freeze FPR 4%) Consider reversed-text fingerprints and an LLM judge
   for subtle poisoning; measure only on the held-out red-team set from now on
3. Push the bench-freeze tag yourself (the session's git proxy refused tag pushes):
   git tag -a bench-freeze ba3c71f -m 'freeze' && git push origin bench-freeze
4. Held-out red-team cases from a friend (the next clean measurement)
5. Snyk Agent Scan comparison needs a SNYK_TOKEN (cloud API); Cisco comparison done
