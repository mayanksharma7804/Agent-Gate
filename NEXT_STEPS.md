# Where we stopped (28 Nov 2026)

## Done
- Scaffold: pyproject (PyPI name `agentgate-mcp`, since `agentgate` is taken), CI, ruff, strict mypy, pytest
- stdio relay, JSON-RPC framing, fail-closed errors, JSONL audit log
- Policy engine (allow/deny/ask), manifest pinning + rug-pull diff + shadowing,
  poisoning heuristics, args policy (globs/SSRF/shell), secrets + Aadhaar/PAN, result scanner
- 4 attack servers in bench/attacks, 2 benign toy servers
- 38 tests passing (unit + end-to-end with the official MCP client)

- docs/owasp_mapping.md and docs/threat_model.md (Week 0)

## Next
1. docs/related_work.md: read the real READMEs of Cisco MCP Scanner, Snyk Agent Scan and mcpwall
   (not from memory) and write a does / doesn't-do table
2. Verify MITRE ATLAS technique IDs on atlas.mitre.org and fill the `atlas` field of findings
3. D6 taint tracker (Week 5), then the HTTP proxy, scan-config, Splunk pack, benchmark
