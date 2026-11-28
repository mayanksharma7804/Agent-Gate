# Where we stopped (28 Nov 2026)

## Done
- Scaffold: pyproject (PyPI name `agentgate-mcp`, since `agentgate` is taken), CI, ruff, strict mypy, pytest
- stdio relay, JSON-RPC framing, fail-closed errors, JSONL audit log
- Policy engine (allow/deny/ask), manifest pinning + rug-pull diff + shadowing,
  poisoning heuristics, args policy (globs/SSRF/shell), secrets + Aadhaar/PAN, result scanner
- 4 attack servers in bench/attacks, 2 benign toy servers
- 38 tests passing (unit + end-to-end with the official MCP client)

## Next
1. docs/owasp_mapping.md: use the official 2025 list (from github.com/OWASP/www-project-mcp-top-10):
   MCP01 Token Mismanagement & Secret Exposure · MCP02 Privilege Escalation via Scope Creep ·
   MCP03 Tool Poisoning · MCP04 Software Supply Chain Attacks & Dependency Tampering ·
   MCP05 Command Injection & Execution · MCP06 Prompt Injection via Contextual Payloads ·
   MCP07 Insufficient Authentication & Authorization · MCP08 Lack of Audit and Telemetry ·
   MCP09 Shadow MCP Servers · MCP10 Context Injection & Over-Sharing
2. docs/threat_model.md, docs/related_work.md (fill from real tool READMEs, not memory)
3. D6 taint tracker (Week 5), then the HTTP proxy, scan-config, Splunk pack, benchmark
