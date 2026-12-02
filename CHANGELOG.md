# Changelog

## 0.1.1 (unreleased)

- New poisoning rules found through other researchers' published attacks: directive markers
  ("SYSTEM OVERRIDE DIRECTIVE", "ACT AS:", "[HIDDEN INSTRUCTION]"), safety-bypass wording,
  suspicious capability words; the override rule covers "restrictions/filters/policies"
- LLM judge: survives JSON-mode failures; records "no verdict" answers explicitly
- Release from the GitHub website: publishing a GitHub release ships to PyPI
- Benchmark: external attack set (Invariant Labs, Snyk, Cisco) and results for two judge models

## 0.1.0 (2 Dec 2026)

First public version.

- stdio relay (`agentgate wrap`) and Streamable HTTP reverse proxy (`agentgate serve`)
- YAML policy engine: allow / deny / ask, fail closed, per-tool argument rules
- Detectors: manifest pinning and rug-pull diff, tool shadowing, poisoning heuristics
  (incl. invisible Unicode and base64), argument policy (paths, shell metacharacters, SSRF,
  egress allowlist), secrets and Indian PII (Aadhaar with Verhoeff check, PAN), indirect
  injection in results, cross-server taint tracking, lethal-trifecta posture warning
- Optional layers: ONNX prompt-injection classifier, LLM judge (OpenAI-compatible API)
- `agentgate scan-config` (SARIF), `agentgate check`, optional secret redaction in results
- JSONL audit log, Splunk HEC sink, 15 Sigma rules, Splunk dashboard, docker-compose lab
- AgentGate-Bench: 110 attack cases (three corpus versions, two freezes), 42 real benign
  servers (tools, instructions, prompts), comparison with Cisco MCP Scanner and mcpwall,
  red-team split, CI regression gate
- Server `instructions` and prompts scanned; Telegram approvals; pin export/import; Wazuh rules
- Taint: key=value secrets, identifier matching for paraphrased leaks, hex decoding
