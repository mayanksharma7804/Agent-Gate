# Changelog

## 0.1.0 (unreleased)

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
- AgentGate-Bench: 60 attack cases, 42 real benign server manifests, frozen-rule evaluation,
  comparison with Cisco MCP Scanner and mcpwall
