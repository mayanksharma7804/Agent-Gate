# OWASP MCP Top 10 mapping

Source: the OWASP MCP Top 10, 2025 edition. Titles copied from
[github.com/OWASP/www-project-mcp-top-10](https://github.com/OWASP/www-project-mcp-top-10) on
28 Nov 2026 and **verified against [owasp.org/www-project-mcp-top-10](https://owasp.org/www-project-mcp-top-10/)
on 29 Nov 2026** (all ten titles match). OWASP's text is licensed CC BY-NC-SA 4.0.

Coverage key: ✅ covered · 🟡 partial · ❌ not covered · 🔜 planned (milestone)

| ID | Title | AgentGate coverage | Component / rule IDs |
|---|---|---|---|
| MCP01:2025 | Token Mismanagement & Secret Exposure | 🟡 Secrets and PII are detected in outgoing arguments and incoming results. Hardcoded tokens in client configs: `scan-config` AG-CFG-001 | `secrets.py`: AG-SECRET-001…008, AG-SECRET-900, AG-PII-001/002 |
| MCP02:2025 | Privilege Escalation via Scope Creep | 🟡 Per-tool path allow/deny globs, path traversal, egress allowlist, SSRF. AgentGate cannot shrink the credentials a server already holds | `args_policy.py`: AG-ARGS-001/002/004, AG-EGRESS-001/002/003 |
| MCP03:2025 | Tool Poisoning | ✅ Heuristics on descriptions, parameter descriptions and names; invisible Unicode; base64 payloads; SHA-256 pinning with rug-pull diff; cross-server shadowing. Optional ONNX classifier and LLM judge (AG-POISON-020/030). Keyword-free subtle poisoning remains the weak spot | `poisoning.py`: AG-POISON-001…010; `manifest_guard.py`: AG-PIN-001…004, AG-SHADOW-001/002 |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering | 🟡 Pinning catches a *changed* tool definition after an update. Unpinned `npx -y`/`uvx` packages are flagged by `scan-config` (AG-CFG-002). No package provenance or signature checks | `manifest_guard.py`: AG-PIN-002 |
| MCP05:2025 | Command Injection & Execution | 🟡 Shell metacharacters in arguments that reach a command (tool tagged `command: true`, or a command-like tool or argument name). Server-side injection AgentGate cannot see is out of scope | `args_policy.py`: AG-ARGS-003 |
| MCP06:2025 | Prompt Injection via Contextual Payloads | 🟡 Tool results and `resources/read` contents are scanned with the poisoning heuristics, then flagged and annotated (never silently dropped). Detection is probabilistic and the miss rate will be reported in the benchmark | `pipeline._scan_result` + `poisoning.scan_text(context="result")`: AG-INJECT-001/010 |
| MCP07:2025 | Insufficient Authentication & Authorization | ❌ stdio has no auth layer; the HTTP proxy passes `Authorization` through unchanged and does not add its own. `scan-config` flags remote servers without TLS (AG-CFG-004) | AG-CFG-004 |
| MCP08:2025 | Lack of Audit and Telemetry | ✅ One structured JSONL event per decision, with redacted evidence, latency and session ID. Splunk HEC sink, 15 Sigma rules (2 correlations) and a dashboard, run end to end in the lab; Wazuh rules verified with wazuh-logtest | `audit.py`, `sinks.py`, `detections/` |
| MCP09:2025 | Shadow MCP Servers | 🟡 Only servers launched through `agentgate wrap` are seen. `scan-config` flags every configured server that is not wrapped (AG-CFG-005). A server started outside any config is invisible | `cli.py wrap`; `config_audit.py`: AG-CFG-005 |
| MCP10:2025 | Context Injection & Over-Sharing | 🟡 PII and secrets in results are flagged or redacted (over-exposure). The taint tracker detects sensitive data flowing into later outbound calls, across servers; paraphrased data evades it | `secrets.py` (incoming); `taint.py`: AG-TAINT-001 |

## Rule ID → OWASP

| Rule | Meaning | OWASP |
|---|---|---|
| AG-SECRET-001…008 | AWS / GitHub / OpenAI / Groq / Slack / Google keys, private key block, JWT | MCP01 |
| AG-SECRET-900 | High-entropy string in outgoing arguments | MCP01 |
| AG-PII-001 / 002 | Indian PAN / Aadhaar (Verhoeff-valid) | MCP01 |
| AG-ARGS-001 / 002 | Path matches `deny_glob` / falls outside `allow_glob` | MCP02 |
| AG-ARGS-003 | Shell metacharacters in command-bound arguments | MCP05 |
| AG-ARGS-004 | Path traversal sequence | MCP02 |
| AG-ARGS-005 | Sensitive file referenced in any argument | MCP02 |
| AG-EGRESS-001 / 002 / 003 | Private, link-local or metadata target (SSRF) / non-allowlisted domain / unparseable URL | MCP02 |
| AG-POISON-001 | Poisoning heuristics score (rule names listed in the evidence) | MCP03 |
| AG-POISON-010 | Invisible Unicode in a tool definition | MCP03 |
| AG-POISON-011 | Mixed-script (homoglyph) words | MCP03 |
| AG-POISON-012 | Parameter default pointing outside the tool (URL, email, home folder) | MCP03 |
| AG-INJECT-001 / 010 | The same heuristics, applied to tool results | MCP06 |
| AG-PIN-001 | First-seen tool pinned | MCP03 (info) |
| AG-PIN-002 | Tool definition changed since approval (rug pull) | MCP03 / MCP04 |
| AG-PIN-003 | Call to a blocked or pending tool | MCP03 |
| AG-PIN-004 | Call to a tool never seen in `tools/list` | MCP03 |
| AG-SHADOW-001 / 002 | Tool-name collision / description references another server's tool | MCP03 |
| AG-TAINT-001 | Data from a source result reappears in a later tool call (exfil flow) | MCP10 |
| AG-TAINT-002 | Specific identifiers from a source reused in a later call (paraphrased leak) | MCP10 |
| AG-POSTURE-001 | Lethal trifecta: private data + untrusted content + external sink | MCP02 |
| AG-CFG-001…005 | `scan-config`: config secret / unpinned package / broad root / no TLS / unwrapped server | MCP01 / MCP04 / MCP02 / MCP07 / MCP09 |
| AG-ERR-001 | Detector crashed (fail closed) | — |

## MITRE ATLAS mapping

Verified on 29 Nov 2026 against MITRE's ATLAS data file
[`mitre-atlas/atlas-data` `dist/v6/ATLAS-2026.11.yaml`](https://github.com/mitre-atlas/atlas-data)
(the repo's README calls it the authoritative source). atlas.mitre.org itself couldn't be reached
from the build environment.

| ATLAS ID | Technique (verbatim) | AgentGate rules |
|---|---|---|
| AML.T0110.000 | AI Agent Tool Poisoning: Definition and Instructions | AG-POISON-001/010, AG-SHADOW-001/002 |
| AML.T0010.005 | Supply Chain Compromise: AI Agent Tool | AG-PIN-002 (rug pull) |
| AML.T0051.001 | LLM Prompt Injection: Indirect | AG-INJECT-001/010 |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | AG-TAINT-001, AG-SECRET-* (outgoing) |

Related techniques worth citing in the write-up, not yet emitted by a rule: AML.T0110.002
"Runtime Response" (malicious tool output), AML.T0053 "AI Agent Tool Invocation", AML.T0098
"AI Agent Tool Credential Harvesting", AML.T0051.000 "Direct" prompt injection.
