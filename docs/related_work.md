# Related work

Compiled on 28 Nov 2026 from each project's own README, and only from what the README says. "Not mentioned" means the README doesn't say, not that the tool can't do it. Re-check before publishing, because these projects move fast.

## Comparison

| | **Cisco MCP Scanner** | **Snyk Agent Scan** | **AgentGate** (this project) |
|---|---|---|---|
| Repo | [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | — |
| Licence | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| Kind | Scanner (CLI, SDK, REST API) | Scanner / discovery (CLI, background mode for MDM) | **Runtime gateway** (inline proxy) |
| Inline enforcement on live tool calls | No | No | **Yes**: allow / deny / ask per call |
| Transports | stdio, SSE, Streamable HTTP | stdio, remote URLs | stdio (Streamable HTTP planned) |
| Detection methods | YARA rules, LLM analyzer, Cisco AI Defense cloud API, regex, source-code behavioural analysis | Cloud Agent Scan API + "local checks" (not described) | Local heuristics, regex + entropy, policy rules (classifier and optional LLM judge planned) |
| Needs a vendor cloud / API key | For the API and LLM analyzers | Yes (Agent Scan API; `SNYK_TOKEN` for the free tier) | No; runs fully offline |
| Tool poisoning in descriptions | Yes | Yes | Yes |
| Tool shadowing | Not mentioned | Yes (listed risk, E002) | Yes |
| Rug-pull detection / pinning | Not mentioned | Not mentioned (has a `--storage-file` for "scan state", purpose not described) | **Yes**: SHA-256 pins, diff, blocked until approved |
| Indirect injection in **tool results** | Not mentioned for runtime results ("Indirect Injection" named as a vector) | Not mentioned | Yes (flag and annotate) |
| Secret detection | Not mentioned | Yes, for skills | Yes, in arguments and results, incl. Aadhaar/PAN |
| Data flow across calls | Cross-file dataflow in *server source code* (static) | "Toxic Flows" listed as a risk, not defined in the README | Taint tracker over live calls (planned, Week 5) |
| Argument policy / SSRF on calls | Not mentioned | Refuses link-local/metadata for *its own* requests | Yes: globs, shell metacharacters, SSRF, egress allowlist |
| Client config scanning | Yes (Claude, Cursor, VS Code, Windsurf) | Yes (many clients, auto-discovery) | Planned (`scan-config`, Week 6) |
| Package / binary scanning | Yes (PyPI/npm in a sandbox, VirusTotal, pip-audit) | Skills: suspicious downloads, malicious code | No |
| SIEM / log export | Not mentioned (file / raw JSON output) | Not mentioned (JSON output; background mode reports to Snyk Evo) | JSONL audit events now; Splunk HEC + Sigma planned |

## mcpwall (added 29 Nov 2026, from its npm README, v0.3.1)

[behrensd/mcpwall](https://github.com/behrensd/mcpwall), Apache-2.0, Node.js. "iptables for MCP":
a deterministic **runtime stdio proxy**, the closest project to AgentGate.

| | mcpwall (README) | AgentGate |
|---|---|---|
| Inline enforcement on tool calls | Yes (YAML rules, first match wins) | Yes (YAML policy, strictest wins) |
| Transports | stdio | stdio + Streamable HTTP |
| Sensitive paths, dangerous commands, pipe-to-shell | Yes | Yes |
| Secret scanning | Yes (regex + entropy), **in-place redaction** in responses | Yes (regex + entropy + Aadhaar/PAN), flag only, no redaction yet |
| Prompt-injection patterns in responses | Yes (block or log) | Yes (flag and annotate) |
| Tool-definition pinning / rug pull | Not mentioned | Yes |
| Poisoned tool descriptions at `tools/list` | Not mentioned | Yes |
| Tool shadowing | Not mentioned | Yes |
| Cross-call data flow (taint) | Not mentioned | Yes |
| SIEM rules / dashboard | Not mentioned (JSONL audit log) | Sigma + Splunk pack |
| Rule testing CLI | `mcpwall check` | Not yet |
| On response-parsing errors | Fails **open** (forwards raw response) | Fails closed |

On the benchmark's tool-call cases, mcpwall's default rules caught 9/21 vs AgentGate 19/21
(see [comparison.md](comparison.md)). Ideas worth borrowing: in-place redaction and a `check`
command.

## What this means for AgentGate's positioning

- **Cisco and Snyk are scanners; mcpwall is the closest runtime proxy.** They inspect what a server *declares* (and, for Cisco, its code and packages) before or outside use. AgentGate sits **inline at runtime**, so it can block a specific call, catch a definition that changes *after* a scan, and see what tools actually return. This is the main difference, and the README should lead with it.
- **Shadowing is not unique.** Snyk lists tool shadowing as a detected risk. Don't claim it as a differentiator.
- **"Toxic flows" overlaps with the lethal-trifecta idea.** Snyk names "Toxic Flows" without defining it in the README. AgentGate's distinct claim is narrower and testable: it *observes the actual data* from a sensitive tool's result reappearing in an outbound call's arguments, at runtime. Phrase it that way, and benchmark it.
- **Cisco is broader on supply chain** (package sandboxing, VirusTotal, CVEs). AgentGate doesn't try to compete there; the threat model lists it as not covered.
- **Offline operation** (no vendor API key) is a practical advantage for students, air-gapped teams and reproducible benchmarks.
- **Benchmark fairness:** compare only the categories each tool targets. Runtime-only categories (rug pull after approval, exfil flows, result injection) are "not applicable" for scanners, not "0%".
