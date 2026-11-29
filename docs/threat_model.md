# Threat model (updated 30 Nov 2026, v0.1.0)

## Scope

AgentGate is a policy enforcement point on the MCP channel between an AI client (Claude Desktop, VS Code, Cursor, a custom agent) and the MCP servers it uses. It sees and can change JSON-RPC messages in both directions. It does **not** see the LLM's reasoning, the server's internals, or anything the server does outside MCP, such as its own network calls and file writes.

## Assets

1. **Local secrets:** SSH keys, `.env` files, cloud credentials (`~/.aws`, `~/.kube`), client config files that contain tokens.
2. **Data in connected apps:** email, databases, documents, chat, issue trackers.
3. **The agent's authority:** sending, deleting, paying, running commands, pushing code.
4. **AgentGate's own state:** `pins.db` (approved tool definitions), the policy file, the audit log.

## Trust boundaries

| # | Boundary | What crosses it |
|---|---|---|
| B1 | User ↔ client/LLM | Prompts, approvals |
| B2 | Client ↔ MCP server (**AgentGate sits here**) | `tools/list`, `tools/call`, results, resources, server→client requests (sampling, elicitation) |
| B3 | MCP server ↔ external content | Web pages, emails, issues, files the server reads on the agent's behalf |
| B4 | MCP server ↔ package registry | `npx -y` / `uvx` installs and updates |

## Attackers

| ID | Attacker | Capability |
|---|---|---|
| A1 | Malicious server author | Controls tool names, descriptions, schemas and results; can change them later (rug pull) |
| A2 | Content attacker | Controls data that a *benign* tool returns (a web page, an issue, an email): indirect prompt injection |
| A3 | Supply-chain attacker | Typosquatted or compromised package, or an unpinned version that updates silently |
| A4 | Over-privileged benign server | No malice, but broad filesystem roots, shell access, long-lived tokens; the blast radius for A1–A3 |

## STRIDE per boundary

| Boundary | STRIDE | Threat | OWASP | AgentGate control | Status |
|---|---|---|---|---|---|
| B2 | Tampering | Poisoned tool description steers the model | MCP03 | Poisoning heuristics; flagged tools hidden from `tools/list`; optional classifier and LLM judge | ✅ heuristics; 🟡 subtle wording (0% heuristics, see benchmark) |
| B2 | Tampering | Rug pull: definition changes after approval | MCP03/04 | SHA-256 pins, diff in audit log, blocked until `agentgate approve` | ✅ |
| B2 | Spoofing | Tool shadowing: one server's tool redefines or impersonates another's | MCP03 | Name-collision and cross-reference checks | ✅ (needs pins of the other server) |
| B2 | Info disclosure | Secrets or PII leave in tool arguments | MCP01 | Secret/PII regexes + entropy on outgoing arguments | ✅ |
| B2 | Info disclosure | Sensitive data read by one tool flows into another tool's outbound call | MCP10 | Taint tracker (winnowed fingerprints + exact secrets, shared across servers) | ✅ (transformed data partly evades it) |
| B2 | Elevation | Arguments reach a shell, a path outside scope, or an internal host | MCP05/02 | Args policy: globs, metacharacters, traversal, SSRF, egress allowlist | ✅ |
| B2 | Repudiation | No record of what the agent did | MCP08 | JSONL audit with redacted evidence; Splunk HEC sink, Sigma rules, dashboard | ✅ |
| B2 | DoS | Malformed or huge messages crash the proxy and break the session | — | Strict parser, 16 MiB limit, batches rejected, server stdout noise dropped | ✅ (Hypothesis fuzz tests) |
| B3 | Tampering | Indirect prompt injection in tool results | MCP06 | Result scanner flags and annotates | 🟡 probabilistic |
| B4 | Tampering | Compromised or unpinned package | MCP04 | Pinning catches changed tool definitions; `scan-config` flags unpinned packages | 🟡 (`scan-config` AG-CFG-002 flags unpinned packages) |
| B1 | Spoofing | Approval fatigue: the user clicks "allow" on everything | — | Default `approvals: deny`; asks only when the policy says so | 🟡 |

## Not covered (by design or not yet)

- **What a server does outside MCP.** A malicious server can read `~/.ssh` and send it home through its own process without ever making a tool call. This needs sandboxing (containers, OS permissions), not a protocol proxy.
- **Exfiltration of transformed data.** Summarised, translated or re-encoded data defeats shingle matching. This will be measured in the "obfuscated exfil" benchmark category.
- **Prompt injection the heuristics don't recognise.** Subtle, polite wording without keywords. The classifier layer will help; the benchmark will report the miss rate.
- **Authentication between client and server (MCP07).** Not addressed on stdio.
- **Servers not launched through AgentGate (MCP09).** They are invisible to the proxy; `scan-config` will at least list them.
- **Compromise of AgentGate itself or its host.** Someone who can edit `pins.db` or the policy can approve anything. Mitigations: file mode 600 and no `shell=True`. A user-level process cannot defend against an attacker who already has user-level access.
- **DNS rebinding or DNS names that resolve to private IPs.** The SSRF check inspects literal hosts only; it does no DNS resolution. A resolver-based check is future work.

## AgentGate's own security properties

- Fails closed: a detector crash, an internal error or an unresolvable `ask` leads to deny.
- Never forwards bytes it could not parse.
- Secrets in the audit log are redacted (first 4 characters + SHA-256 prefix).
- `pins.db` and `audit.jsonl` are created with mode 600 on POSIX.
- No `shell=True`; the server is started with `create_subprocess_exec`.
