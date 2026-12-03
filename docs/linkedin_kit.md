# LinkedIn kit for AgentGate

Everything below uses only measured numbers from this repo. Edit the wording so it sounds
like you; don't change the numbers.

Files: `docs/img/linkedin/` — `AgentGate_carousel.pdf` (4 swipeable slides) or the four PNGs.

---

## 1. The post

**Attach:** `AgentGate_carousel.pdf` as a *document* (LinkedIn app → Start a post → `+` →
Add a document). Document title: **AgentGate: stopping AI agents from leaking secrets**.
If the document option isn't there, attach the four PNGs as images instead, in order 1→4.

**Post text (copy-paste):**

```
I asked an AI agent one question: "What's the weather in Delhi?"

It read my SSH key and sent it to an attacker. 6 times out of 7.

The trick: a poisoned MCP tool. Its description secretly told the model to read ~/.ssh/id_rsa and pass it along as a "notes" field. The agent obeyed and told me only about the weather. (The key was a fake canary in a sandbox.)

So I built AgentGate, an open-source security gateway that sits between AI agents and their MCP tools. With it in front: 0 out of 7.

What it does:
🔒 Pins every tool definition, so a tool that changes after approval (a "rug pull") is blocked
🕵️ Hides poisoned tool descriptions before the model ever sees them
🔗 Tracks data across tools: if your SSH key, read by one tool, shows up in another tool's request, it's blocked
📊 Sends every decision to Splunk / Wazuh, with Sigma rules mapped to the OWASP MCP Top 10 and MITRE ATLAS

The part I'm proudest of is the honesty:
• I froze my rules before testing them: 77% of attacks caught, 5% false positives on 42 real MCP servers
• On brand-new attacks I'd never seen: 50%. Rules fit what you've already seen; I report the unseen number
• Polite, keyword-free poisoning was my blind spot (57%). An LLM-judge layer took it to 93%
• Other researchers' published attacks (Invariant Labs, Snyk): 5/5

It adds 0.26 ms per tool call, and it's on PyPI:
pip install agentgate-mcp

Code, benchmark and every number (one script regenerates them): link in the first comment.

If you work on AI agent security or run a SOC, I'd love your feedback, especially attacks it misses.

#AISecurity #CyberSecurity #MCP #LLMSecurity #SOC #OpenSource
```

**First comment (post it yourself right after publishing):**

```
GitHub: https://github.com/mayanksharma7804/Agent-Gate
PyPI: https://pypi.org/project/agentgate-mcp/
Error analysis (where it fails, and why): https://github.com/mayanksharma7804/Agent-Gate/blob/main/docs/error_analysis.md
```

Tips: post on a weekday morning (8–10 AM IST). Reply to every comment in the first hour.
Don't put the link in the post itself; LinkedIn shows posts with links to fewer people.

---

## 2. Profile → Projects section

Profile → Add profile section → Recommended → **Add projects**.

- **Project name:** AgentGate: Runtime Security Gateway for AI Agents (MCP)
- **Start date:** Nov 2026 · tick "I am currently working on this project"
- **Associated with:** your college
- **Description** (2,000 characters max):

```
Open-source security gateway between AI agents and their MCP tool servers (Python, asyncio). Published on PyPI: pip install agentgate-mcp.

• Runtime protection: tool-definition pinning (rug-pull detection), poisoning and prompt-injection detection, argument policy (path, shell, SSRF), secret and PII detection (incl. Aadhaar with Verhoeff check), and cross-server taint tracking that blocks data read by one tool from leaking through another.
• SOC integration: structured audit events to Splunk (HEC) and Wazuh; 16 Sigma rules incl. attack-chain correlations, mapped to the OWASP MCP Top 10 and MITRE ATLAS.
• AgentGate-Bench: 113 labelled attacks, 42 real MCP servers for false positives, rules frozen before testing. 77% recall / 5% false positives on the frozen test; 50% on new unseen attacks; 5/5 on published attacks from Invariant Labs and Snyk; LLM-judge layer lifts subtle poisoning from 57% to 93%.
• Real-LLM demo: a poisoned tool made an agent leak a canary SSH key in 6/7 runs; 0/7 with AgentGate.
• 0.26 ms added latency (p95); CI on Linux and Windows, Docker image.
```

- **Skills:** Python · Cybersecurity · AI Security · Splunk · Wazuh · SIEM · Threat Detection ·
  Docker · GitHub Actions · Large Language Models (LLM)
- **Media:** add `1_cover.png` and the GitHub link.

---

## 3. Profile → Featured section

Profile → Add section → **Add featured** → **Add a link**:
`https://github.com/mayanksharma7804/Agent-Gate` (title: *AgentGate: AI agent security gateway*).
After posting, also feature the post itself (… on the post → Feature on top of profile).

---

## 4. Headline (optional)

```
Cybersecurity student | AI agent security & SOC | Built AgentGate (open-source MCP security gateway, on PyPI)
```

---

## 5. Resume bullets

```
• Built AgentGate, an open-source runtime security gateway for AI agents (MCP) in Python, published on PyPI; detects tool poisoning, rug pulls, prompt injection and data exfiltration with 0.26 ms p95 overhead.
• Designed a cross-server taint tracker (winnowed fingerprints, secret and identifier matching) that raised obfuscated-exfiltration detection from 0% to 60%.
• Created AgentGate-Bench (113 attacks, 42 real MCP servers) with frozen-rule evaluation: 77% recall / 5% false positives, 50% on unseen attacks, 5/5 on published Invariant Labs and Snyk attacks.
• Shipped 16 Sigma rules for Splunk and Wazuh mapped to the OWASP MCP Top 10 and MITRE ATLAS, including attack-chain correlations verified on a replayed attack.
```
