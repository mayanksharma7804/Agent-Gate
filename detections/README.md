# Detections (SOC pack)

AgentGate writes one JSON event per decision (`~/.agentgate/audit.jsonl`), and can also ship
them to Splunk HEC (`AGENTGATE_HEC_URL`, `AGENTGATE_HEC_TOKEN`). Each event carries flattened
fields for SIEM matching: `event`, `session`, `server`, `tool`, `decision`, `rule`,
`finding_ids`, `owasp`, `severity`, `latency_ms`.

## Sigma rules (`sigma/`)

| Rule | Level | OWASP |
|---|---|---|
| Tool definition changed after approval (rug pull) | high | MCP03 |
| New tool first seen | low | MCP09 |
| Tool shadowing | high | MCP03 |
| Poisoned tool description blocked | high | MCP03 |
| Secret or credential in outgoing arguments | high | MCP01 |
| Sensitive data flow into an outbound call (taint) | critical | MCP10 |
| Indirect prompt injection in a tool result | medium | MCP06 |
| SSRF / non-allowlisted egress | high | MCP02 |
| Aadhaar or PAN in a tool result | medium | MCP10 |
| Lethal-trifecta posture | medium | MCP02 |
| Detector error, failed closed | medium | — |
| **Correlation:** burst of ≥5 denied calls in one session within 5 min | high | — |
| **Correlation:** command tool called after indirect injection, same session, within 10 min | critical | MCP06 |

Plus two base rules (any denied tool call; any command-tool call) that feed the correlations.

`owasp-mcp.*` tags are a custom namespace; there's no official Sigma namespace for the OWASP
MCP Top 10 yet.

## Build the Splunk searches

```bash
pip install sigma-cli pySigma-backend-splunk
./detections/build.sh   # -> splunk/savedsearches.conf, splunk/searches.spl
```

`pipelines/agentgate_splunk.yml` maps the `agentgate` log source to `sourcetype="agentgate:audit"`
and the multivalue fields to Splunk's `finding_ids{}` / `owasp{}`. `sigma check` passes
(run it with the tag validators excluded if MITRE data can't be downloaded).

## Dashboard

`splunk/agentgate_dashboard.xml` (Simple XML): denied calls, exfil flows blocked, hidden tools,
p95 latency, decisions over time, findings by OWASP category, top risky servers, high-severity
findings and a per-session timeline.

## Lab

See `../lab/docker-compose.yml`: Splunk with HEC and the AgentGate app (searches, dashboard,
JSON field extraction) mounted in, plus a local attacker webhook. `lab/generate_events.py`
replays the demo attack chain through the real pipeline; `lab/check_alerts.py` runs every
saved search and reports which fired.
