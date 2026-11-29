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

## Lab result (29 Nov 2026, Splunk 9.4 in Docker)

`lab/generate_events.py` sent 36 events over HEC (0 failed). `lab/check_alerts.py`:

| Saved search | Results |
|---|---|
| Aadhaar or PAN in tool result | 1 |
| Burst of denied tool calls in one session (correlation) | 1 |
| Command tool called after indirect injection (correlation) | 1 |
| Detector error, failed closed | 0 (none occurred, as expected) |
| Lethal-trifecta posture | 3 |
| Tool definition changed after approval (rug pull) | 1 |
| Tool shadowing | 0 (not in this scenario) |
| New tool first seen | 5 |
| Poisoned tool description blocked | 1 |
| SSRF / non-allowlisted egress | 1 |
| Secret in outgoing arguments | 1 |
| Sensitive data flow into outbound call (taint) | 2 |

**10 of 12 fired**, including both correlations.

**pySigma issue found:** the Splunk backend's `temporal_ordered` output bins `_time` before
taking `earliest(...)`, so the ordering check could never succeed and the attack-chain rule
returned nothing. `build.sh` patches the generated SPL to keep the real event time. Worth
reporting upstream to pySigma-backend-splunk.

If Splunk's first start hangs on "Update Splunk directory owner", that's a slow recursive chown on
overlay filesystems; the compose file sets `SPLUNK_HOME_OWNERSHIP_ENFORCEMENT=false` to skip it.

## Wazuh (`wazuh/agentgate_rules.xml`)

Wazuh's built-in JSON decoder parses AgentGate's audit lines; the rules file adds one base rule
and 13 detections (IDs 100500–100521), including both correlations (`frequency` with
`same_field: session`, and `if_matched_sid` for the attack chain). Point a `<localfile>` with
`log_format json` at `~/.agentgate/audit.jsonl`.

Verified 29 Nov 2026 with `wazuh-logtest` (Wazuh 4.12.0) on the lab attack chain
(`detections/wazuh/test_rules.sh`): rug pull, poisoned tool, secret in arguments, taint flow,
indirect injection, SSRF, Aadhaar/PAN, posture, first-seen tools, denied calls, **and both
correlations** fired.

One Wazuh detail worth knowing: an event matches only the first matching child rule, so a
blocked shell call is recorded as "denied" (100507), not "command tool" (100509). The
attack-chain rule therefore triggers on either.
