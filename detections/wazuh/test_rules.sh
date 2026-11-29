#!/usr/bin/env bash
# Verify the AgentGate Wazuh rules with wazuh-logtest against the lab attack chain.
# Requires Docker. Usage: detections/wazuh/test_rules.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
EVENTS=$(mktemp)
python lab/generate_events.py --out "$EVENTS" >/dev/null
docker rm -f agentgate-wazuh-test >/dev/null 2>&1 || true
docker run -d --name agentgate-wazuh-test wazuh/wazuh-manager:4.12.0 >/dev/null
until docker exec agentgate-wazuh-test test -S /var/ossec/queue/sockets/logtest 2>/dev/null; do sleep 3; done
docker cp detections/wazuh/agentgate_rules.xml agentgate-wazuh-test:/var/ossec/etc/rules/
docker exec agentgate-wazuh-test /var/ossec/bin/wazuh-control restart >/dev/null 2>&1
sleep 5
until docker exec agentgate-wazuh-test test -S /var/ossec/queue/sockets/logtest 2>/dev/null; do sleep 3; done
docker exec -i agentgate-wazuh-test /var/ossec/bin/wazuh-logtest < "$EVENTS" 2>&1 \
  | grep -A2 "Completed filtering" | grep -E "^\s+id: '1005" | sort | uniq -c
docker rm -f agentgate-wazuh-test >/dev/null
rm -f "$EVENTS"
