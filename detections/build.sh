#!/usr/bin/env bash
# Regenerate Splunk searches from the Sigma rules (requires: pip install sigma-cli pySigma-backend-splunk)
set -euo pipefail
cd "$(dirname "$0")"
PIPE=pipelines/agentgate_splunk.yml
sigma convert -t splunk -p "$PIPE" -f savedsearches -o splunk/savedsearches.conf sigma
sigma convert -t splunk -p "$PIPE" -o splunk/searches.spl sigma
echo "Wrote splunk/savedsearches.conf and splunk/searches.spl"
