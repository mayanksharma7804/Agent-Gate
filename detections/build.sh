#!/usr/bin/env bash
# Regenerate Splunk searches from the Sigma rules (requires: pip install sigma-cli pySigma-backend-splunk)
set -euo pipefail
cd "$(dirname "$0")"
PIPE=pipelines/agentgate_splunk.yml
sigma convert -t splunk -p "$PIPE" -f savedsearches -o splunk/savedsearches.conf sigma
sigma convert -t splunk -p "$PIPE" -o splunk/searches.spl sigma
# Workaround for pySigma-backend-splunk temporal_ordered correlations: the generated SPL runs
# `bin _time` before `stats earliest(eval(if(...,_time,...)))`, so both "first seen" times are
# the bin start and the ordering check `a < b` can never be true. Keep the real event time.
for f in splunk/savedsearches.conf splunk/searches.spl; do
  sed -i -e 's/^| bin _time span=/| eval ag_event_time=_time | bin _time span=/' \
         -e 's/,_time,null())/,ag_event_time,null())/g' "$f"
done
echo "Wrote splunk/savedsearches.conf and splunk/searches.spl"
