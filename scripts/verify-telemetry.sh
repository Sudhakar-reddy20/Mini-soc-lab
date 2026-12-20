#!/usr/bin/env bash
# verify-telemetry.sh — prove endpoint telemetry is landing in the Wazuh 5.0 indexer.
#
# Queries the Wazuh indexer (read-only) and prints:
#   1. event counts per integration and category in the last N minutes
#   2. the most recent File Integrity Monitoring (wazuh-fim) events
#
# Usage (from anywhere on the Mac host, Wazuh stack running):
#   scripts/verify-telemetry.sh            # last 30 minutes
#   scripts/verify-telemetry.sh 15         # last 15 minutes
#
# The indexer admin password is read from the git-ignored credentials file and piped
# to curl inside the container via stdin — it is never printed or put on a command line.
set -euo pipefail

WINDOW_MIN="${1:-30}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WAZUH_DIR="${WAZUH_DIR:-$REPO_ROOT/lab/wazuh-docker/single-node}"
CREDS="$WAZUH_DIR/config/credentials/indexer.env"
INDEXER_CONTAINER="${INDEXER_CONTAINER:-single-node-wazuh.indexer}"

if [[ ! -r "$CREDS" ]]; then
  echo "Credentials file not found: $CREDS" >&2
  exit 1
fi
if ! docker inspect -f '{{.State.Running}}' "$INDEXER_CONTAINER" >/dev/null 2>&1; then
  echo "Indexer container '$INDEXER_CONTAINER' is not running (start the stack first)." >&2
  exit 1
fi

PASSWORD="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "$CREDS" | cut -d= -f2-)"
if [[ -z "$PASSWORD" ]]; then
  echo "No WAZUH_INDEXER_ADMIN_PASSWORD in $CREDS" >&2
  exit 1
fi

indexer_search() { # $1 = index pattern, $2 = JSON body
  printf '%s' "$PASSWORD" | docker exec -i "$INDEXER_CONTAINER" sh -c '
    IFS= read -r PASS
    curl -sk -u "admin:$PASS" -H "Content-Type: application/json" -X POST "https://localhost:9200/$1/_search" -d "$2"
  ' _ "$1" "$2"
}

AGG_BODY="$(printf '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-%sm"}}},"aggs":{"integrations":{"terms":{"field":"wazuh.integration.name","size":20}},"categories":{"terms":{"field":"wazuh.integration.category","size":20}}}}' "$WINDOW_MIN")"
FIM_BODY='{"size":6,"query":{"term":{"wazuh.integration.name":"wazuh-fim"}},"sort":[{"@timestamp":"desc"}]}'

AGG_JSON="$(indexer_search 'wazuh-events-v5-*' "$AGG_BODY")"
FIM_JSON="$(indexer_search 'wazuh-events-v5-*' "$FIM_BODY")"

AGG_JSON="$AGG_JSON" FIM_JSON="$FIM_JSON" WINDOW_MIN="$WINDOW_MIN" python3 - <<'PY'
import json, os

window = os.environ["WINDOW_MIN"]
agg = json.loads(os.environ["AGG_JSON"])
fim = json.loads(os.environ["FIM_JSON"])

if "aggregations" not in agg:
    raise SystemExit(f"Indexer query failed: {json.dumps(agg)[:400]}")

total = agg["hits"]["total"]["value"]
print(f"=== wazuh-events-v5-* — events in the last {window} min: {total} ===")
print("\nBy integration (wazuh.integration.name):")
for b in agg["aggregations"]["integrations"]["buckets"]:
    print(f"  {b['key']:<22} {b['doc_count']:>6}")
print("\nBy category (wazuh.integration.category):")
for b in agg["aggregations"]["categories"]["buckets"]:
    print(f"  {b['key']:<22} {b['doc_count']:>6}")

print("\n=== Latest File Integrity Monitoring (FIM) events ===")
hits = fim.get("hits", {}).get("hits", [])
if not hits:
    print("  (none yet — FIM events appear when a monitored directory changes)")
for h in hits:
    s = h["_source"]
    f = s.get("file", {}) or {}
    ev = s.get("event", {}) or {}
    agent = (s.get("wazuh", {}).get("agent", {}) or {}).get("name", "?")
    ts = s.get("@timestamp", "")[:19].replace("T", " ")
    print(f"  {ts}Z  {ev.get('action', '?'):<8} {f.get('path', '?')}  [{ev.get('reason', '?')}] agent={agent}")
PY
