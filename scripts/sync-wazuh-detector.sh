#!/usr/bin/env bash
# sync-wazuh-detector.sh — create or update the Security Analytics detector for
# a custom Wazuh 5.0 integration.
#
# Wazuh 5.0 custom detections need two pieces:
#   1. Content Manager: integration + Sigma rules, promoted draft -> test -> custom.
#   2. Security Analytics detector: scans wazuh-events-v5-<category> on a schedule
#      and evaluates the custom integration's rules (referenced by the rule IDs
#      listed in the custom integration document).
#
# This script reads the promoted integration from the indexer and idempotently
# creates or updates one detector that evaluates ALL of its custom rules.
# Re-run it after adding a rule to the custom integration.
#
# Usage:
#   scripts/sync-wazuh-detector.sh [--integration mini-soc-lab] [--interval 2]
#
# The admin password stays inside scripts/wazuh-api.sh and is never printed.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API="$REPO_ROOT/scripts/wazuh-api.sh"
INTEGRATION="mini-soc-lab"
INTERVAL=2

usage() {
  cat <<EOF
sync-wazuh-detector.sh — create/update the Wazuh Security Analytics detector

Options:
  --integration <title>   custom integration title in the 'custom' space
                          (default: mini-soc-lab)
  --interval <minutes>    detector run interval, 1-60 (default: 2)
  -h, --help              show this help

Prerequisite: the integration and its rules are already promoted to 'custom'.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --integration) INTEGRATION="${2:-}"; shift 2 ;;
    --interval)    INTERVAL="${2:-}"; shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    *)             usage >&2; echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$INTEGRATION" ]] || { echo "ERROR: --integration cannot be empty" >&2; exit 2; }
[[ "$INTERVAL" =~ ^[0-9]+$ ]] && (( INTERVAL >= 1 && INTERVAL <= 60 )) ||
  { echo "ERROR: --interval must be an integer from 1 to 60" >&2; exit 2; }

# 1. Look up the integration in the custom space and collect its rule IDs.
INT_QUERY="$(python3 - "$INTEGRATION" <<'PY'
import json, sys
print(json.dumps({
    "size": 10,
    "query": {"bool": {"filter": [
        {"term": {"space.name": "custom"}},
        {"term": {"document.metadata.title": sys.argv[1]}},
    ]}},
}))
PY
)"

INT_RESP="$(printf '%s' "$INT_QUERY" | "$API" POST '/wazuh-threatintel-integrations-a/_search')"

INFO="$(INT_RESP="$INT_RESP" python3 - "$INTEGRATION" <<'PY'
import json, os, sys
title = sys.argv[1]
d = json.loads(os.environ["INT_RESP"])
if "hits" not in d:
    sys.exit("ERROR: integration lookup failed: " + json.dumps(d)[:300])
hits = [
    h for h in d["hits"]["hits"]
    if h["_source"].get("document", {}).get("metadata", {}).get("title") == title
]
if not hits:
    sys.exit(f"ERROR: integration '{title}' is not in the 'custom' space (promote it first)")
doc = hits[0]["_source"]["document"]
rules = doc.get("rules") or []
if not rules:
    sys.exit(f"ERROR: integration '{title}' has no rules in the 'custom' space")
print("\t".join([doc.get("id", ""), doc.get("category", ""), ",".join(rules)]))
PY
)"

IFS=$'\t' read -r INT_ID CATEGORY RULES_CSV <<< "$INFO"
[[ -n "$INT_ID" && -n "$CATEGORY" && -n "$RULES_CSV" ]] ||
  { echo "ERROR: incomplete integration data (id/category/rules)" >&2; exit 1; }

# 2. Find an existing detector with this name (search all and filter on the host).
DETECTOR_ID="$(printf '%s' '{"size":500,"query":{"match_all":{}}}' |
  "$API" POST '/_plugins/_security_analytics/detectors/_search' |
  python3 -c '
import json, sys
title = sys.argv[1]
d = json.load(sys.stdin)
for h in d.get("hits", {}).get("hits", []):
    if h.get("_source", {}).get("name") == title:
        print(h["_id"])
        break
' "$INTEGRATION"
)"

# 3. Build the detector body. Only custom rules from the custom space are allowed
#    in the same detector as this integration; pre_packaged_rules stays empty.
BODY="$(INTEGRATION="$INTEGRATION" CATEGORY="$CATEGORY" RULES_CSV="$RULES_CSV" INTERVAL="$INTERVAL" python3 - <<'PY'
import json, os
rules = [r for r in os.environ["RULES_CSV"].split(",") if r]
name = os.environ["INTEGRATION"]
print(json.dumps({
    "type": "detector",
    "detector_type": name,
    "name": name,
    "enabled": True,
    "schedule": {"period": {"interval": int(os.environ["INTERVAL"]), "unit": "MINUTES"}},
    "inputs": [{
        "detector_input": {
            "description": f"{name} custom rules",
            "indices": [f"wazuh-events-v5-{os.environ['CATEGORY']}"],
            "custom_rules": [{"id": r} for r in rules],
            "pre_packaged_rules": [],
        }
    }],
    "triggers": [],
}))
PY
)"

# 4. Create or update.
if [[ -n "$DETECTOR_ID" ]]; then
  RESP="$(printf '%s' "$BODY" | "$API" PUT "/_plugins/_security_analytics/detectors/$DETECTOR_ID")"
  ACTION="updated"
else
  RESP="$(printf '%s' "$BODY" | "$API" POST '/_plugins/_security_analytics/detectors')"
  ACTION="created"
fi

RESP="$RESP" python3 - "$ACTION" "$INTEGRATION" "$CATEGORY" "$INTERVAL" "$RULES_CSV" <<'PY'
import json, os, sys
action, name, category, interval, rules_csv = sys.argv[1:6]
rules = [r for r in rules_csv.split(",") if r]
try:
    d = json.loads(os.environ["RESP"])
except Exception:
    sys.exit("ERROR: non-JSON response from detector API")
if "error" in d or "_id" not in d:
    sys.exit("ERROR: detector API rejected the request: " + json.dumps(d)[:600])
print(f"detector {action}: {d['_id']}")
print(f"  name        : {name}")
print(f"  source index: wazuh-events-v5-{category}")
print(f"  schedule    : every {interval} minute(s)")
print(f"  custom rules: {len(rules)}")
for r in rules:
    print(f"    - {r}")
PY
