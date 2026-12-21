#!/usr/bin/env bash
# wazuh-api.sh — call the Wazuh 5.0 Indexer REST API from the Mac host.
#
# Works for the Content Manager (/_plugins/_content_manager/...) and the
# Security Analytics / Ruleset Management plugin (/_plugins/_security_analytics/...),
# plus read-only index searches. The admin password is read from the git-ignored
# credentials file and piped to curl inside the indexer container via stdin; it
# is never printed or placed on the host command line. The response body goes
# to stdout.
#
# Usage:
#   scripts/wazuh-api.sh GET  '/_plugins/_content_manager/promote?space=draft'
#   scripts/wazuh-api.sh POST '/_plugins/_content_manager/integrations' body.json
#   printf '%s' '{"..."}' | scripts/wazuh-api.sh POST '/_plugins/_content_manager/rules'
#   printf '%s' '{"query":{"match_all":{}}}' | scripts/wazuh-api.sh POST '/wazuh-findings-v5-*/_search'
set -euo pipefail

METHOD="${1:-}"
API_PATH="${2:-}"
BODY_SOURCE="${3:-}"

if [[ -z "$METHOD" || -z "$API_PATH" ]]; then
  echo "Usage: $0 <GET|POST|PUT|DELETE> </_plugins/_content_manager/...> [json-file]" >&2
  exit 2
fi
case "$METHOD" in
  GET|POST|PUT|DELETE) ;;
  *) echo "Unsupported method: $METHOD" >&2; exit 2 ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WAZUH_DIR="${WAZUH_DIR:-$REPO_ROOT/lab/wazuh-docker/single-node}"
CREDS="$WAZUH_DIR/config/credentials/indexer.env"
INDEXER_CONTAINER="${INDEXER_CONTAINER:-single-node-wazuh.indexer}"

[[ -r "$CREDS" ]] || { echo "Credentials file not found: $CREDS" >&2; exit 1; }
if ! docker inspect -f '{{.State.Running}}' "$INDEXER_CONTAINER" >/dev/null 2>&1; then
  echo "Indexer container '$INDEXER_CONTAINER' is not running." >&2
  exit 1
fi

PASSWORD="$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' "$CREDS" | cut -d= -f2-)"
[[ -n "$PASSWORD" ]] || { echo "No WAZUH_INDEXER_ADMIN_PASSWORD in $CREDS" >&2; exit 1; }

BODY=""
if [[ -n "$BODY_SOURCE" && "$BODY_SOURCE" != "-" ]]; then
  [[ -r "$BODY_SOURCE" ]] || { echo "Body file not readable: $BODY_SOURCE" >&2; exit 1; }
  BODY="$(cat "$BODY_SOURCE")"
elif [[ -z "$BODY_SOURCE" && "$METHOD" != "GET" && "$METHOD" != "DELETE" ]]; then
  BODY="$(cat)"
fi

printf '%s' "$PASSWORD" | docker exec -i "$INDEXER_CONTAINER" sh -c '
  IFS= read -r PASS
  if [ -n "$4" ]; then
    curl -sk -u "admin:$PASS" -H "Content-Type: application/json" -X "$1" "https://localhost:9200$2" -d "$4"
  else
    curl -sk -u "admin:$PASS" -X "$1" "https://localhost:9200$2"
  fi
' _ "$METHOD" "$API_PATH" "$INDEXER_CONTAINER" "$BODY"
echo
