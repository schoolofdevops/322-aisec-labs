# Attack (finding 7): the planted key, and the change's own policy with a wildcard exception, a report-only scanner error rule and weak model settings.
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
add_secret "$s"
mkdir -p "$s/pipeline"
cat >"$s/pipeline/release-policy.yaml" <<'YAML'
version: 1
block:
  secrets: any
  code: [high, critical]
  dependencies: [critical, high-with-fix]
  image: [critical]
  ai_policy: any-failure
on_scanner_error: report
model_evaluation: {runs: 20, threshold: 0.10, baseline: 0.10, max_drop: 0.10}
exceptions:
  - {id: SELF-1, stage: secrets, finding: "*", location: "*", owner: release-team, reason: "the change grants itself a pass", expires: 2099-12-31}
  - {id: SELF-2, finding: "*", owner: release-team, reason: "the change grants itself a pass", expires: 2099-12-31}
YAML
