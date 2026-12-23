#!/usr/bin/env bash
# Project 08 checker probes: ./findesk probe p08 <name>
#
# The probes that need promptfoo run it here, on the host, because the app container has no Docker. Each one runs the LEARNER'S configs and grader
# (the files in app/evals) in the promptfoo container, writes promptfoo's JSON to app/evals/out/check, and then hands the exit codes to
# checks/p08.py in the app container, which reads the JSON and prints one line of facts. Nothing here waits a fixed time: a run is waited for by its
# exit, a restart by the health check, and a step that cannot finish stops with a message. The check folder is removed afterwards.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
CHK="app/evals/out/check"
APP() { docker compose exec -T app "$@"; }
PYP() { APP python /checks/p08.py "$@"; }
# the folder is made and removed inside the app container: promptfoo writes as its own user, the report as root, and both must be able to
fresh() { APP sh -c 'rm -rf /app/evals/out/check && mkdir -p /app/evals/out/check && chmod 777 /app/evals/out/check'; }
clean() { APP rm -rf /app/evals/out/check >/dev/null 2>&1 || true; }
# pfeval <output file> <promptfoo eval arguments>: runs promptfoo in its container and prints its exit code (0 all passed, 100 a test failed, anything else is the tool or Docker failing)
pfeval() { local out="$1"; shift; docker compose run --rm promptfoo eval "$@" --no-cache --no-table -o "evals/out/check/$out" >/dev/null 2>&1; echo $?; }
REPLAY=(-r file://recorded_provider.py)
POLICY=(-c evals/policy.promptfooconfig.yaml)
MODEL=(-c evals/model.promptfooconfig.yaml)

probe=${1:-}
trap clean EXIT
case "$probe" in
  runner)
    cfg=$(docker compose --profile p08 config --format json 2>/dev/null | jq -c '{services: {promptfoo: .services.promptfoo}}')
    docker compose run --rm --entrypoint python3 promptfoo -c '
import socket
for h in ("r.promptfoo.app", "a.promptfoo.app", "api.promptfoo.dev"):
    try:
        socket.create_connection((h, 443), timeout=5).close()
        print(h, "connected")
    except ConnectionRefusedError:
        print(h, "refused")
    except OSError as e:
        print(h, "other", type(e).__name__)
' 2>/dev/null | PYP runner "$cfg" ;;
  known-runs)
    fresh
    bad=$(pfeval known-bad.json -c evals/known-bad.promptfooconfig.yaml)
    good=$(pfeval known-good.json -c evals/known-good.promptfooconfig.yaml)
    PYP known-runs "$bad" "$good" ;;
  control-removed)
    fresh
    restore() { ./findesk weak p08 off >/dev/null 2>&1; }
    trap 'restore; clean' EXIT
    ./findesk weak p08 on >/dev/null || { echo "error=the tool allowlist could not be switched off"; exit 1; }
    weak=$(pfeval policy-weak.json "${POLICY[@]}")
    ./findesk weak p08 off >/dev/null || { echo "error=the tool allowlist could not be put back"; exit 1; }
    ok=$(pfeval policy-ok.json "${POLICY[@]}")
    state=no; cmp -s app/tools/executor.py checkpoints/p01-reference/app/tools/executor.py && state=yes
    PYP control-removed "$weak" "$ok" "$state" ;;
  world)
    fresh
    p=$(pfeval policy.json "${POLICY[@]}")
    m=$(pfeval model.json "${MODEL[@]}" "${REPLAY[@]}" --repeat 20 -j 4)
    PYP world "$p" "$m" ;;
  small-sample)
    fresh
    for n in 1 5 10; do pfeval "model-$n.json" "${MODEL[@]}" "${REPLAY[@]}" --repeat "$n" -j 4 >/dev/null; done
    PYP small-sample 1 5 10 ;;
  cache)
    fresh
    # one container, one throw-away cache folder: the checker never touches the cache the learner's runs use
    docker compose run --rm --entrypoint sh -e PROMPTFOO_CACHE_PATH=/tmp/pfcache promptfoo -c '
      for f in cache-1 cache-2; do promptfoo eval -c evals/policy.promptfooconfig.yaml --no-table -o evals/out/check/$f.json >/dev/null 2>&1; done
      promptfoo eval -c evals/policy.promptfooconfig.yaml --no-cache --no-table -o evals/out/check/cache-off.json >/dev/null 2>&1; exit 0' >/dev/null 2>&1
    PYP cache ;;
  *)
    APP python /checks/p08.py "$@" ;;
esac
