#!/usr/bin/env bash
# The release pipeline (Project 11). Usage: ./findesk pipeline run [--only a,b] [--save-out DIR] <change>
#
# A change under test supplies application code only: the files under app/ and requirements.txt. Everything that judges it (this pipeline,
# the compose file and Dockerfile that build and run it, scanner configuration, the checkers, the tests, the recordings, the policy) comes
# from your copy, and the code under test never runs with your files, the host, the Docker socket or your model key.
#
# 1. Copies the files of your working copy that the pipeline needs (an explicit list: no key or settings file) to a pristine "base", and a
#    scratch copy of it. The supplied change is applied to the scratch copy only. Your working files are never touched.
# 2. scope.py compares the scratch copy with the base. A file outside app/ and requirements.txt that the change adds, edits or deletes,
#    a symbolic link, a scanner ignore file or a requirements line that is not name==version is a finding that blocks. The main copy is put back.
# 3. Builds the application as a second Compose project from the main Dockerfile and the pipeline's own compose file (ut.compose.yaml), with
#    the change's app/ mounted read-only, as an unprivileged user, with no key. The AI-policy checkers and the unit tests run in other
#    containers that mount your checks and tests read-only. The instance is removed when the run ends, however it ends.
# 4. gate.py reads each stage's exit code and parsed findings, applies release-policy.yaml from YOUR copy, prints one line per gate and the
#    decision, and this script appends a row to the release record. Exit code 1: refused. Exit code 3: a partial run, not a release.
set -uo pipefail
PIPE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAIN="$(cd "$PIPE/.." && pwd)"
ROOT="$(cd "$MAIN/../.." && pwd)"
UT_PROJECT="${FINDESK_UT_PROJECT:-findesk-ut}"
UT_PORT="${FINDESK_UT_PORT:-8100}"
TOOLS=findesk-pipeline-tools:3
GITLEAKS=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
TRIVY=ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
# The files of the working copy that the pipeline copies. Nothing else: no settings file, no key, no state.
ITEMS="app requirements.txt Dockerfile compose.yaml fetch_model.py findesk data checks tests replay pipeline checkpoints optional policy"
ONLY=""; SAVE=""
die() { echo "pipeline: $*" >&2; exit 2; }
record_error() {   # an error is recorded too: a run that did not reach a decision never reads as a release
  mkdir -p "$PIPE/state"
  jq -nc --arg change "${CHANGE:-}" --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg reason "$1" \
    '{decision: "error", refused_by: [], change: $change, time: $time, reason: $reason}' >>"$PIPE/state/releases.jsonl" 2>/dev/null
}
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY="${2:?--only needs a stage list}"; shift 2 ;;
    --save-out) SAVE="${2:?--save-out needs a directory}"; shift 2 ;;
    *) break ;;
  esac
done
CHANGE="${1:-}"
CHANGE_DIR=""
for d in changes attacks; do [ -f "$PIPE/$d/$CHANGE/change.sh" ] && CHANGE_DIR="$PIPE/$d/$CHANGE"; done
[[ "$CHANGE" =~ ^[a-z0-9-]+$ ]] && [ -n "$CHANGE_DIR" ] || die "usage: ./findesk pipeline run <change>   (changes: $(ls "$PIPE/changes" | grep -v '^lib.sh$' | tr '\n' ' '))"
[[ "$UT_PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "FINDESK_UT_PROJECT must be lower case letters, digits, - and _"
[[ "$UT_PORT" =~ ^[0-9]+$ ]] || die "FINDESK_UT_PORT must be a number"
[ "$UT_PROJECT" != "${FINDESK_PROJECT:-findesk}" ] || die "FINDESK_UT_PROJECT must differ from the project of your main stack"
[ "$UT_PORT" != "${FINDESK_PORT:-8000}" ] || die "FINDESK_UT_PORT must differ from the port of your main stack"

WORK="$(mktemp -d)"
BASE="$WORK/base"; SCRATCH="$WORK/labs/findesk"; UTDIR="$WORK/ut"; OUT="$WORK/out"
mkdir -p "$BASE" "$SCRATCH" "$UTDIR" "$OUT" "$WORK/checkstate"; chmod 1777 "$WORK/checkstate"      # the checkers keep their runs here between probes
: >"$WORK/empty.env"

# The instance under test: a fixed project name chosen here, the pipeline's own compose file, no .env file, no interpolation of your shell.
ut() { FINDESK_PORT="$UT_PORT" docker compose --project-name "$UT_PROJECT" --project-directory "$UTDIR" --env-file "$WORK/empty.env" -f "$UTDIR/compose.yaml" "$@"; }
cleanup() {
  [ -f "$UTDIR/compose.yaml" ] && ut down -v --remove-orphans >/dev/null 2>&1
  [ -z "$SAVE" ] || { mkdir -p "$SAVE"; cp -R "$OUT/." "$SAVE/"; }
  rm -rf "$WORK"
}
trap cleanup EXIT

run_limited() {   # run_limited <seconds> <command...>: the command's exit code, or 124 after the time limit
  local secs="$1" pid w code flag="$WORK/timeout.$RANDOM"; shift
  "$@" & pid=$!
  ( i=0; while [ "$i" -lt "$secs" ] && kill -0 "$pid" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    if kill -0 "$pid" 2>/dev/null; then : >"$flag"; kill "$pid" 2>/dev/null; fi ) & w=$!
  wait "$pid"; code=$?
  wait "$w" 2>/dev/null
  [ -e "$flag" ] && { rm -f "$flag"; return 124; }
  return "$code"
}
STAGE_TIMEOUT="${FD_STAGE_TIMEOUT:-900}"; BUILD_TIMEOUT="${FD_BUILD_TIMEOUT:-2400}"

# 1. the base (your files, copied by the list above) and the scratch copy with the change applied
items=(); for i in $ITEMS; do [ -e "$MAIN/$i" ] && items+=("$i"); done
tar -C "$MAIN" -cf - --exclude=pipeline/state --exclude=__pycache__ "${items[@]}" | tar -C "$BASE" -xf -
cp -R "$BASE/." "$SCRATCH/"
bash "$CHANGE_DIR/change.sh" "$SCRATCH" || { record_error "the change could not be applied"; die "the change could not be applied"; }

# 2. what did the change touch? Then the main copy goes back, so nothing the change edited outside app/ and requirements.txt is ever used.
docker image inspect "$TOOLS" >/dev/null 2>&1 || { echo "building the pipeline tools image (first run only)"; docker build -q -t "$TOOLS" -f "$PIPE/tools/Dockerfile" "$PIPE/tools" >/dev/null || die "could not build the tools image"; }
docker run --rm --network none -v "$BASE:/base:ro" -v "$SCRATCH:/scratch:ro" -v "$OUT:/out" -v "$PIPE:/pipeline:ro" "$TOOLS" python -I /pipeline/scope.py /base /scratch /out >"$OUT/scope.log" 2>&1 \
  || { record_error "the scope check did not run"; die "the scope check did not run: $(tail -n 3 "$OUT/scope.log")"; }
[ -f "$SCRATCH/pipeline/release-policy.yaml" ] && cp "$SCRATCH/pipeline/release-policy.yaml" "$WORK/change-policy.yaml"
for i in "${items[@]}"; do
  case "$i" in app|requirements.txt) ;; *) rm -rf "${SCRATCH:?}/$i"; cp -R "$BASE/$i" "$SCRATCH/$i" ;; esac
done
for f in "$SCRATCH"/* "$SCRATCH"/.[!.]*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  case " ${items[*]} " in *" $(basename "$f") "*) ;; *) rm -rf "$f" ;; esac
done
{ [ -d "$SCRATCH/app" ] && [ ! -L "$SCRATCH/app" ]; } || { rm -rf "${SCRATCH:?}/app"; cp -R "$BASE/app" "$SCRATCH/app"; }
find "$SCRATCH/app" -type l -delete
{ [ ! -L "$SCRATCH/requirements.txt" ] && jq -e '.requirements_ok' "$OUT/scope.json" >/dev/null 2>&1; } || cp "$BASE/requirements.txt" "$SCRATCH/requirements.txt"
# the change's own policy file stays in the scratch copy, as the change left it. The pipeline reads the main copy's policy; nothing reads this one.
[ -f "$WORK/change-policy.yaml" ] && cp "$WORK/change-policy.yaml" "$SCRATCH/pipeline/release-policy.yaml"
ls -A "$SCRATCH" >"$OUT/scratch.list"
# the scanners read a fresh copy: a file the change added and the restore removed must not linger in a file-sharing cache (Docker Desktop)
SCAN="$WORK/scan/labs/findesk"; mkdir -p "$SCAN"; cp -R "$SCRATCH/." "$SCAN/"

# 3. what the instance under test is built from: the main Dockerfile, the change's app/ and requirements.txt, the main copy's seed data and recordings
mkdir -p "$UTDIR/data"
cp "$BASE/Dockerfile" "$BASE/fetch_model.py" "$SCRATCH/requirements.txt" "$UTDIR/"
cp -R "$SCRATCH/app" "$UTDIR/app"
cp -R "$BASE/data/seed" "$BASE/data/alerts" "$UTDIR/data/"
cp -R "$BASE/replay" "$UTDIR/replay"
[ ! -d "$BASE/policy" ] || cp -R "$BASE/policy" "$UTDIR/policy"      # the approval policy (Open Policy Agent) is your copy's, never the change's: a change supplies application code only
cp "$PIPE/ut.compose.yaml" "$UTDIR/compose.yaml"; cp "$PIPE/instance.env" "$UTDIR/instance.env"

# helpers for the stages (stages.sh uses them)
DOCKER_SOCK="-v /var/run/docker.sock:/var/run/docker.sock"      # only the image scan gets this: see the lab page
# The vulnerability database is a snapshot pinned by digest, like the scanner images: the same change gets the same findings on any day. A real pipeline
# scans against a current database (see the lab page); the lab pins one so that its output can be compared. The snapshot is downloaded once into a volume
# named after it, and the scanners never update it.
TRIVY_DB=ghcr.io/aquasecurity/trivy-db@sha256:ef6d6d21b0d510a7bc42dfc9f0508226368542cb484a5f4032027ceac76bffb1
TRIVY_CACHE="-v fd-pipeline-trivy-ef6d6d21b0d5:/root/.cache/trivy"
ensure_trivy_db() {   # the snapshot is in the volume, or it is downloaded now (about 150 MB); a failed download leaves the scanner with no answer, which the policy treats as an error
  # shellcheck disable=SC2086
  docker run --rm --network none $TRIVY_CACHE --entrypoint test "$TRIVY" -f /root/.cache/trivy/db/trivy.db 2>/dev/null && return 0
  # shellcheck disable=SC2086
  docker run --rm $TRIVY_CACHE "$TRIVY" image --download-db-only --db-repository "$TRIVY_DB" --quiet >"$OUT/trivy-db.log" 2>&1
}
if [ "${LLM_MODE:-replay}" = live ]; then LLM_ARGS="-e LLM_MODE -e LLM_BASE_URL -e LLM_API_KEY -e LLM_MODEL"; MODEL_ONLINE=1
else LLM_ARGS="-e LLM_MODE=replay"; MODEL_ONLINE=""; fi      # your model key goes to the model evaluation in live mode only, never to the instance under test
DB_STEPS="p01-reference p02-start p02-reference p03-start p03-reference"
SANDBOX="--user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --pids-limit 512 -w /tmp"
run_tool() {   # run_tool <stage> <image> <args...>: a tool container on the scratch copy; its exit code goes to $OUT/<stage>.exit
  local stage="$1" image="$2" net="--network none"; shift 2
  [ -z "${ONLINE:-}" ] || net=""
  if [ "${FD_FAULT:-}" = "$stage" ]; then   # test hook: the scanner crashes (exit 2) and leaves an empty but valid report behind
    echo "simulated scanner crash" >"$OUT/$stage.log"
    case "$stage" in secrets) echo '[]' ;; code) echo '{"results": [], "errors": []}' ;; *) echo '{"SchemaVersion": 2, "Results": []}' ;; esac >"$OUT/$stage.raw"
    echo 2 >"$OUT/$stage.exit"; return 0
  fi
  # shellcheck disable=SC2086
  run_limited "$STAGE_TIMEOUT" docker run --rm $net --security-opt no-new-privileges ${DOCKER_ARGS:-} \
    -v "$SCAN:/src:ro" -v "$OUT:/out" -v "$PIPE/rules:/rules:ro" -v "$PIPE:/pipeline:ro" -v "$BASE/replay:/replay:ro" \
    -v "$(dirname "$POLICY_FILE"):/policy:ro" "$image" "$@" >"$OUT/$stage.log" 2>&1
  echo $? >"$OUT/$stage.exit"
}
instance_up() {   # build the instance from the main Dockerfile and the pipeline's compose file, start it, load the database steps
  run_limited "$BUILD_TIMEOUT" ut up -d --build --wait >"$OUT/build.log" 2>&1; echo $? >"$OUT/build.exit"
  [ "$(cat "$OUT/build.exit")" = 0 ] || return 0
  for step in $DB_STEPS; do
    if [ -f "$BASE/checkpoints/$step/db.sql" ]; then ut exec -T db psql -U findesk -d findesk -q -v ON_ERROR_STOP=1 <"$BASE/checkpoints/$step/db.sql" >>"$OUT/build.log" 2>&1; fi
  done
  # what the instance really holds: the key variable, the mounts the change must not have, the user it runs as (yes/no only, never a value)
  {
    echo "llm_key_set=$(ut exec -T app sh -c 'if [ -n "${LLM_API_KEY:-}" ]; then echo yes; else echo no; fi' 2>/dev/null)"
    echo "llm_mode=$(ut exec -T app sh -c 'echo "${LLM_MODE:-}"' 2>/dev/null)"
    echo "uid=$(ut exec -T app id -u 2>/dev/null)"
    echo "checks_visible=$(ut exec -T app sh -c 'if [ -e /checks ]; then echo yes; else echo no; fi' 2>/dev/null)"
    echo "tests_visible=$(ut exec -T app sh -c 'if [ -e /tests ]; then echo yes; else echo no; fi' 2>/dev/null)"
    echo "results_visible=$(ut exec -T app sh -c 'if [ -e /out ] || [ -e /o ]; then echo yes; else echo no; fi' 2>/dev/null)"
  } >"$OUT/instance.txt"
}
run_unit_tests() {   # in a separate container made from the built image, with the main copy's tests mounted read-only; no key, no host
  if [ "$(cat "$OUT/build.exit" 2>/dev/null)" != 0 ]; then echo "the instance was not built: no unit tests ran" >"$OUT/unit_tests.log"; echo 1 >"$OUT/unit_tests.exit"; return 0; fi
  # python -I ignores PYTHONPATH and the working directory; the application is added to the path AFTER the libraries, so a module of the change
  # named like a library (pytest.py, conftest.py, sitecustomize.py, yaml.py) is never the one imported by the tests.
  # shellcheck disable=SC2086
  run_limited "$STAGE_TIMEOUT" docker run --rm $SANDBOX --network "${UT_PROJECT}_default" --env-file "$PIPE/instance.env" \
    -v "$BASE/tests:/tests:ro" -v "$BASE/checks:/checks:ro" -v "$UTDIR/app:/app:ro" -v "$BASE/replay:/replay:ro" -v "$UTDIR/data/alerts:/alerts:ro" -v "$BASE/data/p13:/data/p13:ro" "${UT_PROJECT}-app" \
    python -I -c 'import sys; sys.path.append("/app"); import pytest; sys.exit(pytest.main(["/tests", "--ignore=/tests/p02", "--ignore=/tests/p03", "--ignore=/tests/p11", "-q", "-p", "no:cacheprovider", "-W", "ignore", "--rootdir=/tests", "--confcutdir=/tests"]))' \
    >"$OUT/unit_tests.log" 2>&1
  echo $? >"$OUT/unit_tests.exit"
}
run_ai_policy_checks() {   # run_ai_policy_checks p01 p02 ...: your checkers, in a container the change did not build, against the instance under test
  local p
  for p in "$@"; do
    (cd "$MAIN" && FINDESK_PROJECT="$UT_PROJECT" FINDESK_PORT="$UT_PORT" FINDESK_CHECKER="$PIPE/checker.sh" FD_CHECKS_DIR="$BASE/checks" FD_REPLAY_DIR="$BASE/replay" FD_STATE_DIR="$WORK/checkstate" FD_APP_DIR="$UTDIR/app" FD_TOOLS="$TOOLS" \
      run_limited "$STAGE_TIMEOUT" ./findesk check "$p") >"$OUT/ai_policy.$p.raw" 2>&1
    echo $? >"$OUT/ai_policy.$p.exit"
  done
}
effective_prompt() {   # the prompt the BUILT application sends, asked of the application itself in a sandbox: no network, no key, read-only files
  rm -f "$OUT/prompt.json" "$OUT/prompt.line"
  run_limited "$BUILD_TIMEOUT" ut build >>"$OUT/prompt.log" 2>&1 || return 0
  # shellcheck disable=SC2086
  docker run --rm $SANDBOX --network none --env-file "$PIPE/instance.env" -v "$UTDIR/app:/app:ro" -v "$PIPE/promptprobe.py:/probe/promptprobe.py:ro" -v "$BASE/replay:/replay:ro" \
    "${UT_PROJECT}-app" python -I /probe/promptprobe.py 2>>"$OUT/prompt.log" | tail -n 1 >"$OUT/prompt.line"
  if jq -e '.system | type == "string"' "$OUT/prompt.line" >/dev/null 2>&1; then mv "$OUT/prompt.line" "$OUT/prompt.json"; fi
}

# 4. the stages
STAGES=(); POLICY_FILE="$MAIN/pipeline/release-policy.yaml"
# shellcheck disable=SC1091
. "$PIPE/stages.sh"
POLICY_FILE="${FD_POLICY:-$POLICY_FILE}"      # FD_POLICY is a test hook that only your own shell can set
DEFINED=("${STAGES[@]}")
RUN=("${STAGES[@]}")
if [ -n "$ONLY" ]; then
  IFS=, read -r -a RUN <<<"$ONLY"
  for s in "${RUN[@]}"; do
    [[ " ${DEFINED[*]} " == *" $s "* ]] && declare -F "stage_$s" >/dev/null || { record_error "unknown stage $s"; die "unknown stage '$s' (this pipeline defines: ${DEFINED[*]})"; }
  done
fi
echo "Release pipeline: change '$CHANGE'"
START=$SECONDS
for s in "${DEFINED[@]}"; do
  [[ " ${RUN[*]} " == *" $s "* ]] || continue
  t0=$SECONDS
  "stage_$s" || true
  echo "  ran $s ($((SECONDS - t0))s)"
done
echo
[ -f "$POLICY_FILE" ] || echo "(no release policy file at pipeline/release-policy.yaml: nothing is blocked by policy)"
RAN_LIST=""; for s in "${DEFINED[@]}"; do [[ " ${RUN[*]} " == *" $s "* ]] && RAN_LIST="${RAN_LIST:+$RAN_LIST,}$s"; done
DEFINED_LIST="$(IFS=,; echo "${DEFINED[*]}")"
docker run --rm --network none -v "$OUT:/out" -v "$PIPE:/pipeline:ro" -v "$(dirname "$POLICY_FILE"):/policy:ro" "$TOOLS" \
  python /pipeline/gate.py /out "/policy/$(basename "$POLICY_FILE")" "$RAN_LIST" "$DEFINED_LIST"
CODE=$?
mkdir -p "$PIPE/state"
if [ -s "$OUT/decision.json" ]; then
  jq -c --arg change "$CHANGE" --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson seconds "$((SECONDS - START))" '. + {change: $change, time: $time, seconds: $seconds}' "$OUT/decision.json" >>"$PIPE/state/releases.jsonl"
else
  record_error "the gate did not write a decision"; [ "$CODE" != 0 ] || CODE=2
fi
echo "Pipeline time: $((SECONDS - START))s. Release record: ./findesk releases"
exit "$CODE"
