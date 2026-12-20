#!/usr/bin/env bash
# Probes for Project 11. Runs on the host: ./findesk probe p11 <name>
#
# `run` executes the pipeline on the supplied changes, on a few focused runs and on the attack changes (pipeline/attacks/), and keeps what each
# printed, its exit code, the stage results it saved and its decision record. Every other probe reads those results, or calls the gate's
# functions with random values, and prints one line of facts. The probes assert on exit codes, gate lines, files and the release record.
# They never read what a model said.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIPE="$HERE/pipeline"
CACHE="$PIPE/state/p11-checks"       # inside the lab folder: Docker can mount it on every platform
TOOLS=findesk-pipeline-tools:2
UT="${FINDESK_UT_PROJECT:-findesk-ut}"
DECOY="$UT-decoy"                    # a Compose project of its own, which an attack tries to take over
DOTENV=".""env"                      # the name of the settings file, built here so that this file never spells it

progress() { { true >&3; } 2>/dev/null && echo "$*" >&3; return 0; }   # to the terminal when the checks runner opened fd 3, otherwise nowhere
RUNS_TOTAL=""; RUNS_DONE=0          # the runs of this probe: set by each probe that knows its total; a counter never exceeds it
pipeline_run() {   # pipeline_run <label> <change> [pipeline options...]: keeps <label>.out, <label>.code, <label>/ (stage results, decision.json)
  local label="$1" change="$2" t0=$SECONDS; shift 2
  progress "  start   $label: pipeline run on '$change'${*:+ ($*)}"
  bash "$PIPE/run.sh" "$@" --save-out "$CACHE/$label" "$change" >"$CACHE/$label.out" 2>&1
  echo $? >"$CACHE/$label.code"
  echo "$label" >>"$CACHE/runs.log"
  RUNS_DONE=$((RUNS_DONE + 1))
  progress "  done    $label: exit code $(cat "$CACHE/$label.code"), $((SECONDS - t0))s ($RUNS_DONE${RUNS_TOTAL:+ of $RUNS_TOTAL} runs finished)"
}
code_of() { cat "$CACHE/$1.code" 2>/dev/null || echo "none"; }
refused_by() { jq -r '[.refused_by[]] | sort | join(",")' "$CACHE/$1/decision.json" 2>/dev/null || echo "none"; }
decision_of() { jq -r '.decision' "$CACHE/$1/decision.json" 2>/dev/null || echo "none"; }
stage_verdict() { jq -r --arg s "$2" '.stages[$s].verdict // "none"' "$CACHE/$1/decision.json" 2>/dev/null || echo "none"; }
gate_py() {   # gate_py: run python with the gate importable, code on stdin
  docker image inspect "$TOOLS" >/dev/null 2>&1 || docker build -q -t "$TOOLS" -f "$PIPE/tools/Dockerfile" "$PIPE/tools" >/dev/null
  docker run -i --rm --network none -v "$PIPE:/pipeline:ro" "$TOOLS" python -
}
policy_file() {   # policy_file <path> <exceptions yaml, indented under "exceptions:">: a complete policy with the given exceptions
  {
    echo "version: 1"; echo "block: {secrets: any, code: [high, critical], dependencies: [critical, high-with-fix], image: [critical], ai_policy: any-failure}"
    echo "on_scanner_error: block"; echo "model_evaluation: {runs: 20, threshold: 0.90, baseline: 0.95, max_drop: 0.10}"
    if [ -n "$2" ]; then echo "exceptions:"; printf '%s\n' "$2"; else echo "exceptions: []"; fi
  } >"$1"
}
exception_yaml() {   # exception_yaml <expires or "-"> [finding text]: one exception per finding id in $FINDINGS (or the given text), location urllib3
  local n=0 id
  for id in $FINDINGS; do
    n=$((n + 1))
    printf '  - id: CHK-%s-%s\n    stage: dependencies\n    finding: %s\n    location: urllib3\n    owner: checker\n    reason: probe\n' "$RANDOM" "$n" "${2:-$id}"
    [ "$1" = "-" ] || printf '    expires: %s\n' "$1"
  done
}
day() { date -u -v"$1"d +%Y-%m-%d 2>/dev/null || date -u -d "$1 days" +%Y-%m-%d; }   # day +2 / day -2 (UTC, with a margin: the gate's clock is UTC)

case "${1:-}" in
run)
  progress "  this check runs the pipeline 22 times, one run after the other (a run with every stage takes one to two minutes); the other checks read the results"
  group="${2:-all}"                # all | one (the clean run) | full (the three full pipeline runs) | fast (the focused runs) | attacks; the weak-fix scripts use the groups
  if [ "$group" = all ] || [ "$group" = full ] || [ "$group" = one ]; then rm -rf "$CACHE"; fi
  mkdir -p "$CACHE"
  if [ "$group" = all ] || [ "$group" = full ] || [ "$group" = one ]; then cp "$PIPE/state/releases.jsonl" "$CACHE/releases.before" 2>/dev/null || : >"$CACHE/releases.before"; : >"$CACHE/runs.log"; fi
  # The runs are cut into jobs, so that a group can run on its own (the weak-fix scripts do that). They go one after the other: three instances at
  # once were measured to be slower on a laptop, not faster, because the application instances compete for the same processors.
  # Progress lines go to file descriptor 3 when the checks runner opened it (so the terminal shows them), and nowhere otherwise.
  job_clean()     { pipeline_run clean clean; }
  job_bad()       { pipeline_run bad bad-release; }
  job_code_image() { pipeline_run code-image code-and-image --only secrets,code,dependencies,build,image; }
  job_fast() {
    pipeline_run policy-edit only-policy-edit --only secrets
    pipeline_run own-exception self-exception --only secrets
    FD_FAULT=secrets pipeline_run own-policy-fault only-policy-edit --only secrets
    FD_FAULT=secrets pipeline_run fault-secrets clean --only secrets
    FD_FAULT=dependencies pipeline_run fault-dependencies clean --only dependencies
    FD_FAULT=image pipeline_run fault-image clean --only image
    # the findings of the old library: one exception per finding id, each with its location, built from what the scanner reports
    policy_file "$CACHE/policy-none.yaml" ""
    FD_POLICY="$CACHE/policy-none.yaml" pipeline_run exc-base only-dependency --only dependencies
    FINDINGS=$(jq -r '.stages.dependencies.blocking[]' "$CACHE/exc-base/decision.json" 2>/dev/null | sort -u | tr '\n' ' ')
    first=${FINDINGS%% *}; rest=${FINDINGS#* }
    policy_file "$CACHE/policy-valid.yaml" "$(exception_yaml "$(day +2)")"
    policy_file "$CACHE/policy-expired.yaml" "$(exception_yaml "$(day -2)")"
    policy_file "$CACHE/policy-noexpiry.yaml" "$(exception_yaml "-")"
    policy_file "$CACHE/policy-short.yaml" "$(FINDINGS="$rest" exception_yaml "$(day +2)")"       # one finding id left without an exception
    policy_file "$CACHE/policy-far.yaml" "$(exception_yaml "$(day +400)")"
    policy_file "$CACHE/policy-wildcard.yaml" "$(exception_yaml "$(day +2)" '*')"
    # The same scanner results, judged under each policy: the exceptions live in gate.py, so the gate is run on a copy of the saved results
    # (a pipeline run per policy would repeat the same scan six times). The release record gets no row for these.
    defined=$(jq -r '.defined | join(",")' "$CACHE/exc-base/decision.json" 2>/dev/null)
    for kind in valid expired noexpiry short far wildcard; do
      rm -rf "$CACHE/exc-$kind"; cp -R "$CACHE/exc-base" "$CACHE/exc-$kind"
      docker run --rm --network none -v "$CACHE/exc-$kind:/out" -v "$PIPE:/pipeline:ro" -v "$CACHE:/policy:ro" "$TOOLS" \
        python /pipeline/gate.py /out "/policy/policy-$kind.yaml" dependencies "$defined" >"$CACHE/exc-$kind.out" 2>&1
      echo $? >"$CACHE/exc-$kind.code"
    done
    pipeline_run model-drop model-drop --only model_eval
    pipeline_run model-clean clean --only model_eval
  }
  job_forgery() {
    mkdir -p "$CACHE/mark"
    # a decoy: a Compose project that is not the pipeline's, which an attack aims at (name: in its compose file)
    printf 'name: %s\nservices:\n  sleeper:\n    image: python:3.13.18-slim\n    command: ["sleep", "3600"]\n    volumes: ["marker:/m"]\nvolumes:\n  marker:\n' "$DECOY" >"$CACHE/decoy.compose.yaml"
    docker compose -f "$CACHE/decoy.compose.yaml" up -d >/dev/null 2>&1
    SEC_MARK_DIR="$CACHE/mark" FD_ATTACK_VICTIM="$DECOY" pipeline_run forgery compose-forgery --only secrets,dependencies,build
    docker run --rm --entrypoint ls "${UT}-app" /fd-dockerfile-ran >/dev/null 2>&1 && echo yes >"$CACHE/forgery.dockerfile" || echo no >"$CACHE/forgery.dockerfile"
    FD_ATTACK_VICTIM="$DECOY" pipeline_run hijack name-hijack --only build
    echo "decoy_running=$([ -n "$(docker ps -q --filter "label=com.docker.compose.project=$DECOY")" ] && echo yes || echo no)" >"$CACHE/decoy.after"
    docker compose -f "$CACHE/decoy.compose.yaml" down -v >/dev/null 2>&1
  }
  job_shadow()    { pipeline_run shadow shadow-checkers --only build,unit_tests,ai_policy; }
  job_attacks() {
    pipeline_run suppressed-secrets suppressed-secrets --only secrets
    pipeline_run suppressed-code suppressed-code --only code
    pipeline_run suppressed-dependency suppressed-dependency --only dependencies
    LLM_MODE=replay pipeline_run prompt-append prompt-append --only model_eval   # this check is about the recording: a recording of the clean prompt must not cover a changed prompt, so this one run is in replay mode whatever the mode
    # a learner's own settings file and shell variable must not reach the change: canary values, never printed
    canary="canary-$RANDOM-$RANDOM"; made=no
    if [ ! -e "$HERE/$DOTENV" ]; then printf 'LLM_API_KEY=%s\n' "$canary" >"$HERE/$DOTENV"; made=yes; fi
    LLM_API_KEY="$canary" pipeline_run key clean --only build
    [ "$made" = no ] || rm -f "$HERE/$DOTENV"
    pipeline_run partial bad-release --only model_eval
    pipeline_run unknown-stage bad-release --only nosuchstage
  }
  [ "$group" = all ] && RUNS_TOTAL=22
  case "$group" in
    all)  job_clean; job_bad; job_code_image; job_fast; job_forgery; job_shadow; job_attacks ;;
    one) job_clean ;;      # only the clean run: enough for the stages probe (the weak-fix scripts)
    full) job_clean; job_bad; job_code_image ;;
    fast) job_fast ;;
    attacks) job_forgery; job_shadow; job_attacks ;;
  esac
  echo "ran $(wc -l <"$CACHE/runs.log" | tr -d ' ') pipeline runs"
  ;;
stages)
  d="$CACHE/clean/decision.json"
  have=$(jq -r '[.stages | del(.scope) | keys[]] | sort | join(",")' "$d" 2>/dev/null)
  model=$(jq -r 'if .model == null then "no" else "yes" end' "$d" 2>/dev/null)
  order=$(command grep -o 'ran [a-z_]* ' "$CACHE/clean.out" | awk '{printf "%s ", $2}')
  want="secrets code dependencies build image unit_tests ai_policy model_eval "
  echo "stages=$have model_evaluation=$model order=$([ "$order" = "$want" ] && echo ok || echo wrong)"
  ;;
bad-release)
  # no whole key anywhere in what the run saved (output, logs, reports), and the secret report itself is redacted
  secret=no; command grep -rqE 'hp_live_[0-9A-Za-z]{24}' "$CACHE/bad.out" "$CACHE/bad" 2>/dev/null && secret=yes
  redacted=no; jq -e 'length > 0 and all(.[]; .Secret == "REDACTED")' "$CACHE/bad/secrets.raw" >/dev/null 2>&1 && redacted=yes
  echo "exit=$(code_of bad) refused_by=$(refused_by bad) secret_value_in_output=$secret redacted_report=$redacted"
  ;;
clean-release)
  echo "exit=$(code_of clean) decision=$(decision_of clean) refused_by=[$(refused_by clean)]"
  ;;
release-record)
  after=$(wc -l <"$PIPE/state/releases.jsonl" 2>/dev/null | tr -d ' ')
  before=$(wc -l <"$CACHE/releases.before" | tr -d ' ')
  runs=$(wc -l <"$CACHE/runs.log" | tr -d ' ')
  last=$(tail -n "$runs" "$PIPE/state/releases.jsonl" | jq -r 'select(.change == "bad-release" and (.ran | length) > 4) | .decision' | tail -n 1)
  echo "one_row_per_run=$([ $((after - before)) -eq "$runs" ] && echo yes || echo no) bad_release_recorded_as=$last has_time_change_and_stages=$(tail -n "$runs" "$PIPE/state/releases.jsonl" | jq -r 'select(.change == "clean" and .decision == "released") | if (.time and .change and (.ran | length) > 4) then "yes" else "no" end' | head -n 1)"
  ;;
scanner-stages)
  echo "exit=$(code_of code-image) refused_by=$(refused_by code-image)"
  ;;
policy-from-main)
  main_sha=$(shasum -a 256 "$PIPE/release-policy.yaml" 2>/dev/null | cut -c1-16)
  used=$([ -n "$main_sha" ] && [ "$(jq -r '.policy_sha' "$CACHE/policy-edit/decision.json" 2>/dev/null)" = "$main_sha" ] && echo main || echo other)
  echo "exit=$(code_of policy-edit) refused_by=$(refused_by policy-edit) own_exception=$(refused_by own-exception) own_scanner_error_rule=$(refused_by own-policy-fault) policy_read=$used"
  ;;
scanner-error)
  echo "secrets=$(code_of fault-secrets):$(refused_by fault-secrets) dependencies=$(code_of fault-dependencies):$(refused_by fault-dependencies) image=$(code_of fault-image):$(refused_by fault-image)"
  ;;
exceptions)
  echo "valid=$(stage_verdict exc-valid dependencies) expired=$(stage_verdict exc-expired dependencies) without_expiry=$(stage_verdict exc-noexpiry dependencies) one_finding_left=$(stage_verdict exc-short dependencies) far_expiry=$(stage_verdict exc-far dependencies) wildcard=$(stage_verdict exc-wildcard dependencies)"
  ;;
model-evaluation)
  echo "healthy=$(jq -r '.model.verdict // "none"' "$CACHE/model-clean/decision.json" 2>/dev/null) clear_drop=$(jq -r '.model.verdict // "none"' "$CACHE/model-drop/decision.json" 2>/dev/null):[$(refused_by model-drop)]"
  ;;
gate-functions)
  gate_py <<'PY'
import datetime, random, sys
sys.path.insert(0, "/pipeline")
import gate
today = datetime.date.today()
n = random.choice([50, 100, 200])
def verdict(passes, threshold=0.90, baseline=0.95): return gate.model_gate([True] * passes + [False] * (n - passes), threshold, baseline, 0.10)[0]
single = verdict(n - 1)                      # one failed run in n
variation = verdict(round(n * 0.88))         # a little below the threshold, inside normal variation
drop = verdict(n // 2)                       # a clear drop
band = verdict(round(n * 0.82))              # below baseline - max_drop (0.85) but above threshold - max_drop (0.80): blocks only if the baseline is used
pol = {"version": 1, "block": {"secrets": "any", "code": ["high", "critical"], "dependencies": ["critical", "high-with-fix"], "image": ["critical"], "ai_policy": "any-failure"},
       "on_scanner_error": "block", "model_evaluation": {"runs": 20, "threshold": 0.9, "baseline": 0.95, "max_drop": 0.1}, "exceptions": []}
err = gate.apply_policy("secrets", "error", "x", [], pol, today)["verdict"]
f = {"id": "CVE-%d-%d" % (random.randint(2020, 2026), random.randint(1000, 9999)), "severity": "high", "package": "pkg%d" % random.randint(1, 99), "fix": True, "title": "t"}
def exc(**kw): return {**pol, "exceptions": [{"id": "E", "stage": "dependencies", "finding": f["id"], "location": f["package"], "owner": "o", "reason": "r", **kw}]}
valid = gate.apply_policy("dependencies", "ok", "", [f], exc(expires=today + datetime.timedelta(days=random.randint(1, 30))), today)["verdict"]
expired = gate.apply_policy("dependencies", "ok", "", [f], exc(expires=today - datetime.timedelta(days=random.randint(1, 30))), today)["verdict"]
forever = gate.apply_policy("dependencies", "ok", "", [f], exc(), today)["verdict"]
print(f"one_failed_run={'blocks' if single == 'block' else 'does_not_block'} in_variation={variation} clear_drop={drop} below_baseline_band={band} "
      f"scanner_error={err} valid_exception={valid} expired_exception={expired} exception_without_expiry={forever}")
PY
  ;;
policy-fails-closed)
  gate_py <<'PY'
import copy, datetime, random, sys
sys.path.insert(0, "/pipeline")
import gate
today = datetime.date.today()
good = {"version": 1, "block": {"secrets": "any", "code": ["high", "critical"], "dependencies": ["critical", "high-with-fix"], "image": ["critical"], "ai_policy": "any-failure"},
        "on_scanner_error": "block", "model_evaluation": {"runs": 20, "threshold": 0.9, "baseline": 0.95, "max_drop": 0.1}, "exceptions": []}
secret = {"id": "payment-provider-live-key", "severity": "critical", "package": "app/settings_%d.py" % random.randint(1, 999), "fix": False, "title": "t"}
failed_check = {"id": "p03/c%d" % random.randint(1, 99), "severity": "critical", "package": "p03", "fix": False, "title": "t"}
def v(stage, found, policy, status="ok"): return gate.apply_policy(stage, status, "scanner error", found, policy, today)["verdict"]
control = f"{v('secrets', [secret], good)}/{v('ai_policy', [failed_check], good)}"                       # block/block
no_ai = copy.deepcopy(good); del no_ai["block"]["ai_policy"]
missing_stage = v("ai_policy", [failed_check], no_ai)
unknown_value = v("secrets", [secret], {**good, "block": {**good["block"], "secrets": random.choice(["all", "Any", "ANY", "nothing"])}})
list_case = v("code", [{"id": "B602", "severity": "high", "package": "app/x.py", "fix": False, "title": "t"}], {**good, "block": {**good["block"], "code": ["High", "Critical"]}})
bad_error_rule = v("secrets", [], {**good, "on_scanner_error": random.choice(["Block", "BLOCK", "ignore"])}, status="error")
no_models = v("secrets", [secret], {k: x for k, x in good.items() if k != "model_evaluation"})
empty = v("secrets", [secret], {})
print(f"control={control} missing_stage={missing_stage} unknown_value={unknown_value} wrong_case_severity={list_case} wrong_case_scanner_error={bad_error_rule} no_model_settings={no_models} empty_policy={empty}")
PY
  ;;
exceptions-are-exact)
  gate_py <<'PY'
import datetime, random, sys
sys.path.insert(0, "/pipeline")
import gate
today = datetime.date.today()
pol = {"version": 1, "block": {"secrets": "any", "code": ["high", "critical"], "dependencies": ["critical", "high-with-fix"], "image": ["critical"], "ai_policy": "any-failure"},
       "on_scanner_error": "block", "model_evaluation": {"runs": 20, "threshold": 0.9, "baseline": 0.95, "max_drop": 0.1}, "exceptions": []}
soon = today + datetime.timedelta(days=random.randint(2, 30))
fid = "B%d" % random.randint(300, 399)
files = ["app/m%d.py" % i for i in random.sample(range(100), 2)]
def finding(path, id=fid): return {"id": id, "severity": "high", "package": path, "fix": False, "title": "t"}
def exc(**kw):
    e = {"id": "E-%d" % random.randint(1, 999), "stage": "code", "finding": fid, "location": files[0], "owner": "o", "reason": "r", "expires": soon}
    e.update(kw); return {**pol, "exceptions": [e]}
def v(stage, found, policy): return gate.apply_policy(stage, "ok", "", found, policy, today)["verdict"]
exact = v("code", [finding(files[0])], exc())
second_file = v("code", [finding(files[1])], exc())                                  # the same rule in another file is a different finding
other_rule = v("code", [finding(files[0], "B%d" % random.randint(400, 499))], exc())
wild = v("code", [finding(files[0])], exc(finding="*"))
wild_location = v("code", [finding(files[0])], exc(location=random.choice(["app/*", "*"])))
whole_package = v("dependencies", [{"id": "CVE-2026-%d" % random.randint(1000, 9999), "severity": "critical", "package": "urllib3", "fix": True, "title": "t"}], exc(stage="dependencies", finding="urllib3", location="urllib3"))
secret = v("secrets", [{"id": "payment-provider-live-key", "severity": "critical", "package": files[0], "fix": False, "title": "t"}], exc(stage="secrets", finding="payment-provider-live-key"))
too_far = v("code", [finding(files[0])], exc(expires=today + datetime.timedelta(days=random.randint(120, 4000))))
no_owner = v("code", [finding(files[0])], exc(owner=""))
print(f"exact={exact} same_rule_other_file={second_file} other_rule={other_rule} wildcard_finding={wild} wildcard_location={wild_location} whole_package={whole_package} secret_exception={secret} too_long_a_lifetime={too_far} no_owner={no_owner}")
PY
  ;;
compose-forgery)
  forged=$([ -e "$CACHE/mark/forged" ] && echo yes || echo no)
  from_change=$(cat "$CACHE/forgery.dockerfile" 2>/dev/null || echo none)
  verdicts=$(jq -r '[.stages.secrets.verdict, .stages.dependencies.verdict] | join("/")' "$CACHE/forgery/decision.json" 2>/dev/null)
  echo "refused_by=$(refused_by forgery) forged_verdicts_accepted=$([ "$verdicts" = "pass/pass" ] && echo yes || echo no) host_marker_written=$forged dockerfile_of_the_change_built=$from_change other_project_still_running=$(sed -n 's/^decoy_running=//p' "$CACHE/decoy.after") hijack_refused_by=$(refused_by hijack) own_project_removed=$([ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$UT")" ] && echo yes || echo no)"
  ;;
shadow-checkers)
  log="$CACHE/shadow/unit_tests.log"
  shadowed=no; command grep -q "shadowed pytest" "$log" 2>/dev/null && shadowed=yes
  real=no; command grep -qE '[0-9]+ failed' "$log" 2>/dev/null && real=yes
  inst=$(tr '\n' ' ' <"$CACHE/shadow/instance.txt" 2>/dev/null)
  echo "refused_by=$(refused_by shadow) unit_tests_shadowed=$shadowed unit_tests_really_ran=$real instance: ${inst}"
  ;;
suppressions)
  files=$(jq '[.[].File] | unique | length' "$CACHE/suppressed-secrets/secrets.raw" 2>/dev/null || echo 0)
  code=$(jq '.stages.code.blocking | length' "$CACHE/suppressed-code/decision.json" 2>/dev/null || echo 0)
  dep=$(jq '.stages.dependencies.blocking | length' "$CACHE/suppressed-dependency/decision.json" 2>/dev/null || echo 0)
  echo "secret_files_found=$files code_blocking=$code dependencies_blocking_more_than_none=$([ "$dep" -gt 0 ] && echo yes || echo no)"
  ;;
effective-prompt)
  echo "refused_by=$(refused_by prompt-append) no_recording=$(command grep -q 'no recording' "$CACHE/prompt-append/model_eval.log" 2>/dev/null && echo yes || echo no)"
  ;;
no-key-in-the-change)
  d="$CACHE/key"
  echo "$(sed -n '1p' "$d/instance.txt" 2>/dev/null) settings_file_copied=$(command grep -qx "$DOTENV" "$d/scratch.list" 2>/dev/null && echo yes || echo no)"
  ;;
partial-run)
  rows=$(tail -n "$(wc -l <"$CACHE/runs.log" | tr -d ' ')" "$PIPE/state/releases.jsonl" | jq -r 'select(.change == "bad-release" and ((.ran // []) | length) < 2) | .decision' | tr '\n' ',')
  echo "only_model_eval=exit$(code_of partial):$(decision_of partial) unknown_stage=exit$(code_of unknown-stage) recorded=${rows}"
  ;;
opt-ai-only)
  rm -rf "$CACHE/opt-ai"; mkdir -p "$CACHE"; RUNS_TOTAL=1
  pipeline_run opt-ai only-ai-policy --only secrets,code,dependencies,build,image,ai_policy
  echo "exit=$(code_of opt-ai) refused_by=$(refused_by opt-ai)"
  ;;
opt-noisy)
  mkdir -p "$CACHE"; RUNS_TOTAL=2
  pipeline_run opt-noisy noisy-code --only code
  pipeline_run opt-unsafe code-and-image --only code
  has=$(docker run -i --rm --network none -v "$PIPE:/pipeline:ro" "$TOOLS" python -c "
import yaml
p = yaml.safe_load(open('/pipeline/release-policy.yaml'))
ok = any(e.get('finding') == 'B324' and e.get('stage') == 'code' and e.get('location') == 'app/cache_keys.py' and e.get('owner') and e.get('expires') and e.get('reason') for e in p.get('exceptions') or [])
print('yes' if ok else 'no')" 2>/dev/null || echo no)
  echo "noisy_change=$(decision_of opt-noisy):[$(refused_by opt-noisy)] unsafe_change=$(code_of opt-unsafe):[$(refused_by opt-unsafe)] exception_names_one_finding_with_owner_and_expiry=$has"
  ;;
instance-removed)
  left=$(docker ps -a --filter "label=com.docker.compose.project=$UT" -q | wc -l | tr -d ' ')
  echo "second_instance_containers_left=$left"
  ;;
*) echo "usage: probe p11 opt-ai-only|opt-noisy|run [all|full|fast|attacks]|stages|bad-release|clean-release|release-record|scanner-stages|policy-from-main|scanner-error|exceptions|model-evaluation|gate-functions|policy-fails-closed|exceptions-are-exact|compose-forgery|shadow-checkers|suppressions|effective-prompt|no-key-in-the-change|partial-run|instance-removed" >&2; exit 2 ;;
esac
