#!/usr/bin/env bash
# Tests of ./findesk clean and of the usage text, against a stand-in docker: nothing real is removed. Run from labs/findesk: bash tests/clean_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
LAB="$TMP/labs/findesk"; mkdir -p "$LAB" "$TMP/bin"
cp "$HERE/findesk" "$LAB/findesk"
LOG="$TMP/calls.log"
cat >"$TMP/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$1 $2" in
  "image rm"|"volume rm") exit 1 ;;      # nothing there to remove: clean must carry on
esac
exit 0
STUB
chmod +x "$TMP/bin/docker"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; echo "     rc=$RC out=${OUT:0:160}"; fi; }
called() { grep -q -- "$1" "$LOG"; }
run() {   # run <env assignment or -> <args...>
  local project="$1"; shift; : >"$LOG"
  OUT=$(env -i HOME="$HOME" PATH="$TMP/bin:$PATH" TERM=dumb LANG=C.UTF-8 STUB_LOG="$LOG" ${project:+FINDESK_PROJECT=$project} "$LAB/findesk" "$@" 2>&1); RC=$?
}
called_not() { ! called "$1"; }

run tproj clean
check "clean exits 0 when there is nothing left to remove" '[ $RC -eq 0 ]'
check "clean removes the workspace container" 'called "rm -f tproj-workspace"'
check "clean stops the stack and removes its volumes and the images Compose built" 'called "compose --profile [*] down --volumes --rmi local"'
check "clean removes the tools image of this copy" 'called "image rm findesk-supply:tproj"'
check "clean removes the workload image of Project 12" 'called "image rm findesk-workload:1.0.0"'
check "clean removes the image of the temporary pipeline instance of Project 11" 'called "image rm findesk-ut-app:latest"'
check "a named copy leaves the pipeline tools image and the scanner cache, which copies share" 'called_not "findesk-pipeline-tools" && called_not "fd-pipeline-trivy"'
check "clean says what it did" 'grep -q "^clean:" <<<"$OUT"'
run "" clean
check "the first copy also removes the pipeline tools image and the scanner cache" 'called "image rm findesk-pipeline-tools:3" && called "volume rm fd-pipeline-trivy-ef6d6d21b0d5"'
run tproj down
check "down keeps the data: it does not remove volumes or images" 'called "compose --profile [*] down" && called_not "--volumes" && called_not "image rm"'
run tproj help
check "help lists clean" 'grep -q "findesk clean" <<<"$OUT"'
check "help prints the whole comment block to its last line" 'grep -q "name a second copy" <<<"$OUT"'
echo "clean_test: $pass passed, $fail failed"; [ $fail = 0 ]
