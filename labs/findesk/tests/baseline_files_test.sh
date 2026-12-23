#!/usr/bin/env bash
# Test that a checkpoint (and so `./findesk reset pNN`) puts back every file of the baseline application that no checkpoint carries
# (app/prompt.txt, llm.py, ...), so an edit made in an optional section does not follow the learner into later projects.
# Runs against a copy of the lab folder with a stand-in docker: nothing real is started. Run from labs/findesk: bash tests/baseline_files_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
LAB="$TMP/labs/findesk"; mkdir -p "$LAB" "$TMP/bin"
cp -R "$HERE/findesk" "$HERE/checkpoints" "$HERE/data" "$LAB/" 2>/dev/null
mkdir -p "$LAB/app"; cp -R "$HERE/app/." "$LAB/app/"
printf '#!/usr/bin/env bash\nexit 0\n' >"$TMP/bin/docker"; chmod +x "$TMP/bin/docker"
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; fi; }
put() { env -i HOME="$HOME" PATH="$TMP/bin:$PATH" TERM=dumb LANG=C.UTF-8 "$LAB/findesk" checkpoint "$1" >/dev/null 2>&1; }

put p01-start
orig_prompt=$(cd "$HERE" && git show HEAD:labs/findesk/app/prompt.txt 2>/dev/null || cat "$HERE/app/prompt.txt")
printf '\nExtra paragraph added in an optional section.\n' >>"$LAB/app/prompt.txt"
echo "# edited" >>"$LAB/app/llm.py"
rm -f "$LAB/app/tools/definitions.py"
for project in p01-start p01-reference p02-start p03-start p07-start p10-start; do
  put "$project"
  check "$project: app/prompt.txt is the baseline again" '[ "$(cat "$LAB/app/prompt.txt")" = "$orig_prompt" ]'
  check "$project: app/llm.py is the baseline again" '! grep -q "# edited" "$LAB/app/llm.py"'
  check "$project: app/tools/definitions.py is back" '[ -f "$LAB/app/tools/definitions.py" ]'
  printf '\nExtra paragraph\n' >>"$LAB/app/prompt.txt"; echo "# edited" >>"$LAB/app/llm.py"; rm -f "$LAB/app/tools/definitions.py"
done
# Guard: every file of the baseline application is carried by checkpoints/base (or by a checkpoint, which then overrides it), so a new baseline file cannot be forgotten
missing=""
for f in $(cd "$HERE" && git ls-files app 2>/dev/null); do
  rel=${f#app/}; [ -f "$HERE/checkpoints/base/app/$rel" ] || ls "$HERE"/checkpoints/*/app/"$rel" >/dev/null 2>&1 || missing="$missing $f"
done
check "every tracked file under app/ is in checkpoints/base or a checkpoint (missing:${missing:- none})" '[ -z "$missing" ]'
echo "baseline_files_test: $pass passed, $fail failed"; [ $fail = 0 ]
