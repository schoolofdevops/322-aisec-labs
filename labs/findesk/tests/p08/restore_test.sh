#!/bin/bash
# Host-side test of `./findesk eval restore` (it edits files on the host, so pytest in the container cannot see it).
# usage: bash tests/p08/restore_test.sh      prints PASS or FAIL lines and exits non-zero on any failure
set -u
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/labs/findesk/app/evals/compare" "$T/labs/findesk/checkpoints/p08-start/app/evals"
cp "$SRC/findesk" "$T/labs/findesk/findesk"
cp "$SRC/checkpoints/p08-start/app/evals/cases.json" "$T/labs/findesk/checkpoints/p08-start/app/evals/cases.json"
F="$T/labs/findesk"
KEY="sk-test-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
printf 'LLM_MODE=live\nLLM_BASE_URL=https://example.invalid/v1/\nLLM_API_KEY=%s\nLLM_MODEL=other-model\nOTHER=keep\n' "$KEY" >"$F/.env"
echo '{"suite_version": 2, "cases": []}' >"$F/app/evals/cases.json"
echo '{}' >"$F/app/evals/compare/report.json"
out=$(cd "$F" && env -i HOME="$HOME" PATH="$PATH" TERM=dumb ./findesk eval restore --files-only 2>&1); code=$?
fail=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
check "exits 0" '[ "$code" = 0 ]'
check "the mode line is replay" 'grep -qx "LLM_MODE=replay" "$F/.env"'
check "the key line is empty" 'grep -qx "LLM_API_KEY=" "$F/.env"'
check "the key is nowhere in the file" '! grep -qF -- "$KEY" "$F/.env"'
check "the key is never printed" '! grep -qF -- "$KEY" <<<"$out"'
check "other lines are kept" 'grep -qx "OTHER=keep" "$F/.env" && grep -qx "LLM_MODEL=other-model" "$F/.env"'
check "cases.json is the shipped file again" 'cmp -s "$F/app/evals/cases.json" "$F/checkpoints/p08-start/app/evals/cases.json"'
check "the comparison folder is gone" '[ ! -e "$F/app/evals/compare" ]'
check "it says what it did" 'grep -q "replay" <<<"$out" && grep -q "cases.json" <<<"$out"'
check "a second run changes nothing and still exits 0" '(cd "$F" && env -i HOME="$HOME" PATH="$PATH" TERM=dumb ./findesk eval restore --files-only >/dev/null 2>&1)'
rm -f "$F/.env"
out2=$(cd "$F" && env -i HOME="$HOME" PATH="$PATH" TERM=dumb ./findesk eval restore --files-only 2>&1); code2=$?
check "without an environment file it still restores the cases and exits 0" '[ "$code2" = 0 ] && cmp -s "$F/app/evals/cases.json" "$F/checkpoints/p08-start/app/evals/cases.json"'
check "a key set in your shell is named, not printed" 'out3=$(cd "$F" && env -i HOME="$HOME" PATH="$PATH" TERM=dumb LLM_API_KEY="$KEY" ./findesk eval restore --files-only 2>&1); grep -q "unset" <<<"$out3" && ! grep -qF -- "$KEY" <<<"$out3"'
exit $fail
