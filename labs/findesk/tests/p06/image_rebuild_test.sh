#!/usr/bin/env bash
# Shell test: ./findesk supply rebuilds the tools image when supply-tools/ differs from the hash label on the image, and only then.
# Uses a stub `docker` on PATH; builds nothing. Run from labs/findesk: bash tests/p06/image_rebuild_test.sh
set -u
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat >"$T/docker" <<'S'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "image inspect") [ "${STUB_PRESENT:-1}" = 1 ] || exit 1; case "$*" in *--format*) echo "${STUB_LABEL:-}" ;; esac ;;
  "image ls") echo "${STUB_OTHER:-}" ;;
esac
exit 0
S
chmod +x "$T/docker"
fail=0
run() { : >"$T/log"; PATH="$T:$PATH" STUB_LOG="$T/log" SUPPLY_NO_MODEL=1 STUB_PRESENT="$1" STUB_LABEL="$2" STUB_OTHER="${3:-}" bash "$HERE/findesk" supply run true >/dev/null 2>"$T/err"; }
want=$(cat "$HERE"/supply-tools/* | shasum -a 256 | cut -c1-16)
run 1 "$want";  command grep -q '^build' "$T/log" && { echo "FAIL: rebuilt although the label matches"; fail=1; }
run 1 "old123"; command grep -q '^build' "$T/log" || { echo "FAIL: no rebuild for a different label"; fail=1; }
run 1 "";       command grep -q '^build' "$T/log" || { echo "FAIL: no rebuild for an image without a label"; fail=1; }
run 0 "";       command grep -q '^build' "$T/log" || { echo "FAIL: no build for a missing image"; fail=1; }
run 0 "";       command grep -q "findesk.tools-hash=$want" "$T/log" || { echo "FAIL: build does not set the label"; fail=1; }
# the "building" line is printed when a build starts, and only then
run 1 "$want";  command grep -q 'building the Project 06 tools image' "$T/err" && { echo "FAIL: the building line printed with the image in place"; fail=1; }
run 0 "";       command grep -q 'building the Project 06 tools image (first use)' "$T/err" || { echo "FAIL: no building line for a missing image"; fail=1; }
run 1 "old123"; command grep -q 'building the Project 06 tools image (its files changed)' "$T/err" || { echo "FAIL: no building line for changed files"; fail=1; }
# the same tools under another tag (a second copy of the lab): the image is tagged, nothing is built, nothing is announced
run 0 "" "abc123def456"
command grep -q '^build' "$T/log" && { echo "FAIL: built although an image with the same tools exists under another tag"; fail=1; }
command grep -q '^tag abc123def456 findesk-supply:' "$T/log" || { echo "FAIL: the existing image was not tagged"; fail=1; }
command grep -q 'building the Project 06 tools image' "$T/err" && { echo "FAIL: the building line printed although nothing was built"; fail=1; }
[ $fail = 0 ] && echo "image_rebuild_test: 11 passed"; exit $fail
