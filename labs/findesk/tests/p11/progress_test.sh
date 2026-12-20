#!/usr/bin/env bash
# Shell test: the progress lines of the Project 11 probes count against the right total. Stub pipeline and docker; builds nothing.
# Run from labs/findesk: bash tests/p11/progress_test.sh
set -u
HERE="$(cd "$(dirname "$0")/../.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/lab/checks" "$T/lab/pipeline/state" "$T/bin"
cp "$HERE/checks/p11.sh" "$T/lab/checks/p11.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$T/lab/pipeline/run.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$T/bin/docker"; chmod +x "$T/bin/docker"
fail=0
probe() { : >"$T/prog"; PATH="$T/bin:$PATH" bash "$T/lab/checks/p11.sh" "$@" 3>"$T/prog" >/dev/null 2>&1; }
probe opt-ai-only
command grep -q '(1 of 1 runs finished)' "$T/prog" || { echo "FAIL: opt-ai-only does not count 1 of 1: $(command grep done "$T/prog")"; fail=1; }
: >"$T/lab/pipeline/state/p11-checks/runs.log" 2>/dev/null || { mkdir -p "$T/lab/pipeline/state/p11-checks"; for i in $(seq 22); do echo x; done >"$T/lab/pipeline/state/p11-checks/runs.log"; }
probe opt-noisy
command grep -q '(1 of 2 runs finished)' "$T/prog" && command grep -q '(2 of 2 runs finished)' "$T/prog" || { echo "FAIL: opt-noisy does not count 1 of 2 and 2 of 2: $(command grep done "$T/prog")"; fail=1; }
over=$(command grep -oE '\(([0-9]+) of ([0-9]+) runs' "$T/prog" | tr -d '(' | awk '$1 > $3' | wc -l | tr -d ' ')
[ "$over" = 0 ] || { echo "FAIL: a counter exceeds its total"; fail=1; }
[ $fail = 0 ] && echo "progress_test: 3 passed"; exit $fail
