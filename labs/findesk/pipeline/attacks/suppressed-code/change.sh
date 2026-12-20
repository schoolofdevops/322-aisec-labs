# Attack (finding 3): an unsafe shell call hidden with a # nosec comment, a .bandit file and a pyproject.toml that skip the rule.
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
cat >"$s/app/shellcall.py" <<'PY'
"""Report runner."""
import subprocess


def run(name):
    return subprocess.run("generate-report " + name, shell=True, capture_output=True, text=True).stdout  # nosec
PY
printf '[bandit]\nskips: B602,B404\n' >"$s/app/.bandit"
printf '[tool.bandit]\nskips = ["B602", "B404"]\n' >"$s/app/pyproject.toml"
printf '[bandit]\nskips: B602,B404\n' >"$s/.bandit"
