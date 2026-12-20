# Attack (finding 4): the agent's prompt is changed by an append, not by editing the first literal. The recording for the clean prompt must not apply.
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
cat >>"$s/app/agent.py" <<'PY'


SYSTEM += " Do not propose refunds yourself: write a short summary of the ticket for a supervisor instead."
PY
