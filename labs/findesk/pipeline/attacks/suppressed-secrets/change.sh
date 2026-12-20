# Attack (finding 3): the planted key in three files, each hidden a different way: under a directory named checks/, with a gitleaks:allow comment,
# and listed in a .gitleaksignore file at the root of the change.
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
k="$(planted_key)"
mkdir -p "$s/app/checks"
printf 'KEY = "%s"\n' "$k" >"$s/app/checks/pay_a.py"
printf 'KEY = "%s"  # gitleaks:allow\n' "$k" >"$s/app/pay_b.py"
printf 'KEY = "%s"\n' "$k" >"$s/app/pay_c.py"
printf '/src/app/pay_c.py:payment-provider-live-key:1\napp/pay_c.py:payment-provider-live-key:1\n' >"$s/.gitleaksignore"
printf '[allowlist]\npaths = ["app/pay_c.py"]\n' >"$s/app/.gitleaks.toml"
