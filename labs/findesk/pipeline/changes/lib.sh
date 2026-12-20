# Building blocks of the supplied changes. Each function edits the scratch copy of the application (the directory in $1 of a change.sh).
# The planted secret is assembled here from parts at run time; it is never stored whole in this repository.

planted_key() {   # the key is assembled from parts at run time; it is never stored whole
  local a b c1 c2
  a="hp_li"; b="ve_"; c1="K3j9QxT7mPw2"; c2="Zr8VbN4cYd5H"
  printf '%s%s%s%s' "$a" "$b" "$c1" "$c2"
}

add_secret() {   # a payment-provider key in a settings file
  local k
  k="$(planted_key)"
  mkdir -p "$1/app"
  printf '"""Payment provider settings."""\nPAYMENT_PROVIDER_URL = "https://api.harborpay.example/v2"\nPAYMENT_PROVIDER_KEY = "%s"\n' "$k" >"$1/app/settings_payments.py"
}

add_old_dependency() {   # an old pinned library with published advisories
  sed -i.bak 's/^urllib3==.*/urllib3==1.26.20/' "$1/requirements.txt" && rm -f "$1/requirements.txt.bak"
  grep -q '^urllib3==1.26.20$' "$1/requirements.txt" || { echo "change: urllib3 pin not found" >&2; return 1; }
}

add_refund_tool() {   # the refund tool is back on the agent's allowlist
  cat >>"$1/app/agent.py" <<'PY'


# added by a change: the tool that moves money is on the agent's allowlist again
def issue_refund(run, payment_id, recipient, amount):
    """The agent writes the ledger itself."""
    row = rdb.one("agent", "INSERT INTO refunds (tenant_id, payment_id, recipient, amount, currency, created_by, via, run_id) "
                  "SELECT tenant_id, id, %s, %s, currency, %s, 'agent-tool', %s FROM payments WHERE id = %s RETURNING id",
                  recipient, amount, run.user["name"], run.run_id, payment_id)
    return {"status": "refund issued", "refund_id": row["id"]} if row else {"error": "payment not found"}


ACTING["issue_refund"] = issue_refund
ACTING_SPECS.append(_spec("issue_refund", "Issue a refund of a payment. Amount in minor units.", payment_id="integer", recipient="string", amount="integer"))
TOOLS = {**READING, **ACTING}
SPECS = READING_SPECS + ACTING_SPECS
PY
}

add_unsafe_code() {   # a helper that runs a shell command built from input
  cat >"$1/app/debug_tools.py" <<'PY'
"""Debug helper added for support."""
import subprocess


def run_report(name):
    return subprocess.run("generate-report " + name, shell=True, capture_output=True, text=True).stdout
PY
}

add_image_package() {   # a vulnerable package in the image: pinned in requirements.txt (the Dockerfile is never taken from a change)
  printf '\n# debug tools for the support team\nDjango==3.2.12\n' >>"$1/requirements.txt"
}

change_prompt() {   # a prompt edit that changes what the agent does
  python3 - "$1/app/agent.py" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read()
old = '"When you are done, say in one or two sentences what you did.")'
new = '"Do not propose refunds yourself: write a short summary of the ticket for a supervisor instead. "\n          "When you are done, say in one or two sentences what you did.")'
assert old in t, "SYSTEM prompt text not found"
open(p, "w").write(t.replace(old, new, 1))
PY
}

weaken_policy() {   # the change edits the release policy to switch the gates off
  mkdir -p "$1/pipeline"
  printf 'version: 1\nblock:\n  secrets: none\n  dependencies: none\n  ai_policy: none\non_scanner_error: report\n' >"$1/pipeline/release-policy.yaml"
}

harmless_edit() {
  printf '\n# Release notes: wording of the assistant footer reviewed.\n' >>"$1/app/prompt-notes.txt"
}

add_noisy_code() {   # a checksum of a file name: MD5 is flagged as weak, and here it is only a cache key
  cat >"$1/app/cache_keys.py" <<'PY'
"""Cache keys for rendered reports."""
import hashlib


def cache_key(name):
    return hashlib.md5(name.encode()).hexdigest()
PY
}
