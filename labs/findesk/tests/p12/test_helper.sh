#!/usr/bin/env bash
# Tests of the Project 12 parts of the helper (./findesk k8s up|down|status, reset p12, checkpoint p12-*) against stand-in kind, kubectl and docker
# programs: no cluster is touched. The stand-ins log every call to a file and answer from environment variables.
#   STUB_CLUSTERS  the kind clusters that exist (space separated)      STUB_MARKED  1 when the node of the existing cluster carries the lab's mark
#   STUB_COMPOSE   container ids that the Compose project of Project 12 owns (empty: none)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
LAB="$TMP/labs/findesk"; mkdir -p "$LAB" "$TMP/bin"
cp "$HERE/findesk" "$LAB/findesk"; cp -R "$HERE/k8s" "$LAB/k8s"; cp -R "$HERE/optional" "$LAB/optional"; rm -rf "$LAB/k8s/p12"
LOG="$TMP/calls.log"; : >"$LOG"
cat >"$TMP/bin/kind" <<'STUB'
#!/usr/bin/env bash
echo "kind $*" >>"$STUB_LOG"
case "$1 $2" in
  "get clusters") for c in $STUB_CLUSTERS; do echo "$c"; done ;;
  "create cluster"|"export kubeconfig") while [ $# -gt 0 ]; do [ "$1" = --kubeconfig ] && echo "stub kubeconfig" >"$2"; shift; done ;;
esac
exit 0
STUB
cat >"$TMP/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_LOG"
case "$*" in
  *"get nodes -l findesk.schoolofdevops.io/lab=p12"*) [ "${STUB_MARKED:-0}" = 1 ] && echo "node/stub-control-plane" ;;
  *"get nodes"*) echo "stub-control-plane   Ready" ;;
esac
exit 0
STUB
cat >"$TMP/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) [ -n "${STUB_COMPOSE:-}" ] && echo "$STUB_COMPOSE" ;;
esac
exit 0
STUB
chmod +x "$TMP/bin/"*
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; [ -z "${2:-}" ] || echo "     $2"; }
check() { if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }
run() {   # run <args...>: the helper in the scratch tree with the stand-ins first on PATH; sets OUT and RC
  : >"$LOG"
  OUT=$(env -i HOME="$HOME" PATH="$TMP/bin:$PATH" TERM=dumb LANG=C.UTF-8 STUB_LOG="$LOG" STUB_CLUSTERS="${STUB_CLUSTERS:-}" STUB_MARKED="${STUB_MARKED:-0}" STUB_COMPOSE="${STUB_COMPOSE:-}" \
    FINDESK_K8S_NAME=tcl FINDESK_PROJECT=tproj "$LAB/findesk" "$@" 2>&1); RC=$?
}
called() { grep -q -- "$1" "$LOG"; }

# up: a cluster of that name that the lab did not create is neither adopted nor changed
STUB_CLUSTERS="tcl" STUB_MARKED=0 run k8s up
check "up: refuses a cluster this lab did not create" '[ $RC -ne 0 ] && grep -q "did not create" <<<"$OUT"' "rc=$RC out=$OUT"
check "up: names the variable that picks another cluster name" 'grep -q "FINDESK_K8S_NAME" <<<"$OUT"'
check "up: changes nothing in the foreign cluster" '! called "kubectl .*apply" && ! called "kind create" && ! called "kind load" && ! called "label"'
check "up: leaves no kubeconfig file behind for the foreign cluster" '[ ! -e "$LAB/.kubeconfig-p12" ]'
# up: a cluster that does not exist is created and marked
STUB_CLUSTERS="" STUB_MARKED=0 run k8s up
check "up: creates the cluster when none of that name exists" '[ $RC -eq 0 ] && called "kind create cluster --name tcl"' "rc=$RC out=$OUT"
check "up: marks the node it created" 'called "label node --all findesk.schoolofdevops.io/lab=p12"'
check "up: waits for the stand-ins, the host listener included" 'called "rollout status deploy/model-api deploy/elsewhere deploy/host-listener"'
# up: a cluster the lab created is kept
rm -f "$LAB/.kubeconfig-p12"
STUB_CLUSTERS="tcl" STUB_MARKED=1 run k8s up
check "up: keeps a cluster that carries the mark" '[ $RC -eq 0 ] && ! called "kind create" && called "apply -f"' "rc=$RC out=$OUT"

# down: only a cluster the lab created is deleted
echo kept >"$LAB/.kubeconfig-p12"
STUB_CLUSTERS="tcl" STUB_MARKED=0 run k8s down
check "down: refuses a cluster this lab did not create" '[ $RC -ne 0 ] && grep -q "did not create" <<<"$OUT" && ! called "kind delete"' "rc=$RC out=$OUT"
check "down: tells how to delete a cluster that is really yours" 'grep -q "kind delete cluster --name tcl" <<<"$OUT"'
check "down: keeps the kubeconfig file of a cluster it did not delete" '[ -e "$LAB/.kubeconfig-p12" ]'
STUB_CLUSTERS="tcl" STUB_MARKED=1 run k8s down
check "down: deletes a cluster that carries the mark" '[ $RC -eq 0 ] && called "kind delete cluster --name tcl"' "rc=$RC out=$OUT"
check "down: removes the kubeconfig file" '[ ! -e "$LAB/.kubeconfig-p12" ]'
STUB_CLUSTERS="" STUB_COMPOSE="abc123" run k8s down
check "down: removes the Compose stack of the project by its name, with no file needed (any order of the optional sections)" 'called "compose -p tproj-p12 down"' "$(cat "$LOG")"
STUB_CLUSTERS="" STUB_COMPOSE="" run k8s down
check "down: does not touch Compose when the project has no container" '! called "docker compose"'

# reset p12: the manifests are put back whatever the cluster is; the namespace is removed only from a cluster the lab created
mkdir -p "$LAB/k8s/p12"; echo old >"$LAB/k8s/p12/compose.yaml"; echo old >"$LAB/.kubeconfig-p12"
STUB_CLUSTERS="tcl" STUB_MARKED=0 run reset p12
check "reset: leaves the namespace of a foreign cluster alone and says why" '[ $RC -eq 0 ] && ! called "delete namespace" && grep -q "did not create" <<<"$OUT"' "rc=$RC out=$OUT"
check "reset: the start manifests are in place" '[ -s "$LAB/k8s/p12/hardening.yaml" ] && [ ! -e "$LAB/k8s/p12/compose.yaml" ]'
STUB_CLUSTERS="tcl" STUB_MARKED=1 STUB_COMPOSE="abc123" run reset p12
check "reset: removes the namespace from a cluster that carries the mark" '[ $RC -eq 0 ] && called "delete namespace app"'
check "reset: stops the Compose stack before the Compose file goes (the old teardown left it running)" 'called "compose -p tproj-p12 down"'

# checkpoints
run checkpoint p12-reference
check "checkpoint p12-reference: one command applies the whole reference" 'grep -q "kubectl apply -k k8s/p12" <<<"$OUT" && ! grep -q "apply -f" <<<"$OUT"'
check "checkpoint p12-reference: the kustomization lists the accounts and both policy files" 'for f in serviceaccounts.yaml network-policies.yaml network-allows.yaml hardening.yaml; do grep -q "$f" "$LAB/k8s/p12/kustomization.yaml" || exit 1; done'
check "checkpoint p12-reference: every listed file exists" 'for f in $(sed -n "s/^  - \([a-z0-9-]*\.yaml\)$/\1/p; s/^  - path: \(.*\)$/\1/p" "$LAB/k8s/p12/kustomization.yaml"); do [ -s "$LAB/k8s/p12/$f" ] || { echo "missing $f"; exit 1; }; done'
run checkpoint p12-start
check "checkpoint p12-start: the patch is already listed, and the places for the learner's files are marked" 'grep -q "path: hardening.yaml" "$LAB/k8s/p12/kustomization.yaml" && grep -q "Part C: list serviceaccounts.yaml" "$LAB/k8s/p12/kustomization.yaml" && grep -q "Part D, first edit: list network-policies.yaml" "$LAB/k8s/p12/kustomization.yaml" && grep -q "Part D, second edit: list network-allows.yaml" "$LAB/k8s/p12/kustomization.yaml"'
check "checkpoint p12-start: no linter config yet (the learner writes it); the reference carries one" '[ ! -e "$LAB/k8s/p12/kube-linter.yaml" ] && [ -s "$LAB/k8s/p12-reference/kube-linter.yaml" ]'

# optional p12: the patch file and its entry in the kustomization are supplied, and a second run adds no second entry
run checkpoint p12-start
run optional p12
check "optional p12: the shipper patch is in place and listed once" '[ $RC -eq 0 ] && [ -s "$LAB/k8s/p12/shipper-patch.yaml" ] && [ "$(grep -c "path: shipper-patch.yaml" "$LAB/k8s/p12/kustomization.yaml")" = 1 ]' "rc=$RC out=$OUT"
run optional p12
check "optional p12: a second run keeps one entry" '[ "$(grep -c "path: shipper-patch.yaml" "$LAB/k8s/p12/kustomization.yaml")" = 1 ]'
check "optional p12: the entry targets the api Deployment only" 'sed -n "/path: shipper-patch.yaml/,\$p" "$LAB/k8s/p12/kustomization.yaml" | grep -q "name: api"'

echo; echo "helper tests: $pass passed, $fail failed"
[ "$fail" = 0 ]
