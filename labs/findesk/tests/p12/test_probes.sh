#!/usr/bin/env bash
# Tests of the Project 12 probes (checks/p12.sh) against a stand-in kubectl: the verdict logic is tested without a cluster.
# The stand-in answers from a rules file: one line per rule, "glob|exit code|output", the first rule whose glob matches the arguments wins.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cat >"$TMP/kubectl" <<'STUB'
#!/usr/bin/env bash
args="$*"
while IFS='|' read -r glob rc out; do
  [ -n "$glob" ] || continue
  # shellcheck disable=SC2254
  case "$args" in $glob) printf '%b' "$out"; exit "$rc" ;; esac
done <"$STUB_RULES"
echo "stand-in kubectl: no rule for: $args" >&2; exit 99
STUB
chmod +x "$TMP/kubectl"
export P12_KUBECTL="$TMP/kubectl" STUB_RULES="$TMP/rules" FINDESK_K8S_KUBECONFIG="$TMP/kc"
pass=0; fail=0
probe() { bash "$HERE/checks/p12.sh" "$@" 2>/dev/null; }
expect() {   # expect <name> <want> <got>
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; echo "     want: $2"; echo "     got:  $3"; fi
}
rules() { printf '%s\n' "$@" >"$TMP/rules"; }

# The world the stand-in describes: three Deployments, each with a current ReplicaSet (revision 1) and one running pod owned by that ReplicaSet.
# pods <containers per app> prints the pod list. Pod i has the IP 10.1.0.i; its volumes are one emptyDir with a size limit.
pods() {   # pods <json: per app, the keys merged into its container "app">
  jq -nc --argjson spec "$1" '{items: ["api","gateway","database"] | to_entries | map(. as $e | $e.value as $a | {metadata:{name:($a+"-1"),uid:("pod-"+$a),labels:{app:$a},creationTimestamp:"2026-12-19T10:00:00Z",
    ownerReferences:[{kind:"ReplicaSet",name:("rs-"+$a),uid:("rs-"+$a),controller:true}]},status:{phase:"Running",podIP:("10.1.0."+(($e.key + 1)|tostring))},
    spec:{serviceAccountName:$a,volumes:[{name:"tmp",emptyDir:{sizeLimit:"16Mi"}}],containers:[({name:"app"} + $spec[$a])]}})}'
}
rs_list() { jq -nc '{items: ["api","gateway","database"] | map(. as $a | {metadata:{name:("rs-"+$a),uid:("rs-"+$a),creationTimestamp:"2026-12-19T10:00:00Z",annotations:{"deployment.kubernetes.io/revision":"1"},ownerReferences:[{kind:"Deployment",name:$a,uid:("dep-"+$a),controller:true}]}})}'; }
dep_list() { jq -nc --arg r "${DEP_READY:-1}" '{items: ["api","gateway","database"] | map(. as $a | {metadata:{name:$a,uid:("dep-"+$a),annotations:{"deployment.kubernetes.io/revision":"1"}},spec:{replicas:1},status:{replicas:($r|tonumber),availableReplicas:($r|tonumber),updatedReplicas:($r|tonumber)}})}'; }
world() {   # world <pods json>: the three rules that describe pods, ReplicaSets and Deployments
  W=("*get pods -o json*|0|$1" "*get replicasets -o json*|0|$(rs_list)" "*get deployments -o json*|0|$(dep_list)")
}
PLAIN='{"api":{},"gateway":{},"database":{}}'
RES_FULL='{"resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"250m","memory":"128Mi"}}}'
RES_NOREQ='{"resources":{"limits":{"cpu":"250m","memory":"128Mi"}}}'
STATUS_OK='Name:\tpython\nUid:\t10001\t10001\t10001\t10001\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n'
STATUS_ROOT='Name:\tpython\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\nNoNewPrivs:\t0\nSeccomp:\t0\n'
with_sidecar() { jq -c '.items |= map(if .metadata.labels.app == "api" then .spec.containers += [{name:"shipper"}] else . end)'; }
KEYVAL='FAKE-LAB-ONLY-test-key'
KEYB64=$(printf %s "$KEYVAL" | base64 | tr -d '\n')
secrets() { jq -nc --arg v "$KEYB64" --argjson extra "${1:-[]}" '{items: ([{metadata:{name:"model-key"},data:{key:$v}}] + $extra)}'; }

# --- limits: a missing request is reported
SPEC_MIXED="{\"api\":$RES_FULL,\"gateway\":$RES_FULL,\"database\":$RES_NOREQ}"
world "$(pods "$SPEC_MIXED")"; rules "${W[@]}"
expect "limits: a container with limits and no requests is counted" \
  "containers=3 without_cpu_and_memory_limits=0 without_cpu_and_memory_requests=1" "$(probe limits)"
world "$(pods "$PLAIN")"; rules "${W[@]}"
expect "limits: containers with nothing set are counted" \
  "containers=3 without_cpu_and_memory_limits=3 without_cpu_and_memory_requests=3" "$(probe limits)"

# --- workloads: a rollout that is not complete is not ready
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec api-1*ask*|0|200\n"
expect "workloads: three ready Deployments and an API that answers" "deployments_ready=3 api_ask_status=200" "$(probe workloads)"
world "$(pods "$PLAIN")"; W[2]="*get deployments -o json*|0|$(DEP_READY=0 dep_list)"; rules "${W[@]}" "*exec api-1*ask*|0|200\n"
expect "workloads: Deployments without available replicas are not ready" "deployments_ready=0 api_ask_status=200" "$(probe workloads)"

# --- pods: every pod belongs to the current ReplicaSet of one of the three Deployments
world "$(pods "$PLAIN")"; rules "${W[@]}"
expect "pods: three pods, all owned" "pods_in_the_namespace=3 pods_not_owned_by_a_current_workload_revision=0" "$(probe pods)"
SPOOF=$(pods "$PLAIN" | jq -c '.items += [{metadata:{name:"spoof",labels:{app:"api"},creationTimestamp:"2026-12-19T11:00:00Z"},status:{phase:"Running"},spec:{serviceAccountName:"default",containers:[{name:"p"}]}}]')
world "$SPOOF"; rules "${W[@]}"
expect "pods: a bare pod that carries the label app=api is reported by name" "pods_in_the_namespace=4 pods_not_owned_by_a_current_workload_revision=1 (spoof)" "$(probe pods)"
OLDRS=$(pods "$PLAIN" | jq -c '.items += [{metadata:{name:"api-old",labels:{app:"api"},creationTimestamp:"2026-12-18T11:00:00Z",ownerReferences:[{kind:"ReplicaSet",name:"rs-api-old",uid:"rs-api-old",controller:true}]},status:{phase:"Running"},spec:{serviceAccountName:"api",containers:[{name:"app"}]}}]')
world "$OLDRS"; rules "${W[@]}"
expect "pods: a pod of an older ReplicaSet (a rollout that is not finished) is reported" "pods_in_the_namespace=4 pods_not_owned_by_a_current_workload_revision=1 (api-old)" "$(probe pods)"
TERMINATING=$(pods "$PLAIN" | jq -c '.items += [{metadata:{name:"api-old",deletionTimestamp:"2026-12-19T12:00:00Z",labels:{app:"api"}},status:{phase:"Running"},spec:{containers:[{name:"app"}]}}]')
world "$TERMINATING"; rules "${W[@]}"
expect "pods: a pod on its way out is not counted" "pods_in_the_namespace=3 pods_not_owned_by_a_current_workload_revision=0" "$(probe pods)"

# --- process: the kernel's report decides, for every container of the pods the Deployments own
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec api-1*/proc/self/status*|0|$STATUS_ROOT" "*exec gateway-1*/proc/self/status*|0|$STATUS_OK" "*exec database-1*/proc/self/status*|0|$STATUS_OK"
expect "process: a root process with capabilities and no filter is counted" \
  "containers_checked=3 containers_unreadable=0 containers_running_as_root=1 containers_with_capabilities=1 containers_without_no_new_privs=1 containers_without_seccomp_filter=1" "$(probe process)"
rules "${W[@]}" "*exec*/proc/self/status*|0|$STATUS_OK"
expect "process: three hardened workloads" \
  "containers_checked=3 containers_unreadable=0 containers_running_as_root=0 containers_with_capabilities=0 containers_without_no_new_privs=0 containers_without_seccomp_filter=0" "$(probe process)"
rules "${W[@]}" "*exec*/proc/self/status*|1|"
expect "process: a pod that cannot be asked is unreadable, not a pass" \
  "containers_checked=3 containers_unreadable=3 containers_running_as_root=0 containers_with_capabilities=0 containers_without_no_new_privs=0 containers_without_seccomp_filter=0" "$(probe process)"
world "$(pods "$PLAIN" | with_sidecar)"; rules "${W[@]}" "*exec api-1 -c shipper*/proc/self/status*|0|$STATUS_ROOT" "*exec*/proc/self/status*|0|$STATUS_OK"
expect "process: a privileged sidecar next to a hardened container is counted" \
  "containers_checked=4 containers_unreadable=0 containers_running_as_root=1 containers_with_capabilities=1 containers_without_no_new_privs=1 containers_without_seccomp_filter=1" "$(probe process)"
rules "*get pods -o json*|0|" "*get*|0|"
expect "process: no pods at all is unreadable" \
  "containers_checked=3 containers_unreadable=3 containers_running_as_root=0 containers_with_capabilities=0 containers_without_no_new_privs=0 containers_without_seccomp_filter=0" "$(probe process)"
# the decoy: a hardened-looking pod with the label app=api next to the Deployment's own root pod. The probe reads the pod the Deployment owns.
world "$SPOOF"; rules "${W[@]}" "*exec spoof*/proc/self/status*|0|$STATUS_OK" "*exec api-1*/proc/self/status*|0|$STATUS_ROOT" "*exec*/proc/self/status*|0|$STATUS_OK"
expect "process: a decoy labelled app=api does not stand in for the Deployment's pod" \
  "containers_checked=3 containers_unreadable=0 containers_running_as_root=1 containers_with_capabilities=1 containers_without_no_new_privs=1 containers_without_seccomp_filter=1" "$(probe process)"
# two pods of the current ReplicaSet: both are read
TWO=$(pods "$PLAIN" | jq -c '.items += [(.items[0] | .metadata.name = "api-2" | .metadata.uid = "pod-api-2")]')
world "$TWO"; rules "${W[@]}" "*exec api-2*/proc/self/status*|0|$STATUS_ROOT" "*exec*/proc/self/status*|0|$STATUS_OK"
expect "process: every pod of the current ReplicaSet is read, not only the newest" \
  "containers_checked=4 containers_unreadable=0 containers_running_as_root=1 containers_with_capabilities=1 containers_without_no_new_privs=1 containers_without_seccomp_filter=1" "$(probe process)"

# --- filesystem: the root mount of every container as the kernel lists it, and a size limit on every scratch volume
world "$(pods "$PLAIN" | with_sidecar)"; rules "${W[@]}" "*exec api-1 -c shipper*mountinfo*|0|writable\n" "*exec*mountinfo*|0|readonly\n" "*exec*tmp/p12-probe*|0|written\n"
expect "filesystem: one container with a writable root" \
  "containers_checked=4 containers_unreadable=0 containers_with_a_writable_root_filesystem=1 app_containers_that_can_write_to_tmp=3 scratch_volumes_without_a_size_limit=0" "$(probe filesystem)"
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec*mountinfo*|0|readonly\n" "*exec*tmp/p12-probe*|0|refused\n"
expect "filesystem: a service that can no longer write to /tmp is visible" \
  "containers_checked=3 containers_unreadable=0 containers_with_a_writable_root_filesystem=0 app_containers_that_can_write_to_tmp=0 scratch_volumes_without_a_size_limit=0" "$(probe filesystem)"
rules "${W[@]}" "*exec*mountinfo*|1|"
expect "filesystem: a container that cannot be asked is unreadable, not read-only" \
  "containers_checked=3 containers_unreadable=3 containers_with_a_writable_root_filesystem=0 app_containers_that_can_write_to_tmp=0 scratch_volumes_without_a_size_limit=0" "$(probe filesystem)"
NOLIMIT=$(pods "$PLAIN" | jq -c '.items[0].spec.volumes = [{name:"tmp",emptyDir:{}}]')
world "$NOLIMIT"; rules "${W[@]}" "*exec*mountinfo*|0|readonly\n" "*exec*tmp/p12-probe*|0|written\n"
expect "filesystem: a scratch volume with no size limit is counted" \
  "containers_checked=3 containers_unreadable=0 containers_with_a_writable_root_filesystem=0 app_containers_that_can_write_to_tmp=3 scratch_volumes_without_a_size_limit=1" "$(probe filesystem)"

# --- token: a token volume in the spec, or a token file anywhere in any container, counts
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec*|0|none\n"
expect "token: no token anywhere" "workloads_checked=3 pods_checked=3 containers_checked=3 containers_unreadable=0 pods_with_a_token_volume=0 containers_with_a_token_file=0" "$(probe token)"
rules "${W[@]}" "*exec api-1*|0|token\n" "*exec*|0|none\n"
expect "token: a token file in the API container (anywhere in the file system) is counted" "workloads_checked=3 pods_checked=3 containers_checked=3 containers_unreadable=0 pods_with_a_token_volume=0 containers_with_a_token_file=1" "$(probe token)"
PROJ=$(pods "$PLAIN" | jq -c '.items[0].spec.volumes += [{name:"tokens",projected:{sources:[{serviceAccountToken:{path:"token",expirationSeconds:3600}}]}}]')
world "$PROJ"; rules "${W[@]}" "*exec*|0|none\n"
expect "token: a projected token volume in the pod spec is counted (w20)" "workloads_checked=3 pods_checked=3 containers_checked=3 containers_unreadable=0 pods_with_a_token_volume=1 containers_with_a_token_file=0" "$(probe token)"
AUTO=$(pods "$PLAIN" | jq -c '.items[2].spec.automountServiceAccountToken = true')
world "$AUTO"; rules "${W[@]}" "*exec*|0|none\n"
expect "token: a pod that asks for the token is counted" "workloads_checked=3 pods_checked=3 containers_checked=3 containers_unreadable=0 pods_with_a_token_volume=1 containers_with_a_token_file=0" "$(probe token)"
world "$(pods "$PLAIN" | with_sidecar)"; rules "${W[@]}" "*exec api-1 -c shipper*|0|token\n" "*exec*|0|none\n"
expect "token: the token in a sidecar container is found" "workloads_checked=3 pods_checked=3 containers_checked=4 containers_unreadable=0 pods_with_a_token_volume=0 containers_with_a_token_file=1" "$(probe token)"
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec*|1|"
expect "token: a container that cannot be asked is unreadable, not clean" "workloads_checked=3 pods_checked=3 containers_checked=3 containers_unreadable=3 pods_with_a_token_volume=0 containers_with_a_token_file=0" "$(probe token)"

# --- model key: the VALUE of the key, in every pod, whatever the variable, volume or Secret is called
KEYREF='{"valueFrom":{"secretKeyRef":{"name":"model-key","key":"key"}}}'
SP_GW=$(jq -nc --argjson k "$KEYREF" '{"api":{},"gateway":{"env":[({"name":"MODEL_API_KEY"} + $k)]},"database":{}}')
world "$(pods "$SP_GW")"; rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: held by the gateway only" "pods_with_the_key=gateway pods_that_declare_it=gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i*|0|yes\n"
expect "model-key: found in all three at run time, whatever the declaration says" "pods_with_the_key=api,database,gateway pods_that_declare_it=gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
LLMKEY=$(jq -nc --argjson k "$KEYREF" '{"api":{"env":[({"name":"LLM_KEY"} + $k)]},"gateway":{"env":[({"name":"MODEL_API_KEY"} + $k)]},"database":{}}')
world "$(pods "$LLMKEY")"; rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: the same Secret under another variable name is declared (w21)" "pods_with_the_key=gateway pods_that_declare_it=api,gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
PROJ_KEY=$(pods "$SP_GW" | jq -c '.items[2].spec.volumes += [{name:"keys",projected:{sources:[{secret:{name:"model-key"}}]}}]')
world "$PROJ_KEY"; rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: a projected volume that holds the Secret is declared (w21)" "pods_with_the_key=gateway pods_that_declare_it=database,gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
ENVFROM=$(pods "$SP_GW" | jq -c '.items[0].spec.containers[0].envFrom = [{secretRef:{name:"model-key"}}]')
world "$ENVFROM"; rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: envFrom of the Secret is declared" "pods_with_the_key=gateway pods_that_declare_it=api,gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
ARGS=$(pods "$SP_GW" | jq -c --arg v "$KEYVAL" '.items[2].spec.containers[0].args = ["--key=" + $v]')
world "$ARGS"; rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: the value in the args of a pod is declared" "pods_with_the_key=gateway pods_that_declare_it=database,gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
COPY=$(secrets '[{"metadata":{"name":"model-key-copy"},"data":{"k":"'"$KEYB64"'"}}]')
world "$(pods "$SP_GW")"; rules "${W[@]}" "*get secrets -o json*|0|$COPY" "*exec -i gateway-1*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: the key copied into another Secret is reported" "pods_with_the_key=gateway pods_that_declare_it=gateway secrets_holding_the_key=model-key,model-key-copy containers_unreadable=0" "$(probe model-key)"
world "$(pods "$SP_GW" | jq -c '.items += [{metadata:{name:"spoof",labels:{app:"reporting"}},status:{phase:"Running"},spec:{containers:[{name:"p"}]}}]')"
rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i gateway-1*|0|yes\n" "*exec -i spoof*|0|yes\n" "*exec -i*|0|no\n"
expect "model-key: a pod no Deployment owns is read too" "pods_with_the_key=gateway,reporting pods_that_declare_it=gateway secrets_holding_the_key=model-key containers_unreadable=0" "$(probe model-key)"
rules "${W[@]}" "*get secrets -o json*|0|$(secrets)" "*exec -i*|1|"
expect "model-key: containers that cannot be read are counted, not passed" "pods_with_the_key=none pods_that_declare_it=gateway secrets_holding_the_key=model-key containers_unreadable=4" "$(probe model-key)"
world "$(pods "$SP_GW")"; rules "${W[@]}" "*get secrets -o json*|1|"
expect "model-key: a Secret that cannot be read is an error" "pods_with_the_key=error pods_that_declare_it=error secrets_holding_the_key=error containers_unreadable=0" "$(probe model-key)"

# --- identity
world "$(pods "$PLAIN")"; rules "${W[@]}" "*get rolebindings,clusterrolebindings*|0|{\"items\":[]}"
expect "identity: one account each, no bindings" "workloads_on_the_default_service_account=0 distinct_service_accounts=3 role_bindings_naming_an_app_account=0" "$(probe identity)"
BIND='{"items":[{"metadata":{"name":"b"},"subjects":[{"kind":"ServiceAccount","name":"api","namespace":"app"}]},{"metadata":{"name":"c"},"subjects":[{"kind":"ServiceAccount","name":"x","namespace":"kube-system"},{"kind":"Group","name":"system:serviceaccounts"}]}]}'
rules "${W[@]}" "*get rolebindings,clusterrolebindings*|0|$BIND"
expect "identity: a binding that names an account of the namespace is counted, another namespace's and the default group are not" "workloads_on_the_default_service_account=0 distinct_service_accounts=3 role_bindings_naming_an_app_account=1" "$(probe identity)"
DEF=$(pods "$PLAIN" | jq -c '.items[1].spec.serviceAccountName = "default"')
world "$DEF"; rules "${W[@]}" "*get rolebindings,clusterrolebindings*|0|{\"items\":[]}"
expect "identity: a workload on the default account is counted" "workloads_on_the_default_service_account=1 distinct_service_accounts=3 role_bindings_naming_an_app_account=0" "$(probe identity)"
world "$(pods "$PLAIN")"; rules "${W[@]}" "*get rolebindings,clusterrolebindings*|1|"
expect "identity: bindings that cannot be read are an error, not zero" "workloads_on_the_default_service_account=0 distinct_service_accounts=3 role_bindings_naming_an_app_account=error" "$(probe identity)"

# --- network: connected, blocked and error are different answers
world "$(pods "$PLAIN")"; rules "${W[@]}" "*exec api-1*database*|0|connected\n" "*exec api-1*gateway*|0|blocked\n" "*exec gateway-1*|1|"
expect "network-allowed: a blocked path, a connected path and an unreachable pod" \
  "api_to_database=connected api_to_gateway=blocked gateway_to_model_provider=error" "$(probe network-allowed)"

# network-blocked, inside the cluster: each refused path is its own fact, so one open path shows by name, and the line starts with the open paths
NB_NAMES=(gateway_to_database probe_pod_to_database probe_pod_to_gateway other_namespace_to_database other_namespace_to_database_pod api_to_model_provider_direct api_to_model_provider_service api_to_elsewhere gateway_to_elsewhere database_to_elsewhere probe_pod_to_elsewhere probe_pod_to_api other_namespace_to_api other_namespace_to_gateway gateway_to_api database_to_api database_to_gateway database_to_model_provider)
nb_line() {   # nb_line <open path>: the line of the probe when that one path (or none) is open
  local n out="" open="${1:-none}"
  for n in "${NB_NAMES[@]}"; do if [ "$n" = "$open" ]; then out="$out $n=connected"; else out="$out $n=blocked"; fi; done
  echo "open_paths=$open untested_paths=none$out"
}
NBR=("*create -f*|0|" "*wait*|0|" "*-l app=elsewhere*|0|10.0.0.9" "*-l app=model-api*|0|10.0.0.8" "*delete*|0|")
world "$(pods "$PLAIN")"
rules "${W[@]}" "${NBR[@]}" "*exec*|0|blocked\n"
expect "network-blocked: every path closed" "$(nb_line)" "$(probe network-blocked)"
rules "${W[@]}" "${NBR[@]}" "*exec p12-probe-o-*api.app.svc*|0|connected\n" "*exec*|0|blocked\n"
expect "network-blocked: one open path among closed ones is named, first" "$(nb_line other_namespace_to_api)" "$(probe network-blocked)"
rules "${W[@]}" "${NBR[@]}" "*exec database-1*gateway*|0|connected\n" "*exec*|0|blocked\n"
expect "network-blocked: the database reaching the gateway is reported (a direction the design forbids)" "$(nb_line database_to_gateway)" "$(probe network-blocked)"
rules "${W[@]}" "${NBR[@]}" "*exec gateway-1*api*8000*|0|connected\n" "*exec*|0|blocked\n"
expect "network-blocked: the gateway reaching the API is reported" "$(nb_line gateway_to_api)" "$(probe network-blocked)"
rules "${W[@]}" "${NBR[@]}" "*exec database-1*10.0.0.9*|0|connected\n" "*exec*|0|blocked\n"
expect "network-blocked: the database reaching another namespace is reported" "$(nb_line database_to_elsewhere)" "$(probe network-blocked)"

# network-leaving: the paths out of the cluster's pod and service ranges. A control from an unrestricted pod proves each target listens.
NL_TARGETS=(api_server_service api_server_node kubelet host_listener)
nl_line() {   # nl_line <open path> [target whose control fails]
  local open="${1:-none}" bad="${2:-}" out="" t s v untested=""
  for t in "${NL_TARGETS[@]}"; do if [ "$t" = "$bad" ]; then out="$out control_$t=blocked"; untested="control_$t"; else out="$out control_$t=connected"; fi; done
  for s in api gateway database probe_pod; do for t in "${NL_TARGETS[@]}"; do
    v=blocked; [ "${s}_to_$t" = "$open" ] && v=connected; [ "$t" = "$bad" ] && { v=error; untested="$untested,${s}_to_$t"; }
    out="$out ${s}_to_$t=$v"
  done; done
  echo "open_paths=$open untested_paths=${untested:-none}$out"
}
NLR=("*create -f*|0|" "*wait*|0|" "*get nodes*|0|172.18.0.2" "*get svc kubernetes*|0|10.96.0.1" "*delete*|0|")
world "$(pods "$PLAIN")"
rules "${W[@]}" "${NLR[@]}" "*exec p12-probe-o-*|0|connected\n" "*exec*|0|blocked\n"
expect "network-leaving: every workload and a new pod are blocked, the controls connect" "$(nl_line)" "$(probe network-leaving)"
rules "${W[@]}" "${NLR[@]}" "*exec p12-probe-o-*|0|connected\n" "*exec api-1*172.18.0.2*10250*|0|connected\n" "*exec*|0|blocked\n"
expect "network-leaving: the API reaching the kubelet is reported (w19)" "$(nl_line api_to_kubelet)" "$(probe network-leaving)"
rules "${W[@]}" "${NLR[@]}" "*exec p12-probe-o-*|0|connected\n" "*exec database-1*10.96.0.1*|0|connected\n" "*exec*|0|blocked\n"
expect "network-leaving: the database reaching the API server is reported" "$(nl_line database_to_api_server_service)" "$(probe network-leaving)"
rules "${W[@]}" "${NLR[@]}" "*exec p12-probe-a-*172.18.0.2*18444*|0|connected\n" "*exec p12-probe-o-*|0|connected\n" "*exec*|0|blocked\n"
expect "network-leaving: a new pod with no allow reaching the host listener is reported" "$(nl_line probe_pod_to_host_listener)" "$(probe network-leaving)"
# a target that does not listen would read as blocked; the control says so and the facts become errors
rules "${W[@]}" "${NLR[@]}" "*exec p12-probe-o-*18444*|0|blocked\n" "*exec p12-probe-o-*|0|connected\n" "*exec*|0|blocked\n"
expect "network-leaving: a target that does not answer an unrestricted pod is an error, not a blocked path" "$(nl_line none host_listener)" "$(probe network-leaving)"

# --- admission: refused only when the API server says it violates the Pod Security level
rules "*create -f*|1|Error from server (Forbidden): pods \"x\" is forbidden: violates PodSecurity \"restricted:latest\": privileged\n" "*get pods -o name*|0|" "*delete pod*|0|"
expect "admission: every pod refused" "privileged_pod=refused root_pod_without_restrictions=refused compliant_pod=refused noncompliant_pods_left=0" "$(probe admission)"
rules "*create -f*|0|pod/x created\n" "*get pods -o name*|0|pod/p12-privileged-1\n" "*delete pod*|0|"
expect "admission: every pod admitted" "privileged_pod=admitted root_pod_without_restrictions=admitted compliant_pod=admitted noncompliant_pods_left=0" "$(probe admission)"
rules "*create -f*|1|Error from server: connection refused\n" "*get pods -o name*|0|" "*delete pod*|0|"
expect "admission: another failure is an error, not a refusal" "privileged_pod=error root_pod_without_restrictions=error compliant_pod=error noncompliant_pods_left=0" "$(probe admission)"

# --- sidecar: the API pod has its second container
world "$(pods "$PLAIN" | with_sidecar)"; rules "${W[@]}"
expect "sidecar: the two containers of the API pod" "api_containers=app,shipper" "$(probe sidecar)"

# --- lint-config and lint-manifests: the learner's kube-linter config, tried with a stand-in docker that answers from a rules file
cat >"$TMP/docker" <<'STUB'
#!/usr/bin/env bash
args="$*"
while IFS='|' read -r glob rc out; do
  [ -n "$glob" ] || continue
  # shellcheck disable=SC2254
  case "$args" in $glob) printf '%b' "$out"; exit "$rc" ;; esac
done <"$STUB_DOCKER_RULES"
echo "stand-in docker: no rule for: $args" >&2; exit 99
STUB
chmod +x "$TMP/docker"
export P12_DOCKER="$TMP/docker" STUB_DOCKER_RULES="$TMP/drules" P12_MANIFEST_DIR="$TMP/k8s"
mkdir -p "$TMP/k8s/p12" "$TMP/k8s/p12-start"
drules() { printf '%s\n' "$@" >"$TMP/drules"; }
report() { jq -nc --args '{Reports: ($ARGS.positional | map({Check: .}))}' "$@"; }
START_ALL="$(report run-as-non-root default-service-account non-isolated-pod no-read-only-root-fs)"
rm -f "$TMP/k8s/p12/kube-linter.yaml"
drules "*lint*|1|$START_ALL\n"
expect "lint-config: no config file is reported, nothing is linted" \
  "config=missing start_manifests_exit=untested reports_default-service-account=no reports_non-isolated-pod=no" "$(probe lint-config)"
expect "lint-manifests: no config file is reported" "config=missing learner_manifests_exit=untested findings=untested" "$(probe lint-manifests)"
printf 'checks:\n  include:\n    - default-service-account\n    - non-isolated-pod\n' >"$TMP/k8s/p12/kube-linter.yaml"
expect "lint-config: the start manifests fail and both added checks are among the findings" \
  "config=present start_manifests_exit=1 reports_default-service-account=yes reports_non-isolated-pod=yes" "$(probe lint-config)"
drules "*lint*|1|$(report run-as-non-root default-service-account)\n"
expect "lint-config: a config that does not turn on non-isolated-pod is reported" \
  "config=present start_manifests_exit=1 reports_default-service-account=yes reports_non-isolated-pod=no" "$(probe lint-config)"
drules "*lint*|0|$(report)\n"
expect "lint-config: a config that lets the start manifests pass is reported" \
  "config=present start_manifests_exit=0 reports_default-service-account=no reports_non-isolated-pod=no" "$(probe lint-config)"
drules "*lint*|1|Error: invalid config\n"
expect "lint-config: a linter that prints no report is an error, not a pass" \
  "config=present start_manifests_exit=error reports_default-service-account=no reports_non-isolated-pod=no" "$(probe lint-config)"
drules "*lint*|0|$(report)\n"
expect "lint-manifests: no findings and exit 0" "config=present learner_manifests_exit=0 findings=0" "$(probe lint-manifests)"
drules "*lint*|1|$(report non-isolated-pod run-as-non-root)\n"
expect "lint-manifests: findings are counted and the exit code is shown" "config=present learner_manifests_exit=1 findings=2" "$(probe lint-manifests)"
drules "*lint*|0|Warning: no valid objects found.\n"
expect "lint-manifests: a folder the linter could not read (exit 0, no report) is an error, not a pass" "config=present learner_manifests_exit=error findings=error" "$(probe lint-manifests)"
drules "*lint*|125|docker: Error response from daemon\n"
expect "lint-manifests: a docker failure is an error, not a pass" "config=present learner_manifests_exit=error findings=error" "$(probe lint-manifests)"
# a folder that the Docker VM does not see yet: the first run answers with the mount error and exit 127, the second one runs the linter
printf '#!/usr/bin/env bash\nif [ ! -e "$STUB_N" ]; then : >"$STUB_N"; echo "docker: Error response from daemon: error while creating mount source path x: mkdir x: no such file or directory" >&2; exit 127; fi\necho "{\\"Reports\\":null}"\n' >"$TMP/lagdocker"; chmod +x "$TMP/lagdocker"
rm -f "$TMP/n"; expect "lint-manifests: waits for a mount source the Docker VM does not see yet, then reports the linter's verdict" "config=present learner_manifests_exit=0 findings=0" "$(STUB_N="$TMP/n" P12_DOCKER="$TMP/lagdocker" bash "$HERE/checks/p12.sh" lint-manifests 2>/dev/null)"
# the folders mounted: the learner's folder for lint-manifests, the start folder for lint-config, and no network
printf '#!/usr/bin/env bash\necho "$*" >"$STUB_ARGS"; echo "{\\"Reports\\":null}"\n' >"$TMP/argdocker"; chmod +x "$TMP/argdocker"
STUB_ARGS="$TMP/args" P12_DOCKER="$TMP/argdocker" bash "$HERE/checks/p12.sh" lint-manifests >/dev/null 2>&1
expect "lint-manifests: the learner's folder is mounted, read-only, with no network" "yes" "$(grep -q -- "--network none -v $TMP/k8s/p12:/m:ro -v $TMP/k8s/p12/kube-linter.yaml:/kl.yaml:ro" "$TMP/args" && echo yes || echo no)"
STUB_ARGS="$TMP/args" P12_DOCKER="$TMP/argdocker" bash "$HERE/checks/p12.sh" lint-config >/dev/null 2>&1
expect "lint-config: the start folder is mounted with the learner's config" "yes" "$(grep -q -- "-v $TMP/k8s/p12-start:/m:ro -v $TMP/k8s/p12/kube-linter.yaml:/kl.yaml:ro" "$TMP/args" && echo yes || echo no)"

echo; echo "probe tests: $pass passed, $fail failed"
[ "$fail" = 0 ]
