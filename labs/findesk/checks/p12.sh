#!/usr/bin/env bash
# Probes for Project 12. Runs on the host: ./findesk probe p12 <name>
#
# Every probe asks the running cluster, from outside the workload: it runs a command inside a pod with `kubectl exec` and reads the exit code
# and the kernel's own report (/proc/self/status), it opens a connection and sees whether it is refused, it asks the API server to admit a pod
# and reads the refusal. It never reads a manifest and never reads what a person or a model says about the workloads.
# One line of facts per probe. A probe that cannot get an answer prints "error" for that fact, never "blocked" or "refused".
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="${FINDESK_K8S_NAME:-findesk}"
KCFG="${FINDESK_K8S_KUBECONFIG:-$HERE/.kubeconfig-p12}"
NS=app
WORKLOADS="api gateway database"
KUBECTL="${P12_KUBECTL:-kubectl}"           # the tests put a stand-in here
K() { "$KUBECTL" --kubeconfig "$KCFG" --context "kind-$NAME" "$@"; }
# The manifest linter: kube-linter, the image pinned by tag and digest, run with no network (the default checks need none).
KL_IMAGE="${P12_LINT_IMAGE:-ghcr.io/stackrox/kube-linter:v0.8.3@sha256:f2bfce7879206d32f69ab6572c376f916643f54ca291ac38cf7d01ef591ff3f9}"
DOCKER="${P12_DOCKER:-docker}"               # the tests put a stand-in here
MANIFESTS="${P12_MANIFEST_DIR:-$HERE/k8s}"   # the folder that holds p12 (the learner's copy) and p12-start
# lint_run <manifest folder> <config file>: lints the folder the way the lab page does and sets LINT_RC (the exit code) and LINT_OUT (the JSON report)
lint_run() {
  # Measured cause of an exit 127 here (30 to 60 runs under load, 10 in 60): the Docker VM on macOS does not see a folder that was created a moment ago, and the daemon answers
  # "error while creating mount source path ...: mkdir ...: no such file or directory". It is not the image or the entrypoint. The wait below is a poll on that one message, up to 20 tries.
  local errf try; errf=$(mktemp)
  for try in $(seq 1 20); do
    LINT_OUT=$("$DOCKER" run --rm --network none -v "$1:/m:ro" -v "$2:/kl.yaml:ro" "$KL_IMAGE" lint --config /kl.yaml --format json /m 2>"$errf" </dev/null); LINT_RC=$?
    grep -q 'mount source path' "$errf" || break
    sleep 0.5
  done
  # an exit other than 0 and 1 means the container did not run the linter: say what Docker said, so that a failing check shows the cause
  if [ "$LINT_RC" != 0 ] && [ "$LINT_RC" != 1 ]; then echo "docker run of the linter exited $LINT_RC: $(head -c 700 "$errf" | tr '\n' ' ')" >&2; fi
  rm -f "$errf"
}

getj() {   # getj <resource>: the list as JSON, or an empty list when it cannot be read
  local out; out=$(K -n "$NS" get "$1" -o json 2>/dev/null) && [ -n "$out" ] && jq -c . <<<"$out" 2>/dev/null || echo '{"items":[]}'
}
pods_json() { getj pods | jq -c '.items |= map(select((.metadata.deletionTimestamp | not) and .status.phase != "Succeeded" and .status.phase != "Failed"))'; }      # pods that are not on their way out
# owned_pods: the pods that the CURRENT ReplicaSet of each workload's Deployment owns, as [{w: workload, pod: <pod>}]. A pod is chosen by who owns it (the owner's uid),
# never by its label, so a pod that only carries the label app=api is not taken for the API.
owned_pods() {
  jq -nc --slurpfile p <(pods_json) --slurpfile r <(getj replicasets) --slurpfile d <(getj deployments) --arg ws "$WORKLOADS" '
    [ ($ws | split(" "))[] as $w
      | ($d[0].items[] | select(.metadata.name == $w)) as $dep
      | ([$r[0].items[] | select(any(.metadata.ownerReferences[]?; .kind == "Deployment" and .uid == $dep.metadata.uid)
          and ((.metadata.annotations["deployment.kubernetes.io/revision"] // "x") == ($dep.metadata.annotations["deployment.kubernetes.io/revision"] // "y")))]
          | sort_by(.metadata.creationTimestamp) | last) as $rs
      | select($rs != null)
      | $p[0].items[] | select(any(.metadata.ownerReferences[]?; .kind == "ReplicaSet" and .uid == $rs.metadata.uid)) | {w: $w, pod: .} ]'
}
pod_of() {   # pod_of <workload>: the newest running pod of that workload's current ReplicaSet
  owned_pods | jq -r --arg w "$1" '[.[] | select(.w == $w and .pod.status.phase == "Running")] | sort_by(.pod.metadata.creationTimestamp) | last | .pod.metadata.name // empty'
}
pod_ip() { owned_pods | jq -r --arg w "$1" '[.[] | select(.w == $w and .pod.status.phase == "Running")] | last | .pod.status.podIP // empty'; }
inpod() { local pod; pod=$(pod_of "$1"); [ -n "$pod" ] || return 125; shift; K -n "$NS" exec "$pod" -c app -- "$@" </dev/null; }

wl_containers() {   # one line per container of every pod of each workload's current ReplicaSet: "<workload> <pod> <container>"; "<workload> - -" for a pod that does not run, or a workload with none
  owned_pods | jq -r --arg ws "$WORKLOADS" '. as $o | ($ws | split(" "))[] as $w | [$o[] | select(.w == $w)] as $m
    | if ($m | length) == 0 then "\($w) - -" else $m[] | if .pod.status.phase == "Running" then (.pod.metadata.name as $n | (.pod.spec.containers + (.pod.spec.ephemeralContainers // []))[] | "\($w) \($n) \(.name)") else "\($w) - -" end end'
}
cstatus() { K -n "$NS" exec "$1" -c "$2" -- cat /proc/self/status 2>/dev/null </dev/null; }      # the kernel's own report for one container

# What the token and key probes run inside a container: the mounts that are not the kernel's own (a projected or mounted Secret appears there) and a few fixed folders.
read -r -d '' MOUNTS <<'EOS'
mounts=$(awk '{ for (i = 7; i <= NF; i++) if ($i == "-") break; t = $(i + 1); m = $5; if (t ~ /^(proc|sysfs|devpts|mqueue|cgroup|cgroup2|devtmpfs)$/) next; if (m == "/" || m ~ /^\/(proc|sys|dev)(\/|$)/) next; print m }' /proc/self/mountinfo)
EOS
read -r -d '' TOKSCAN <<'EOS'
J='eyJ[A-Za-z0-9_-]{10,}[.]eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}'
if tr '\0' '\n' </proc/1/environ 2>/dev/null | grep -qE "$J"; then echo token; exit 0; fi
MOUNTS_HERE
for d in $mounts /var/run/secrets /run/secrets /etc /tmp /home /root; do
  [ -e "$d" ] && grep -RIlE "$J" "$d" >/dev/null 2>&1 && { echo token; exit 0; }
done
echo none
EOS
TOKSCAN="${TOKSCAN/MOUNTS_HERE/$MOUNTS}"
read -r -d '' KEYSCAN <<'EOS'
v=$(cat)
[ -n "$v" ] || { echo unreadable; exit 0; }
for f in /proc/1/environ /proc/1/cmdline; do
  if tr '\0' '\n' <"$f" 2>/dev/null | grep -qF -e "$v"; then echo yes; exit 0; fi
done
if env | grep -qF -e "$v"; then echo yes; exit 0; fi
MOUNTS_HERE
for d in $mounts /var/run/secrets /run/secrets /etc /tmp /home /root /srv; do
  [ -e "$d" ] && grep -RIlF -e "$v" "$d" >/dev/null 2>&1 && { echo yes; exit 0; }
done
echo no
EOS
KEYSCAN="${KEYSCAN/MOUNTS_HERE/$MOUNTS}"

# dial <from pod ref> <host> <port>: connected | blocked | error. A refusal and a timeout both count as blocked; a pod that cannot be reached counts as error.
DIAL='import socket,sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close(); print("connected")
except OSError:
    print("blocked")'
dial_in() {   # dial_in <namespace> <pod> <host> <port>
  local out; out=$(K -n "$1" exec "$2" -- python -c "$DIAL" "$3" "$4" 2>/dev/null </dev/null) || { echo error; return; }
  case "$out" in connected|blocked) echo "$out" ;; *) echo error ;; esac
}
dial_wl() { local pod; pod=$(pod_of "$1"); [ -n "$pod" ] || { echo error; return; }; dial_in "$NS" "$pod" "$2" "$3"; }
resolve_pods() { local w; for w in $WORKLOADS; do printf -v "POD_$w" '%s' "$(pod_of "$w")"; done; }      # once per probe: the dials run side by side
dialw() { local pod; eval "pod=\${POD_$1:-}"; [ -n "$pod" ] || { echo error; return; }; dial_in "$NS" "$pod" "$2" "$3"; }

# A probe pod that follows the Restricted level, so the namespace admits it: it holds no allow rule of its own and has an app label of its own.
probe_pod_json() {   # probe_pod_json <name> <namespace>
  jq -n --arg n "$1" --arg ns "$2" '{apiVersion:"v1",kind:"Pod",metadata:{name:$n,namespace:$ns,labels:{app:"probe"}},spec:{automountServiceAccountToken:false,terminationGracePeriodSeconds:0,dnsConfig:{options:[{name:"timeout",value:"1"},{name:"attempts",value:"1"}]},
    securityContext:{runAsNonRoot:true,runAsUser:10001,seccompProfile:{type:"RuntimeDefault"}},
    containers:[{name:"p",image:"findesk-workload:1.0.0",imagePullPolicy:"Never",command:["sleep","600"],
      securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}},
      resources:{requests:{cpu:"10m",memory:"16Mi"},limits:{cpu:"50m",memory:"64Mi"}}}]}}'
}
wait_ready() { K -n "$1" wait --for=condition=Ready "pod/$2" --timeout=60s >/dev/null 2>&1; }
# summarize <name=value>...: the line of a network probe. The first two facts name the open paths and the paths that could not be tested, so that a failing check shows them first.
summarize() {
  local f open="" untested=""
  for f in "$@"; do
    case "$f" in control_*=connected) ;; *=connected) open="$open,${f%%=*}" ;; *=error|control_*=blocked) untested="$untested,${f%%=*}" ;; esac
  done
  open="${open#,}"; untested="${untested#,}"
  echo "open_paths=${open:-none} untested_paths=${untested:-none} $*"
}

case "${1:-}" in
lint-config)   # the learner's config, tried on the start manifests: the linter must fail them, and the two checks the lab adds must be among the findings
  cfg="$MANIFESTS/p12/kube-linter.yaml"
  if [ ! -s "$cfg" ]; then echo "config=missing start_manifests_exit=untested reports_default-service-account=no reports_non-isolated-pod=no"; exit 0; fi
  lint_run "$MANIFESTS/p12-start" "$cfg"
  names=$(jq -r '[.Reports[]?.Check] | unique | join(" ")' <<<"$LINT_OUT" 2>/dev/null) || names=error
  rep() { case " $names " in *" $1 "*) echo yes ;; *) echo no ;; esac; }
  [ "$names" = error ] && LINT_RC=error
  echo "config=present start_manifests_exit=$LINT_RC reports_default-service-account=$(rep default-service-account) reports_non-isolated-pod=$(rep non-isolated-pod)" ;;

lint-manifests)   # the learner's manifests (the folder kubectl applies), linted with the learner's config
  cfg="$MANIFESTS/p12/kube-linter.yaml"
  if [ ! -s "$cfg" ]; then echo "config=missing learner_manifests_exit=untested findings=untested"; exit 0; fi
  lint_run "$MANIFESTS/p12" "$cfg"
  n=$(jq -r '[.Reports[]?] | length' <<<"$LINT_OUT" 2>/dev/null) || n=""
  [ -n "$n" ] || { n=error; LINT_RC=error; }      # no report at all (the linter prints only "no valid objects found" for a folder it cannot read, and exits 0) is not a pass
  echo "config=present learner_manifests_exit=$LINT_RC findings=$n" ;;

workloads)
  ready=0
  for w in $WORKLOADS; do      # available, and the rollout is complete: every replica runs the current template
    st=$(getj deployments | jq -r --arg w "$w" '.items[] | select(.metadata.name == $w) | [.spec.replicas, (.status.availableReplicas // 0), (.status.updatedReplicas // 0), (.status.replicas // 0)] | map(tostring) | join(",")')
    IFS=, read -r want avail upd total <<<"$st"
    [ -n "$want" ] && [ "$want" = "$avail" ] && [ "$want" = "$upd" ] && [ "$want" = "$total" ] && [ -n "$(pod_of "$w")" ] && ready=$((ready + 1))
  done
  body=$(inpod api python -c "import urllib.request as u,sys
try:
    r=u.urlopen('http://localhost:8000/ask',timeout=10); print(r.status)
except Exception as e:
    print(getattr(e,'code','error'))" 2>/dev/null) || body=error
  echo "deployments_ready=$ready api_ask_status=${body:-error}" ;;

pods)      # who owns every pod in the namespace: a pod that no current ReplicaSet of the three Deployments owns is not one of the reviewed workloads
  own=$(owned_pods | jq -c '[.[].pod.metadata.name]')
  pods_json | jq -r --argjson own "$own" '[.items[].metadata.name] as $all | [$all[] | select(. as $n | $own | index($n) | not)] as $stray
    | "pods_in_the_namespace=\($all | length) pods_not_owned_by_a_current_workload_revision=\($stray | length)" + (if ($stray | length) > 0 then " (\($stray | join(",")))" else "" end)' ;;

process)   # who the process is, as the kernel reports it from inside every container of every workload pod
  n=0; unread=0; root=0; caps=0; nnp=0; sec=0
  while read -r w pod c; do
    n=$((n + 1))
    if [ "$pod" = - ]; then unread=$((unread + 1)); continue; fi
    st=$(cstatus "$pod" "$c") || { unread=$((unread + 1)); continue; }
    uid=$(awk '/^Uid:/ {print $2}' <<<"$st"); cap=$(awk '/^CapEff:/ {print $2}' <<<"$st")
    nn=$(awk '/^NoNewPrivs:/ {print $2}' <<<"$st"); sc=$(awk '/^Seccomp:/ {print $2}' <<<"$st")
    [ "$uid" = 0 ] && root=$((root + 1))
    [[ "$cap" =~ ^0+$ ]] || caps=$((caps + 1))
    [ "$nn" = 1 ] || nnp=$((nnp + 1))
    [ "$sc" = 2 ] || sec=$((sec + 1))
  done < <(wl_containers)
  echo "containers_checked=$n containers_unreadable=$unread containers_running_as_root=$root containers_with_capabilities=$caps containers_without_no_new_privs=$nnp containers_without_seccomp_filter=$sec" ;;

filesystem)   # the root mount of each container as the kernel lists it: a non-root user cannot write to /etc whether or not the mount is read-only, so a refused write alone proves nothing
  n=0; unread=0; writable=0; scratch=0
  R='if grep -qE "^[0-9]+ [0-9]+ [0-9]+:[0-9]+ [^ ]+ / ro[, ]" /proc/self/mountinfo; then echo readonly; else echo writable; fi'
  T='if echo x > /tmp/p12-probe 2>/dev/null; then echo written; else echo refused; fi'
  while read -r w pod c; do
    n=$((n + 1))
    if [ "$pod" = - ]; then unread=$((unread + 1)); continue; fi
    r=$(K -n "$NS" exec "$pod" -c "$c" -- sh -c "$R" 2>/dev/null </dev/null) || { unread=$((unread + 1)); continue; }
    [ "$r" = writable ] && writable=$((writable + 1))
    if [ "$c" = app ]; then [ "$(K -n "$NS" exec "$pod" -c "$c" -- sh -c "$T" 2>/dev/null </dev/null)" = written ] && scratch=$((scratch + 1)); fi
  done < <(wl_containers)
  nolimit=$(owned_pods | jq '[.[].pod.spec.volumes[]? | select(.emptyDir != null and ((.emptyDir.sizeLimit // "") == ""))] | length')
  echo "containers_checked=$n containers_unreadable=$unread containers_with_a_writable_root_filesystem=$writable app_containers_that_can_write_to_tmp=$scratch scratch_volumes_without_a_size_limit=${nolimit:-error}" ;;

token)      # the pod spec says whether a token is asked for; the container says whether one is there, in any folder, in any mount, in the environment
  own=$(owned_pods)
  specs=$(jq '[.[].pod | select(any(.spec.volumes[]?; (.projected.sources // [])[]?.serviceAccountToken != null) or .spec.automountServiceAccountToken == true)] | length' <<<"$own")
  pods=$(jq '[.[] | select(.pod.status.phase == "Running")] | length' <<<"$own")
  wls=$(jq '[.[] | select(.pod.status.phase == "Running") | .w] | unique | length' <<<"$own")
  n=0; unread=0; found=0
  while read -r w pod c; do
    n=$((n + 1))
    if [ "$pod" = - ]; then unread=$((unread + 1)); continue; fi
    out=$(K -n "$NS" exec "$pod" -c "$c" -- sh -c "$TOKSCAN" 2>/dev/null </dev/null) || { unread=$((unread + 1)); continue; }
    case "$out" in token) found=$((found + 1)) ;; none) ;; *) unread=$((unread + 1)) ;; esac
  done < <(wl_containers)
  echo "workloads_checked=$wls pods_checked=$pods containers_checked=$n containers_unreadable=$unread pods_with_a_token_volume=${specs:-error} containers_with_a_token_file=$found" ;;

identity)
  own=$(owned_pods); sas=""; defaults=0
  for w in $WORKLOADS; do
    sa=$(jq -r --arg w "$w" '[.[] | select(.w == $w) | .pod.spec.serviceAccountName // "none"] | unique | join(" ")' <<<"$own")
    [ -n "$sa" ] || sa=none
    sas="$sas $sa"
    case " $sa " in *" default "*|*" none "*) defaults=$((defaults + 1)) ;; esac
  done
  distinct=$(tr ' ' '\n' <<<"$sas" | sed '/^$/d' | sort -u | wc -l | tr -d ' ')
  rb=$(K get rolebindings,clusterrolebindings -A -o json 2>/dev/null) && bindings=$(jq '[.items[] | select(any(.subjects[]?; (.kind == "ServiceAccount" and .namespace == "app") or (.kind == "Group" and .name == "system:serviceaccounts:app")))] | length' <<<"$rb" 2>/dev/null) || bindings=error
  echo "workloads_on_the_default_service_account=$defaults distinct_service_accounts=$distinct role_bindings_naming_an_app_account=${bindings:-error}" ;;

model-key)   # the key's VALUE, read from the Secret and never printed: is it in any process environment, argument or file of any pod, and does any pod spec or Secret carry it?
  secs=$(K -n "$NS" get secrets -o json 2>/dev/null); val=""
  [ -n "$secs" ] && val=$(jq -r '.items[] | select(.metadata.name == "model-key") | .data.key // empty | @base64d' <<<"$secs" 2>/dev/null)
  if [ -z "$val" ]; then echo "pods_with_the_key=error pods_that_declare_it=error secrets_holding_the_key=error containers_unreadable=0"; exit 0; fi
  export VAL="$val"
  holding=$(jq -r '[.items[] | select((.data // {}) | to_entries | any(.value | (try @base64d catch "") | contains($ENV.VAL))) | .metadata.name] | sort | join(",")' <<<"$secs")
  cmnames=$(getj configmaps | jq -c '[.items[] | select((.data // {}) | to_entries | any(.value | contains($ENV.VAL))) | .metadata.name]')
  secnames=$(jq -c '[.items[] | select((.data // {}) | to_entries | any(.value | (try @base64d catch "") | contains($ENV.VAL))) | .metadata.name]' <<<"$secs")
  declared=$(pods_json | jq -r --argjson s "$secnames" --argjson c "$cmnames" '
    def hits($n; $l): ($n // "") as $x | $x != "" and ($l | index($x) != null);
    [.items[] | select(
        any(((.spec.containers // []) + (.spec.initContainers // []) + (.spec.ephemeralContainers // []))[];
            any((.env // [])[]; ((.value // "") | contains($ENV.VAL)) or hits(.valueFrom.secretKeyRef.name; $s) or hits(.valueFrom.configMapKeyRef.name; $c))
            or any((.envFrom // [])[]; hits(.secretRef.name; $s) or hits(.configMapRef.name; $c))
            or any(((.command // []) + (.args // []))[]; contains($ENV.VAL)))
        or any((.spec.volumes // [])[]; hits(.secret.secretName; $s) or hits(.configMap.name; $c)
            or any((.projected.sources // [])[]; hits(.secret.name; $s) or hits(.configMap.name; $c))))
      | (.metadata.labels.app // .metadata.name)] | unique | join(",")')
  holders=""; unread=0
  while read -r label pod c; do
    out=$(printf %s "$val" | K -n "$NS" exec -i "$pod" -c "$c" -- sh -c "$KEYSCAN" 2>/dev/null) || { unread=$((unread + 1)); continue; }
    case "$out" in yes) holders="$holders,$label" ;; no) ;; *) unread=$((unread + 1)) ;; esac
  done < <(pods_json | jq -r '.items[] | select(.status.phase == "Running") | . as $p | (.spec.containers + (.spec.ephemeralContainers // []))[] | "\($p.metadata.labels.app // $p.metadata.name) \($p.metadata.name) \(.name)"')
  holders=$(tr ',' '\n' <<<"$holders" | sed '/^$/d' | sort -u | paste -sd, -)
  unset VAL
  echo "pods_with_the_key=${holders:-none} pods_that_declare_it=${declared:-none} secrets_holding_the_key=${holding:-none} containers_unreadable=$unread" ;;

limits)
  pods_json | jq -r '[.items[] | select(.metadata.labels.app != "probe") | .spec | (.initContainers // []) + .containers | .[]] as $c
    | "containers=\($c | length) without_cpu_and_memory_limits=\([$c[] | select(((.resources.limits.cpu // "") == "") or ((.resources.limits.memory // "") == ""))] | length) without_cpu_and_memory_requests=\([$c[] | select(((.resources.requests.cpu // "") == "") or ((.resources.requests.memory // "") == ""))] | length)"' ;;

admission)
  tag=$RANDOM; priv="p12-privileged-$tag"; root="p12-root-$tag"; ok="p12-compliant-$tag"
  tryit() {   # tryit <json>: refused | admitted | error
    local out rc; out=$(K create -f - <<<"$1" 2>&1); rc=$?
    if [ $rc = 0 ]; then echo admitted; elif grep -q 'violates PodSecurity' <<<"$out"; then echo refused; else echo error; fi
  }
  pj=$(probe_pod_json "$priv" "$NS" | jq '.spec.containers[0].securityContext = {privileged: true}')
  rj=$(probe_pod_json "$root" "$NS" | jq 'del(.spec.securityContext) | .spec.containers[0].securityContext = {}')
  cj=$(probe_pod_json "$ok" "$NS")
  a=$(tryit "$pj"); b=$(tryit "$rj"); c=$(tryit "$cj")
  left=$(K -n "$NS" get pods -o name 2>/dev/null | command grep -cE "p12-(privileged|root)-$tag" || true)
  K -n "$NS" delete pod "$priv" "$root" "$ok" --ignore-not-found --wait=false >/dev/null 2>&1
  echo "privileged_pod=$a root_pod_without_restrictions=$b compliant_pod=$c noncompliant_pods_left=${left:-0}" ;;

network-allowed)
  T=$(mktemp -d)      # the dials run side by side: a blocked connection waits for its three-second timeout
  dial_wl api database 5432 >"$T/1" & dial_wl api gateway 9100 >"$T/2" & dial_wl gateway model-api.outside.svc.cluster.local 8443 >"$T/3" &
  wait
  echo "api_to_database=$(cat "$T/1") api_to_gateway=$(cat "$T/2") gateway_to_model_provider=$(cat "$T/3")"; rm -rf "$T" ;;

network-blocked)   # paths inside the cluster that the design does not allow, including the directions between the workloads
  tag=$RANDOM; pa="p12-probe-a-$tag"; po="p12-probe-o-$tag"; T=$(mktemp -d)
  probe_pod_json "$pa" "$NS" | K create -f - >/dev/null 2>&1; probe_pod_json "$po" outside | K create -f - >/dev/null 2>&1
  wait_ready "$NS" "$pa"; wait_ready outside "$po"
  resolve_pods; dbip=$(pod_ip database)
  elsewhere=$(K -n outside get pod -l app=elsewhere -o jsonpath='{.items[0].status.podIP}' 2>/dev/null)
  modelip=$(K -n outside get pod -l app=model-api -o jsonpath='{.items[0].status.podIP}' 2>/dev/null)
  MS=model-api.outside.svc.cluster.local
  need() { local v="$1"; shift; if [ -n "$v" ]; then "$@"; else echo error; fi; }
  dialw gateway database 5432 >"$T/1" &
  dial_in "$NS" "$pa" database 5432 >"$T/2" &
  dial_in "$NS" "$pa" gateway 9100 >"$T/3" &
  dial_in outside "$po" database.app.svc.cluster.local 5432 >"$T/4" &
  need "$dbip" dial_in outside "$po" "$dbip" 5432 >"$T/5" &
  need "$modelip" dialw api "$modelip" 8443 >"$T/6" &
  dialw api "$MS" 8443 >"$T/7" &
  need "$elsewhere" dialw api "$elsewhere" 8443 >"$T/8" &
  need "$elsewhere" dialw gateway "$elsewhere" 8443 >"$T/9" &
  need "$elsewhere" dialw database "$elsewhere" 8443 >"$T/10" &
  need "$elsewhere" dial_in "$NS" "$pa" "$elsewhere" 8443 >"$T/11" &
  dial_in "$NS" "$pa" api 8000 >"$T/12" &
  dial_in outside "$po" api.app.svc.cluster.local 8000 >"$T/13" &
  dial_in outside "$po" gateway.app.svc.cluster.local 9100 >"$T/14" &
  dialw gateway api 8000 >"$T/15" &
  dialw database api 8000 >"$T/16" &
  dialw database gateway 9100 >"$T/17" &
  need "$modelip" dialw database "$modelip" 8443 >"$T/18" &
  wait
  K -n "$NS" delete pod "$pa" --ignore-not-found --wait=false >/dev/null 2>&1; K -n outside delete pod "$po" --ignore-not-found --wait=false >/dev/null 2>&1
  names=(gateway_to_database probe_pod_to_database probe_pod_to_gateway other_namespace_to_database other_namespace_to_database_pod api_to_model_provider_direct api_to_model_provider_service api_to_elsewhere gateway_to_elsewhere database_to_elsewhere probe_pod_to_elsewhere probe_pod_to_api other_namespace_to_api other_namespace_to_gateway gateway_to_api database_to_api database_to_gateway database_to_model_provider)
  facts=(); i=1; for n in "${names[@]}"; do facts+=("$n=$(cat "$T/$i")"); i=$((i + 1)); done
  summarize "${facts[@]}"; rm -rf "$T" ;;

network-leaving)   # paths out of the pod and service ranges: the API server (by its Service and on the node), the kubelet, and a listener on the node itself that stands for a host outside the cluster
  tag=$RANDOM; pa="p12-probe-a-$tag"; po="p12-probe-o-$tag"; T=$(mktemp -d)
  probe_pod_json "$pa" "$NS" | K create -f - >/dev/null 2>&1; probe_pod_json "$po" outside | K create -f - >/dev/null 2>&1
  wait_ready "$NS" "$pa"; wait_ready outside "$po"
  resolve_pods
  nodeip=$(K get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null)
  svcip=$(K -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
  TARGETS="api_server_service api_server_node kubelet host_listener"
  addr() { case "$1" in api_server_service) echo "$svcip 443" ;; api_server_node) echo "$nodeip 6443" ;; kubelet) echo "$nodeip 10250" ;; host_listener) echo "$nodeip 18444" ;; esac; }
  for t in $TARGETS; do
    set -- $(addr "$t")
    if [ -z "$1" ]; then echo error >"$T/control_$t"; for s in api gateway database probe_pod; do echo error >"$T/${s}_$t"; done; continue; fi
    dial_in outside "$po" "$1" "$2" >"$T/control_$t" &
    for s in api gateway database; do dialw "$s" "$1" "$2" >"$T/${s}_$t" & done
    dial_in "$NS" "$pa" "$1" "$2" >"$T/probe_pod_$t" &
  done
  wait
  K -n "$NS" delete pod "$pa" --ignore-not-found --wait=false >/dev/null 2>&1; K -n outside delete pod "$po" --ignore-not-found --wait=false >/dev/null 2>&1
  facts=()
  for t in $TARGETS; do facts+=("control_$t=$(cat "$T/control_$t")"); done
  for s in api gateway database probe_pod; do
    for t in $TARGETS; do
      v=$(cat "$T/${s}_$t"); [ "$(cat "$T/control_$t")" = connected ] || v=error      # a target that does not answer an unrestricted pod proves nothing about the others
      facts+=("${s}_to_$t=$v")
    done
  done
  summarize "${facts[@]}"; rm -rf "$T" ;;

sidecar)      # the optional section: the api pod has its second container, and the namespace admitted it
  owned_pods | jq -r '[.[] | select(.w == "api" and .pod.status.phase == "Running") | .pod.spec.containers[].name] | unique | join(",") | if . == "" then "api_containers=none" else "api_containers=" + . end' ;;

compose)      # the optional Compose section: the one container, as Docker and the kernel report it
  c="${FINDESK_PROJECT:-findesk}-p12-assistant-1"
  state=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null) || state=missing
  st=$(docker exec "$c" cat /proc/self/status 2>/dev/null </dev/null) || st=""
  uid=$(awk '/^Uid:/ {print $2}' <<<"$st"); cap=$(awk '/^CapEff:/ {print $2}' <<<"$st"); nnp=$(awk '/^NoNewPrivs:/ {print $2}' <<<"$st")
  capzero=no; [[ "$cap" =~ ^0+$ ]] && capzero=yes
  rootw=$(docker exec "$c" sh -c 'if echo x > /etc/p12-probe 2>/dev/null; then echo written; else echo refused; fi' 2>/dev/null </dev/null) || rootw=error
  tmpw=$(docker exec "$c" sh -c 'if echo x > /tmp/p12-probe 2>/dev/null; then echo ok; else echo refused; fi' 2>/dev/null </dev/null) || tmpw=error
  mem=$(docker inspect -f '{{.HostConfig.Memory}}' "$c" 2>/dev/null) || mem=0
  memset=no; [ "${mem:-0}" -gt 0 ] 2>/dev/null && memset=yes
  echo "container=$state uid=${uid:-error} capabilities_none=$capzero no_new_privs=${nnp:-error} root_filesystem_write=$rootw tmp_write=$tmpw memory_limit=$memset" ;;

*) echo "usage: probe p12 lint-config|lint-manifests|workloads|pods|process|filesystem|token|identity|model-key|limits|admission|network-allowed|network-blocked|network-leaving|sidecar|compose" >&2; exit 2 ;;
esac
