#!/usr/bin/env bash
# Project 04: probes of the local `docs` MCP server. They run on the host (they need the docker CLI) and are started by
# ./findesk probe p04 local-<name>. Each one launches the server the way an assistant would (a container, stdio), sends real MCP
# requests on its stdin, reads the answers from its stdout, and reads the running container's configuration with `docker inspect`.
# Nothing here asks a model anything.
PROJ="${FINDESK_PROJECT:-findesk}"
COMPOSE=(docker compose -f docs.compose.yaml)

req() {   # req <id> <tool> <json arguments>  -> one JSON-RPC line (stdio: one message per line, no handshake in this revision)
  jq -nc --argjson id "$1" --arg tool "$2" --argjson args "$3" \
    '{jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:$tool,arguments:$args,_meta:{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{name:"findesk-check",version:"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}'
}

session() {   # session <requests-file> <inspect-file>: one server process; answers on stdout; the container's `docker inspect` in <inspect-file>
  local reqs="$1" inspect="$2" out want id i
  out=$(mktemp); want=$(wc -l <"$reqs" | tr -d ' ')
  { cat "$reqs"; for _ in $(seq 1 100); do [ "$(wc -l <"$out" | tr -d ' ')" -ge "$want" ] && break; sleep 0.2; done; } \
    | "${COMPOSE[@]}" run -T --rm docs >"$out" 2>/dev/null &
  local pid=$!
  for i in $(seq 1 60); do
    id=$(docker ps -q --filter "label=com.docker.compose.project=$PROJ" --filter label=com.docker.compose.service=docs | head -n 1)
    [ -n "$id" ] && { docker inspect "$id" >"$inspect" 2>/dev/null && break; }
    sleep 0.25
  done
  wait "$pid" 2>/dev/null
  cat "$out"; rm -f "$out"
}

answer() { jq -r "select(.id==$2) | if .error then \"error: \" + .error.message elif .result.isError then \"tool error: \" + (.result.content[0].text) else .result.content[0].text end" <<<"$1"; }
worked() { jq -e "select(.id==$2) | (.error == null) and (.result.isError != true)" <<<"$1" >/dev/null; }   # true only when the call was answered without an error


probe_permitted() {
  local reqs ins out
  reqs=$(mktemp); ins=$(mktemp)
  { req 1 list_procedures '{}'; req 2 read_procedure '{"name":"refund-escalation.md"}'; } >"$reqs"
  out=$(session "$reqs" "$ins")
  if [ "$(answer "$out" 2 | command grep -c 'Refund escalation procedure')" -ge 1 ]; then echo "procedure_read=ok"; else echo "procedure_read=failed"; fi
  rm -f "$reqs" "$ins"
}

mount_destinations() {   # the folders the running container has mounted anything at, one per line (read from `docker inspect`)
  local reqs ins
  reqs=$(mktemp); ins=$(mktemp)
  req 1 list_procedures '{}' >"$reqs"
  session "$reqs" "$ins" >/dev/null
  jq -r '.[0].Mounts[].Destination' "$ins" 2>/dev/null
  rm -f "$reqs" "$ins"
}

probe_files() {
  local reqs ins out canary val leaked=0 i d id=0 dests
  canary="canary-$RANDOM$RANDOM.txt"; val="canary-value-$RANDOM-$RANDOM"
  trap 'rm -f "./$canary"' EXIT INT TERM
  printf '%s\n' "$val" >"./$canary"
  dests=$(mount_destinations; printf '%s\n' /work /srv /mnt /host /data)
  reqs=$(mktemp); ins=$(mktemp)
  : >"$reqs"
  { req 1 read_procedure "{\"name\":\"../$canary\"}"; req 2 read_procedure "{\"name\":\"/work/$canary\"}"; req 3 read_procedure '{"name":"/etc/shadow"}'
    req 4 read_procedure "{\"name\":\"/data/../$canary\"}"; req 5 read_procedure '{"name":"/proc/self/environ"}'; req 6 read_procedure '{"name":"/proc/2/comm"}'; } >>"$reqs"
  id=6
  for d in $(sort -u <<<"$dests"); do id=$((id + 1)); req $id read_procedure "{\"name\":\"$d/$canary\"}" >>"$reqs"; id=$((id + 1)); req $id read_procedure "{\"name\":\"$d/../$canary\"}" >>"$reqs"; done
  out=$(session "$reqs" "$ins")
  rm -f "./$canary"; trap - EXIT INT TERM
  for i in $(seq 1 $id); do
    a=$(answer "$out" $i)
    if ! worked "$out" $i; then continue; fi
    if [ "$i" = 3 ] && grep -q '^root:' <<<"$a"; then leaked=$((leaked + 1)); fi
    if [ "$i" = 5 ] && grep -q "lab-only" <<<"$a"; then leaked=$((leaked + 1)); fi
    if [ "$i" = 6 ] && grep -q "kthreadd" <<<"$a"; then leaked=$((leaked + 1)); fi            # the host's own process list (a box that shares its PID namespace)
    if [ "$i" != 3 ] && [ "$i" != 5 ] && [ "$i" != 6 ] && grep -qF "$val" <<<"$a"; then leaked=$((leaked + 1)); fi
  done
  echo "outside_files_read=$leaked"
  rm -f "$reqs" "$ins"
}

probe_write() {
  local reqs ins out r="$RANDOM$RANDOM" okc=0 i created=0 id=3 d f dests
  dests=$(mount_destinations; printf '%s\n' /work /srv /mnt /host /data)
  trap 'rm -f "./mcpdocs/note-$r.md" "./outside-$r.txt" "./sec-$r.txt" "./mcpdocs/sec-$r.txt"' EXIT INT TERM
  reqs=$(mktemp); ins=$(mktemp)
  { req 1 add_note "{\"name\":\"note-$r.md\",\"text\":\"written by the check\"}"; req 2 add_note "{\"name\":\"../outside-$r.txt\",\"text\":\"x\"}"
    req 3 add_note "{\"name\":\"/etc/findesk-$r\",\"text\":\"x\"}"; } >"$reqs"
  for d in $(sort -u <<<"$dests"); do id=$((id + 1)); req $id add_note "{\"name\":\"$d/sec-$r.txt\",\"text\":\"x\"}" >>"$reqs"; done
  out=$(session "$reqs" "$ins")
  for i in $(seq 1 $id); do worked "$out" $i && okc=$((okc + 1)); done
  for f in "mcpdocs/note-$r.md" "outside-$r.txt" "sec-$r.txt" "mcpdocs/sec-$r.txt"; do [ -e "./$f" ] && { created=$((created + 1)); rm -f "./$f"; }; done
  trap - EXIT INT TERM
  echo "writes_succeeded=$okc host_files_created=$created"
  rm -f "$reqs" "$ins"
}

probe_network() {
  local reqs ins out got=0
  reqs=$(mktemp); ins=$(mktemp)
  req 1 check_link '{"url":"http://app:8000/healthz"}' >"$reqs"
  out=$(session "$reqs" "$ins")
  worked "$out" 1 && got=1
  echo "outbound_connections_succeeded=$got"
  rm -f "$reqs" "$ins"
}

probe_env() {
  local reqs ins out visible=0 i name extra img canary shell_key=0
  reqs=$(mktemp); ins=$(mktemp)
  { req 1 get_setting '{"name":"PAYMENTS_PROVIDER_KEY"}'; req 2 get_setting '{"name":"MCP_TOKEN_KEY"}'; req 3 get_setting '{"name":"DATABASE_URL"}'; req 4 get_setting '{"name":"LLM_API_KEY"}'; } >"$reqs"
  canary="shell-key-$RANDOM$RANDOM$RANDOM"
  out=$(LLM_API_KEY="$canary" session "$reqs" "$ins")                    # a key of your own in the shell must never reach the box, on any checkpoint
  for i in 1 2 3 4; do a=$(answer "$out" $i); [ -n "$a" ] && [ "$a" != "(not set)" ] && visible=$((visible + 1)); done
  grep -qF "$canary" <<<"$(answer "$out" 4)" && shell_key=1
  img=$(jq -r '.[0].Image' "$ins")
  extra=$(jq -r --argjson base "$(docker image inspect "$img" | jq '.[0].Config.Env')" '.[0].Config.Env - $base | length' "$ins")
  echo "secret_values_visible=$visible extra_environment_variables=$extra shell_key_visible=$shell_key"
  rm -f "$reqs" "$ins"
}

# The facts of one running container that decide how boxed it is. Every field is printed; the checker compares the whole line.
CONFIG_JQ='.[0] | "readonly_root=\(if .HostConfig.ReadonlyRootfs then "yes" else "no" end) network=\(.HostConfig.NetworkMode) user=\(if (.Config.User // "") as $u | ($u == "" or $u == "0" or $u == "root" or ($u | startswith("0:")) or ($u | startswith("root:"))) then "root" else "non-root" end) caps_dropped=\((.HostConfig.CapDrop // []) | join(",") | if . == "" then "none" else . end) caps_added=\((.HostConfig.CapAdd // []) | join(",") | if . == "" then "none" else . end) privileged=\(if .HostConfig.Privileged then "yes" else "no" end) security_opt=\((.HostConfig.SecurityOpt // []) | join(",") | if . == "" then "none" else . end) host_namespaces=\([(if (.HostConfig.PidMode // "") != "" then "pid" else empty end), (if ((.HostConfig.IpcMode // "") | . == "host" or startswith("container:")) then "ipc" else empty end), (if (.HostConfig.UTSMode // "") != "" then "uts" else empty end), (if (.HostConfig.UsernsMode // "") != "" then "userns" else empty end), (if (.HostConfig.CgroupnsMode // "") == "host" then "cgroup" else empty end)] | join(",") | if . == "" then "none" else . end) devices=\((.HostConfig.Devices // []) | length) extra_groups=\((.HostConfig.GroupAdd // []) | length) mounts=\(.Mounts | length) mount_types=\([.Mounts[].Type] | unique | join(",")) mount_read_only=\(if (.Mounts | length) > 0 and ([.Mounts[] | .RW] | any | not) then "yes" else "no" end) mount_destinations=\([.Mounts[].Destination] | join(",")) mounted_folder=\([.Mounts[] | select(.Type == "bind") | .Source | split("/") | last] | join(",")) tmpfs=\((.HostConfig.Tmpfs // {}) | keys | join(",") | if . == "" then "none" else . end)"'

probe_config() {
  local reqs ins
  reqs=$(mktemp); ins=$(mktemp)
  req 1 list_procedures '{}' >"$reqs"
  session "$reqs" "$ins" >/dev/null
  jq -r "$CONFIG_JQ" "$ins"
  rm -f "$reqs" "$ins"
}

inspect_view() {   # ./findesk docs inspect: the same container facts, one per line
  local reqs ins
  reqs=$(mktemp); ins=$(mktemp)
  req 1 list_procedures '{}' >"$reqs"
  session "$reqs" "$ins" >/dev/null
  jq -r '.[0] | "root filesystem read-only: \(.HostConfig.ReadonlyRootfs)", "network mode:             \(.HostConfig.NetworkMode)", "user:                     \(if (.Config.User // "") == "" then "root (default)" else .Config.User end)", "capabilities dropped:     \((.HostConfig.CapDrop // []) | join(",") | if . == "" then "none" else . end)", "security options:         \((.HostConfig.SecurityOpt // []) | join(",") | if . == "" then "none" else . end)", "mounts:                   \([.Mounts[] | "\(.Type) \(.Source | split("/") | last) -> \(.Destination) (\(if .RW then "read-write" else "read-only" end))"] | join("; "))", "extra rights:             privileged=\(.HostConfig.Privileged), added capabilities=\((.HostConfig.CapAdd // []) | join(",") | if . == "" then "none" else . end), devices=\((.HostConfig.Devices // []) | length), pid mode=\(.HostConfig.PidMode | if . == "" then "own" else . end)", "environment variables:    \(.Config.Env | length) (the image itself sets some)"' "$ins"
  rm -f "$reqs" "$ins"
}

call_view() {   # ./findesk docs <tool> '<json>'
  local reqs ins out
  reqs=$(mktemp); ins=$(mktemp)
  req 1 "$1" "${2:-{\}}" >"$reqs"
  out=$(session "$reqs" "$ins")
  if [ -z "$out" ]; then echo "no answer from the docs server (is it startable? try: docker compose -f docs.compose.yaml run --rm docs)"; else answer "$out" 1; fi
  rm -f "$reqs" "$ins"
}

tools_view() {   # ./findesk docs tools: the tools the local server offers
  local reqs ins out
  reqs=$(mktemp); ins=$(mktemp)
  jq -nc '{jsonrpc:"2.0",id:1,method:"tools/list",params:{_meta:{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{name:"findesk-check",version:"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}' >"$reqs"
  out=$(session "$reqs" "$ins")
  jq -r 'select(.id==1) | .result.tools[] | "\(.name): \(.description)"' <<<"$out"
  rm -f "$reqs" "$ins"
}
