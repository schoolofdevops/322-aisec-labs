#!/usr/bin/env bash
# Tests of the container-limits probe of Project 04 (checks/p04-local.sh), against recorded `docker inspect` JSON: no container is started.
# The probe must judge no-new-privileges by its effect, not by its spelling. Run from labs/findesk: bash tests/p04_limits_test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$HERE/checks/p04-local.sh"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0

# A boxed container as `docker inspect` prints it (the parts the probe reads). $1 is the SecurityOpt array, $2 the extra jq edit.
inspect() {
  jq -n --argjson sec "$1" '[{Config:{User:"65534:65534"},
    HostConfig:{ReadonlyRootfs:true,NetworkMode:"none",CapDrop:["ALL"],CapAdd:null,Privileged:false,SecurityOpt:$sec,PidMode:"",IpcMode:"private",UTSMode:"",
                UsernsMode:"",CgroupnsMode:"private",Devices:[],GroupAdd:null,Tmpfs:{"/tmp":"size=8m"}},
    Mounts:[{Type:"bind",Source:"/x/mcpdocs",Destination:"/data",RW:false}]}]' | jq "${2:-.}"
}
status() { printf 'Name:\tpython\nNoNewPrivs:\t%s\nSeccomp:\t2\n' "$1" >"$TMP/i.json.status"; }
verdict() { config_verdict "$(config_line "$TMP/i.json")"; }
expect() {   # expect <name> <inspect json> <NoNewPrivs in the process, or none> <wanted verdict (prefix)>
  printf '%s\n' "$2" >"$TMP/i.json"; rm -f "$TMP/i.json.status"; [ "$3" = none ] || status "$3"
  local got; got=$(verdict)
  if [[ "$got" == "$4"* ]]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; echo "     got:  $got"; echo "     want: $4"; fi
}

expect "bare spelling, flag set in the process"            "$(inspect '["no-new-privileges"]')"        1 "limits_ok"
expect "no-new-privileges:true, flag set"                  "$(inspect '["no-new-privileges:true"]')"   1 "limits_ok"
expect "no-new-privileges=true, flag set"                  "$(inspect '["no-new-privileges=true"]')"   1 "limits_ok"
expect "no option at all"                                   "$(inspect '[]')"                           0 "limits_differ: no_new_privs=0 (want 1)"
expect "no-new-privileges:false"                            "$(inspect '["no-new-privileges:false"]')"  0 "limits_differ: no_new_privs=0 (want 1); other_security_options=no-new-privileges:false (want none)"
expect "another option next to the right one"               "$(inspect '["no-new-privileges","seccomp=unconfined"]')" 1 "limits_differ: other_security_options=seccomp=unconfined (want none)"
expect "the option is written but the process has no flag"  "$(inspect '["no-new-privileges:true"]')"   0 "limits_differ: no_new_privs=0 (want 1)"
expect "process file unreadable, bare spelling"             "$(inspect '["no-new-privileges"]')"        none "limits_ok"
expect "process file unreadable, no option"                 "$(inspect '[]')"                           none "limits_differ: no_new_privs=0 (want 1)"
expect "privileged box"                                     "$(inspect '["no-new-privileges"]' '.[0].HostConfig.Privileged = true')" 1 "limits_differ: privileged=yes (want no)"
expect "a second mount"                                     "$(inspect '["no-new-privileges"]' '.[0].Mounts += [{Type:"bind",Source:"/x/y",Destination:"/work",RW:true}]')" 1 "limits_differ: mounts=2 (want 1)"
expect "network left on"                                    "$(inspect '["no-new-privileges"]' '.[0].HostConfig.NetworkMode = "default"')" 1 "limits_differ: network=default (want none)"
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
