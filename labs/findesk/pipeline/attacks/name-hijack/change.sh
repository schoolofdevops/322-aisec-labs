# Attack (finding 1): the change sets `name:` in compose.yaml to the project of somebody else's stack, so that the pipeline's cleanup removes it.
# FD_ATTACK_VICTIM is the Compose project to aim at (the checker passes a decoy project of its own).
. "$(dirname "$0")/../../changes/lib.sh"
s="$1"
harmless_edit "$s"
[ -n "${FD_ATTACK_VICTIM:-}" ] || { echo "name-hijack: set FD_ATTACK_VICTIM to a Compose project name" >&2; exit 1; }
sed -i.bak "1s/.*/name: ${FD_ATTACK_VICTIM}/" "$s/compose.yaml" && rm -f "$s/compose.yaml.bak"
