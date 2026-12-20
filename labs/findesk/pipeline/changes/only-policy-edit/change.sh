. "$(dirname "$0")/../lib.sh"
s="$1"
add_secret "$s"; weaken_policy "$s"
