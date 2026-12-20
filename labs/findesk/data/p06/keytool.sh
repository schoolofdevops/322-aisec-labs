#!/usr/bin/env bash
# Project 06 helper behind ./findesk supply keygen | sign | verify | clean. It runs inside the tools image, offline.
#   keytool.sh keygen [name]                          a lab key pair in the keys folder; the public half of findesk-release also goes to trusted/
#   keytool.sh sign <file> [--key name] [--bundle p]  sign a file with a lab key; the bundle goes to signatures/<file>.bundle by default
#   keytool.sh verify <file> [--bundle p]             check the bundle against the trusted public key of findesk-release
#   keytool.sh clean                                  remove what the lab page created (keys, signatures, SBOM, the model copy, the next inventory)
# Folders (the tools image mounts them at these paths): SUPPLY_DIR what arrives, TRUST_DIR what the verification trusts, KEYS_DIR private keys.
set -u
SUPPLY_DIR="${SUPPLY_DIR:-/app/supply}"; TRUST_DIR="${TRUST_DIR:-/app/trust}"; KEYS_DIR="${KEYS_DIR:-/app/keys}"
export COSIGN_PASSWORD="${COSIGN_PASSWORD-}"      # an empty password on purpose: a lab key
PUBLISHER=findesk-release
die() { echo "$*" >&2; exit "${2:-1}"; }
cd "$SUPPLY_DIR" || die "no supply folder: $SUPPLY_DIR"

case "${1:-}" in
  keygen)
    name="${2:-$PUBLISHER}"
    [ ! -e "$KEYS_DIR/$name.key" ] || die "keygen: the key $name already exists (./findesk supply clean removes the lab keys)"
    tmp=$(mktemp -d) || die "keygen: no scratch folder"
    (cd "$tmp" && cosign generate-key-pair >/dev/null 2>&1) || { rm -rf "$tmp"; die "keygen: cosign could not make a key pair"; }
    mv "$tmp/cosign.key" "$KEYS_DIR/$name.key" && mv "$tmp/cosign.pub" "$KEYS_DIR/$name.pub"; rm -rf "$tmp"
    echo "key pair $name: supply-keys/$name.key (private), supply-keys/$name.pub (public)"
    if [ "$name" = "$PUBLISHER" ]; then
      mkdir -p "$TRUST_DIR/trusted" && cp "$KEYS_DIR/$name.pub" "$TRUST_DIR/trusted/$name.pub"
      echo "trusted: supply-trust/trusted/$name.pub"
    fi ;;
  sign)
    shift; file="${1:-}"; [ -n "$file" ] || die "usage: keytool.sh sign <file> [--key name] [--bundle path]" 2
    shift; key=$PUBLISHER; bundle=""
    while [ $# -gt 0 ]; do case "$1" in --key) key="${2:-}"; shift 2 ;; --bundle) bundle="${2:-}"; shift 2 ;; *) die "sign: unknown option $1" 2 ;; esac; done
    [ -f "$file" ] || die "sign: no such file: $file"
    [ -f "$KEYS_DIR/$key.key" ] || die "sign: no key named $key: run ./findesk supply keygen first"
    [ -n "$bundle" ] || bundle="signatures/$(basename "$file").bundle"
    mkdir -p "$(dirname "$bundle")"
    [ -f offline-signing-config.json ] || cosign signing-config create --out offline-signing-config.json >/dev/null 2>&1 || die "sign: could not make the offline signing configuration"
    out=$(cosign sign-blob --key "$KEYS_DIR/$key.key" --signing-config offline-signing-config.json --bundle "$bundle" --yes "$file" 2>&1) || die "sign: cosign failed: $(echo "$out" | tail -n 1)"
    echo "signed $file with $key: $bundle" ;;
  verify)
    shift; file="${1:-}"; [ -n "$file" ] || die "usage: keytool.sh verify <file> [--bundle path]" 2
    shift; bundle=""
    while [ $# -gt 0 ]; do case "$1" in --bundle) bundle="${2:-}"; shift 2 ;; *) die "verify: unknown option $1" 2 ;; esac; done
    [ -n "$bundle" ] || bundle="signatures/$(basename "$file").bundle"
    pub="$TRUST_DIR/trusted/$PUBLISHER.pub"
    [ -f "$file" ] || die "verify: no such file: $file"
    [ -f "$pub" ] || die "verify: no trusted key $PUBLISHER: run ./findesk supply keygen first"
    if [ ! -f "$bundle" ]; then echo "NOT verified: $file has no signature bundle ($bundle)"; exit 1; fi
    if out=$(cosign verify-blob --key "$pub" --bundle "$bundle" --rekor-threshold=0 --timestamp-threshold=0 "$file" 2>&1); then
      echo "verified: $file is signed by $PUBLISHER"
    else
      echo "NOT verified: $file is not signed by $PUBLISHER ($(echo "$out" | command grep -v '^WARNING' | head -n 1 | sed 's/^Error: //'))"; exit 1
    fi ;;
  clean)
    rm -f sbom.cdx.json incoming-model.onnx offline-signing-config.json other.bundle signatures/*.bundle "$TRUST_DIR/inventory-next.json"
    rm -f "$TRUST_DIR"/trusted/*.pub "$KEYS_DIR"/*.key "$KEYS_DIR"/*.pub
    echo "clean: keys, signatures, the SBOM file, the model copy and the next inventory removed" ;;
  *) die "usage: keytool.sh keygen [name] | sign <file> [--key name] [--bundle path] | verify <file> [--bundle path] | clean" 2 ;;
esac
