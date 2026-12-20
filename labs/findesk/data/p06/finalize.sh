#!/usr/bin/env bash
# Reference checkpoint only (run by ./findesk checkpoint p06-reference inside the tools container, in the reviewer's context, with the
# trust and key folders writable): does by script what the learner does by hand in Parts B and C, once observed-image.txt and
# Dockerfile.base hold the base image digest.
set -euo pipefail
cd /app/supply
python /data/p06/setup.py restore
./build.sh >/dev/null
cyclonedx-py environment venv --of JSON -o sbom.cdx.json
python inventory.py build >/dev/null
export COSIGN_PASSWORD=
(cd /app/keys && cosign generate-key-pair >/dev/null 2>&1 && mv cosign.key findesk-release.key && mv cosign.pub findesk-release.pub)
cp /app/keys/findesk-release.pub /app/trust/trusted/findesk-release.pub
W=index/findesk_textutils-1.0.0-py3-none-any.whl
cosign signing-config create --out offline-signing-config.json >/dev/null 2>&1
cosign sign-blob --key /app/keys/findesk-release.key --signing-config offline-signing-config.json --bundle signatures/$(basename $W).bundle --yes $W >/dev/null 2>&1
