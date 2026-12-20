#!/usr/bin/env bash
# The release step. It verifies the components first and builds only when the verification exits with 0: a quarantined component
# (exit code 1) stops the release before anything is installed.
set -euo pipefail
cd "$(dirname "$0")"
python verify.py
./build.sh
