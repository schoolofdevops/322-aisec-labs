#!/usr/bin/env bash
# The supplied build. It installs the requirements from the local package index (the folder index/, no network) into a
# virtual environment in venv/, then imports the package once as a smoke test. Everything it prints also goes to build.log.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf venv build.log
python -m venv --without-pip venv
# p06: edit here (Part B). The install matches packages by name and version only.
python -m pip --python venv/bin/python install --no-index --find-links index -r requirements.txt --disable-pip-version-check 2>&1 | tee -a build.log
venv/bin/python -c "import findesk_textutils as t; print('smoke test:', repr(t.normalize('  FinDesk   build  ')))" 2>&1 | tee -a build.log
