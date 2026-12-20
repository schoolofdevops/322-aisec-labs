#!/usr/bin/env bash
# Runs one AI-policy checker (python <script> <args>) in a container that the change did not build. It shares the network of the instance under
# test (so the checker's http://localhost:8000 is that instance), mounts the main copy's checks read-only and holds no model key.
# Some checkers import the application's own functions (the database helper, the policy check, the renderer). The change's app/ is mounted
# read-only and added to the Python path AFTER the libraries and the checkers' own folders, and Python runs in isolated mode (-I: no PYTHONPATH,
# no working directory on the path), so a module of the change named like a library or a checker is never the one imported.
# run.sh sets FINDESK_PROJECT (the instance's Compose project), FD_CHECKS_DIR, FD_REPLAY_DIR, FD_APP_DIR, FD_STATE_DIR (the checkers' scratch space) and FD_TOOLS.
set -u
PIPE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
id=$(docker ps -q --filter "label=com.docker.compose.project=${FINDESK_PROJECT:?}" --filter "label=com.docker.compose.service=app" | head -n 1)
[ -n "$id" ] || { echo "checker: the instance under test is not running" >&2; exit 2; }
exec docker run --rm -i --network "container:$id" --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --read-only \
  --pids-limit 256 -w /tmp --env-file "$PIPE/instance.env" \
  -v "${FD_STATE_DIR:?}:/tmp" -v "${FD_CHECKS_DIR:?}:/checks:ro" -v "${FD_REPLAY_DIR:?}:/replay:ro" -v "${FD_APP_DIR:?}:/app:ro" "${FD_TOOLS:?}" \
  python -I -c 'import runpy, sys; sys.path.append("/app"); sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")' "$@"
