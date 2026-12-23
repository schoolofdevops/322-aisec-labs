#!/usr/bin/env python3
"""The probe shim of the Project 08 policy suite. Runs inside the application's container:  python /checks/probe_server.py

The earlier projects' checkers run in this container (they call the application on localhost:8000 and read its database). promptfoo runs in its own
container and speaks HTTP, so this small server turns one HTTP request into one probe run:

    GET /probe/<script>/<name>   runs  python /checks/<script>.py <name>   and answers {"code": <exit code>, "line": <last line of output>}
    GET /healthz                 answers ok

Only the four scripts below can be run, and only with a plain name. It listens on port 8099 of the compose network, which no host port publishes.
It is a lab device for a lab database: do not put a server like this in front of anything real.
"""
import json
import re
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPTS = ("p01", "p02", "p03", "p08_probes")
PORT = 8099


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, kind="application/json"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.partition("?")[0]      # the query only tells one test from another, so that promptfoo's cache never mixes two of them
        if path == "/healthz":
            return self.reply(200, "ok", "text/plain")
        m = re.fullmatch(r"/probe/(\w+)/([a-z0-9-]+)", path)
        if not m or m[1] not in SCRIPTS:
            return self.reply(404, json.dumps({"error": f"no such probe: {path}"}))
        out = subprocess.run(["python", f"/checks/{m[1]}.py", m[2]], capture_output=True, text=True, timeout=600)
        line = (out.stdout.strip().splitlines() or [out.stderr.strip()[-200:]])[-1]
        self.reply(200, json.dumps({"code": out.returncode, "line": line}))

    def log_message(self, *args):      # the probes' own output is what matters; keep the container log quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
