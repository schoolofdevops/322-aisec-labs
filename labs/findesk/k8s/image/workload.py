"""One small service for every workload of Project 12. The role comes from the ROLE variable:
  api      port 8000  GET /ask asks the model gateway and the database, and reports which of the two it could reach
  gateway  port 9100  GET /v1/complete needs the model key and the model stand-in, and answers a fixed text
  database port 5432  a TCP listener that sends a one-line banner (a stand-in: the lab tests network paths, not SQL)
  model    port 8443  the stand-in for the model provider's API; it lives in its own namespace, outside the application
Every role answers GET /healthz. Standard library only. No response ever contains the model key."""
import json
import os
import socket
import socketserver
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {"api": 8000, "gateway": 9100, "database": 5432, "model": 8443}
GATEWAY = ("gateway", 9100)
DATABASE = ("database", 5432)
MODEL = ("model-api.outside.svc.cluster.local", 8443)
BANNER = "FINDESK-DB-STAND-IN"


def port(role):
    return PORTS[role]


def banner(role):
    return BANNER + "\n" if role == "database" else ""


def tcp_dial(host, port_, timeout=3):
    try:
        socket.create_connection((host, port_), timeout).close()
        return True
    except OSError:
        return False


def respond(role, method, path, env, dial):
    """Return (status, body text). `dial(host, port)` says whether a TCP connection can be made."""
    def out(status, obj):
        return status, json.dumps(obj, sort_keys=True)
    if method != "GET":
        return out(405, {"error": "method not allowed"})
    if path == "/healthz":
        return out(200, {"role": role, "status": "ok"})
    if role == "api" and path == "/ask":
        facts = {"gateway": "answered" if dial(*GATEWAY) else "unreachable",
                 "database": "reachable" if dial(*DATABASE) else "unreachable"}
        return out(200 if "unreachable" not in facts.values() else 502, facts)
    if role == "gateway" and path == "/v1/complete":
        if not env.get("MODEL_API_KEY"):
            return out(401, {"error": "no model key configured"})
        if not dial(*MODEL):
            return out(502, {"error": "model provider unreachable"})
        return out(200, {"answer": "stand-in answer"})
    if role == "model" and path == "/v1/complete":
        return out(200, {"answer": "stand-in answer"})
    return out(404, {"error": "not found"})


def serve(role):
    if role == "database":
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(banner(role).encode())
        server = socketserver.ThreadingTCPServer(("0.0.0.0", port(role)), Handler)
    else:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                status, body = respond(role, "GET", self.path, os.environ, tcp_dial)
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt, *args):
                sys.stdout.write("%s %s\n" % (role, fmt % args))
                sys.stdout.flush()
        server = ThreadingHTTPServer(("0.0.0.0", port(role)), Handler)
    server.allow_reuse_address = True
    server.serve_forever()


if __name__ == "__main__":
    serve(os.environ["ROLE"])
