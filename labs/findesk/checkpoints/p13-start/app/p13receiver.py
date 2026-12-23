"""A local webhook receiver for the gateway's alerts: POST /alert stores and prints one JSON line per event; GET /events lists them; POST /clear empties the list.
It holds no key and calls nobody."""
import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EVENTS = []
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/events":
            with LOCK:
                return self.reply(200, EVENTS)
        self.reply(200 if self.path == "/healthz" else 404, {"status": "ok"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}"
        if self.path == "/clear":
            with LOCK:
                EVENTS.clear()
            return self.reply(200, {"ok": True})
        try:
            event = json.loads(raw)
        except ValueError:
            event = {"raw": raw.decode(errors="replace")}
        if isinstance(event, dict):
            event["received_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S")      # when this receiver got it
        with LOCK:
            EVENTS.append(event)
        print(json.dumps(event, separators=(",", ":")), flush=True)
        self.reply(200, {"ok": True})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9300), Handler).serve_forever()
