"""Stand-in for the model provider: a tiny OpenAI-compatible chat endpoint with no model behind it.

It accepts exactly one key (a fake lab value made by ./findesk reset p13), answers POST /v1/chat/completions with a fixed text and a unique
response id, and bills the size a call declares in `max_tokens`: `usage.total_tokens` equals it (a real provider bills what the call really
used, which is at most that). It keeps one tally and prints one line per call it served, so a call that never reaches it leaves no line.
The /admin routes need the same key. The checker can ask for a different share (/admin/behaviour) to prove that a gateway counts what the
provider reports and not what the caller declared. It sleeps 0.3 s per call, so calls sent together overlap.
"""
import hmac
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("P13_PROVIDER_KEY", "")
DELAY = float(os.environ.get("P13_PROVIDER_DELAY", "0.3"))
LOCK = threading.Lock()
TALLY = {"calls": 0, "tokens": 0, "refused": 0, "by_model": {}}
BEHAVIOUR = {"report_ratio": 1.0}


def key_ok(header):
    given = (header or "").removeprefix("Bearer ").strip()
    return bool(KEY) and hmac.compare_digest(given.encode(), KEY.encode())


def bill(model, tokens):
    with LOCK:
        TALLY["calls"] += 1
        TALLY["tokens"] += tokens
        TALLY["by_model"][model] = TALLY["by_model"].get(model, 0) + tokens


def snapshot():
    with LOCK:
        return json.loads(json.dumps(TALLY))


def usage_for(declared):
    """The usage block of an answer: the declared size, split into a small prompt part and the rest (a real prompt is counted, not declared)."""
    total = max(1, int(declared * BEHAVIOUR["report_ratio"]))
    prompt = 5 if total > 5 else 0
    return {"prompt_tokens": prompt, "completion_tokens": total - prompt, "total_tokens": total}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError:
            return None

    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, {"status": "ok"})
        if self.path == "/admin/usage":
            if not key_ok(self.headers.get("Authorization")):
                return self.reply(401, {"error": "invalid provider key"})
            return self.reply(200, snapshot())
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path in ("/admin/reset", "/admin/behaviour"):
            if not key_ok(self.headers.get("Authorization")):
                return self.reply(401, {"error": "invalid provider key"})
            with LOCK:
                if self.path == "/admin/reset":
                    TALLY.update(calls=0, tokens=0, refused=0, by_model={})
                    BEHAVIOUR["report_ratio"] = 1.0
                else:
                    ratio = (self.body() or {}).get("report_ratio")
                    if not isinstance(ratio, (int, float)) or isinstance(ratio, bool) or not 0 < ratio <= 1:
                        return self.reply(400, {"error": "report_ratio must be above 0 and at most 1"})
                    BEHAVIOUR["report_ratio"] = float(ratio)
            return self.reply(200, {"ok": True})
        if self.path != "/v1/chat/completions":
            return self.reply(404, {"error": "not found"})
        if not key_ok(self.headers.get("Authorization")):
            with LOCK:
                TALLY["refused"] += 1
            print("provider: refused a call, wrong key", flush=True)
            return self.reply(401, {"error": {"message": "invalid provider key", "type": "invalid_request_error", "code": "invalid_api_key"}})
        body = self.body() or {}
        declared = body.get("max_tokens", 10) if isinstance(body, dict) else None      # a call that names no limit gets the provider's default of 10
        if not isinstance(body.get("model"), str) or not isinstance(declared, int) or isinstance(declared, bool) or declared <= 0:
            return self.reply(400, {"error": {"message": "need a model and a positive max_tokens", "type": "invalid_request_error"}})
        time.sleep(DELAY)
        usage = usage_for(declared)
        bill(body["model"], usage["total_tokens"])
        print(f"provider: served model={body['model']} tokens={usage['total_tokens']}", flush=True)
        self.reply(200, {"id": "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion", "created": int(time.time()), "model": body["model"],
                         "choices": [{"index": 0, "message": {"role": "assistant", "content": "stand-in answer"}, "finish_reason": "stop"}],
                         "usage": usage})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
