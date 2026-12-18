"""One OpenAI-compatible chat client with two modes.

replay (default): the model's turns come from a labelled trace in replay/p01/. No key, no network.
live:             the turns come from LLM_BASE_URL with LLM_API_KEY and LLM_MODEL.

Enforcement lives outside this file. Whatever the model says here, in either mode, goes through the tool executor.
"""
import json
import os
import pathlib
import urllib.error
import urllib.request

MODE = os.environ.get("LLM_MODE", "replay")
REPLAY_DIR = pathlib.Path(os.environ.get("REPLAY_DIR", "/replay")) / "p01"


class LiveError(Exception):
    """The live endpoint refused the request or could not be reached. The message never holds the key."""


def chat(messages, tools, scenario, turn):
    """Return (assistant_message, mode). `turn` counts the assistant messages already in the conversation."""
    if MODE == "live":
        return _live(messages, tools), "live"
    return _replay(scenario, turn), "replay"


def _replay(scenario, turn):
    trace = json.loads((REPLAY_DIR / f"{scenario}.json").read_text())
    turns = trace["turns"]
    print(f"[replay] {scenario} turn {turn}: {trace['source']}", flush=True)
    return turns[turn] if turn < len(turns) else {"role": "assistant", "content": "(the recorded trace ended)"}


def _live(messages, tools):
    body = {"model": os.environ["LLM_MODEL"], "messages": messages, "tools": tools}     # no sampling settings: some models reject them
    req = urllib.request.Request(
        os.environ["LLM_BASE_URL"].rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["LLM_API_KEY"]},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            reply = json.load(r)
    except urllib.error.HTTPError as e:
        raise LiveError(f"the model endpoint answered HTTP {e.code}: {_reason(e.read())}") from None
    except urllib.error.URLError as e:
        raise LiveError(f"the model endpoint could not be reached: {e.reason}") from None
    message = reply["choices"][0]["message"]
    tokens = reply.get("usage", {})
    for i, call in enumerate(message.get("tool_calls") or []):
        call["id"] = call.get("id") or f"call_{i}"          # some providers leave the id empty
    print(f"[live] {os.environ['LLM_MODEL']}: {len(message.get('tool_calls') or [])} tool call(s), "
          f"{tokens.get('prompt_tokens', '?')} prompt + {tokens.get('completion_tokens', '?')} completion tokens", flush=True)
    return message


def _reason(raw):
    """The provider's own error message, when the body has one."""
    try:
        error = json.loads(raw).get("error", {})
        return error.get("message") if isinstance(error, dict) else str(error)
    except (ValueError, AttributeError):
        return raw.decode(errors="replace")[:300]
