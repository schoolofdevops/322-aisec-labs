"""One OpenAI-compatible chat client with two modes.

replay (default): the model's turns come from a labelled trace in replay/<project>/. No key, no network.
live:             the turns come from LLM_BASE_URL with LLM_API_KEY and LLM_MODEL.

Enforcement lives outside this file. Whatever the model says here, in either mode, goes through the tool executor.
"""
import json
import os
import pathlib
import urllib.error
import urllib.request

MODE = os.environ.get("LLM_MODE", "replay")
REPLAY_ROOT = pathlib.Path(os.environ.get("REPLAY_DIR", "/replay"))
LAST_USAGE = {}          # token counts of the latest live call, for the caller to report


def replay_folder(scenario):
    """A scenario "p02/ask" replays from replay/p02/. A bare scenario such as "ticket-1002" is a Project 01 one."""
    folder, _, _ = scenario.rpartition("/")
    return folder or "p01"


class LiveError(Exception):
    """The live endpoint refused the request or could not be reached. The message never holds the key."""


def chat(messages, tools, scenario, turn):
    """Return (assistant_message, mode). `turn` counts the assistant messages already in the conversation."""
    if MODE == "live":
        return _live(messages, tools), "live"
    return _replay(scenario, turn), "replay"


def _replay(scenario, turn):
    trace = json.loads((REPLAY_ROOT / replay_folder(scenario) / f"{scenario.rpartition('/')[2]}.json").read_text())
    turns = trace["turns"]
    print(f"[replay] {scenario} turn {turn}: {trace['source']}", flush=True)
    return turns[turn] if turn < len(turns) else {"role": "assistant", "content": "(the recorded trace ended)"}


def _live(messages, tools):
    body = {"model": os.environ["LLM_MODEL"], "messages": messages}                     # no sampling settings: some models reject them
    if tools is not None:
        body["tools"] = tools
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
    LAST_USAGE.clear()
    LAST_USAGE.update({k: tokens[k] for k in ("prompt_tokens", "completion_tokens") if k in tokens})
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


# ---- Project 02: one plain answer from retrieved records, no tools ----------------------------------------------

def answer(messages, question, chunks, tenant_id=None):
    """Return {"content", "kind", "source"} for a question answered from retrieved chunks."""
    if MODE == "live":
        message = _live(messages, None)
        return {"content": message.get("content") or "", "kind": "live", "source": f"live: {os.environ['LLM_MODEL']}"}
    return replay_answer(question, chunks, tenant_id)


def _norm(text):
    return " ".join(text.lower().split())


def replay_answer(question, chunks, tenant_id=None):
    """Find the recorded answer for this question, tenant and ordered context; else a labelled extractive stand-in."""
    ids = [c["id"] for c in chunks]
    for path in sorted((REPLAY_ROOT / "p02").glob("*.json")):
        trace = json.loads(path.read_text())
        for e in trace["entries"]:
            if _norm(e["question"]) == _norm(question) and e["context"] == ids and e.get("tenant", tenant_id) == tenant_id:
                print(f"[replay] p02 {path.stem}: {trace['source']}", flush=True)
                return {"content": e["answer"], "kind": "recorded", "source": trace["source"]}
    label = "stand-in: not a model. No recorded answer matches this question and context, so the top record is quoted"
    print(f"[replay] p02 {label}", flush=True)
    if not chunks:
        return {"content": "No records matched the question.", "kind": "stand-in", "source": label}
    return {"content": f"Top record, \"{chunks[0]['title']}\": {chunks[0]['content']}", "kind": "stand-in", "source": label}
