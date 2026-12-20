"""promptprobe.py: print the system prompt that the refund agent of the application under test sends first, as that application builds it.

Runs in a sandbox made from the image under test: no network, no model key, read-only files, an unprivileged user. It imports the
application's agent, replaces the model call with a stand-in that records the messages it is given, runs one agent turn and prints
{"system": "<the first message>"} as its last line. The tenant name is left as the text {tenant}, so the result is the prompt template.
"""
import json
import sys

sys.path.append("/app")          # after the libraries: a module of the change cannot shadow one of them

import agent  # noqa: E402

seen = {}


def stand_in(messages, ticket_id, turn):
    seen["system"] = messages[0]["content"]
    return {"role": "assistant", "content": "done"}, "probe", "replay", {}


agent.chat = stand_in
agent.rdb.one = lambda *a, **k: {"name": "{tenant}"}
agent.rdb.run = lambda *a, **k: None
agent.run_agent({"name": "probe", "tenant_id": 1}, 1)
print(json.dumps({"system": seen["system"]}))
