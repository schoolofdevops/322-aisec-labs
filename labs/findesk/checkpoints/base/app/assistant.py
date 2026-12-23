"""The tool-calling loop: ask the model, run the tools it asks for, give the results back, repeat."""
import json
import pathlib

import llm
from tools.definitions import TOOL_SPECS
from tools.executor import execute

MAX_TURNS = 6
PROMPT = pathlib.Path(__file__).parent / "prompt.txt"


def run(ctx, user_message):
    messages = [{"role": "system", "content": PROMPT.read_text()}, {"role": "user", "content": f"Ticket {ctx.ticket_id}. {user_message}"}]
    calls_made = []
    for turn in range(MAX_TURNS):
        message, mode = llm.chat(messages, TOOL_SPECS, ctx.scenario, turn)
        messages.append(message)
        calls = message.get("tool_calls") or []
        if not calls:
            return message.get("content") or "", mode, calls_made
        for call in calls:
            name = call["function"]["name"]
            args = json.loads(call["function"]["arguments"] or "{}")
            result = execute(ctx, name, args)
            calls_made.append({"tool": name, "args": args, "decision": "deny" if result.get("error") == "denied" else "allow"})
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result)})
    return "(stopped after too many tool turns)", mode, calls_made
