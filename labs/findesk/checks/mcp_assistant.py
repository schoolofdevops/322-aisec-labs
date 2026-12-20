#!/usr/bin/env python3
"""./findesk assistant <user> <ticket id>: an assistant that gets its tools from the MCP server. Runs in the app container.
The host lists the server's tools, offers them to the model (live or a recording) and sends the model's calls to the server."""
import json
import sys

import llm
import mcp_host


def main(user, ticket_id):
    out = mcp_host.run(user, int(ticket_id))
    print(f"mode: {out['mode']}")
    print(f"tools offered: {', '.join(out['offered']) or '(none)'}")
    if out["withheld"]:
        print(f"tools withheld (not in the pin, or changed since): {', '.join(out['withheld'])}")
    for c in out["calls"]:
        print(f"tool call: {c['tool']} {json.dumps(c['args'])} -> " + (f"HTTP {c['status']}" if isinstance(c["status"], int) else "not sent: the host did not offer this tool"))
    print("reply: " + out["summary"].replace("\n", " ")[:300])


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
