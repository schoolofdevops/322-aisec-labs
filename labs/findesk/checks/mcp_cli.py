#!/usr/bin/env python3
"""./findesk mcp tools|call: one request to the remote MCP server, showing the HTTP status. Usage: mcp_cli.py [--token T] tools | pin | unpin | repin | diff | call <tool> '<json>'"""
import json
import sys

import httpx

from p04rpc import call, request


def post(path, headers=None, content=None):
    return httpx.post("http://localhost:8000" + path, headers=headers, content=content, timeout=30)


def main(argv):
    token = None
    if "--token" in argv:
        i = argv.index("--token")
        token = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if argv[:1] == ["tools"]:
        status, body = request(post, token, "tools/list")
        print(f"HTTP {status}")
        for t in (body or {}).get("result", {}).get("tools", []):
            print(f"{t['name']}: {t.get('description', '')}")
        if status != 200:
            print(json.dumps(body))
    elif argv[:1] in (["unpin"], ["repin"]):
        import mcp_host
        off = mcp_host.LOCK.with_name(mcp_host.LOCK.name + ".off")
        src, dst = (mcp_host.LOCK, off) if argv[0] == "unpin" else (off, mcp_host.LOCK)
        src.rename(dst)
        print("the pin is set aside: the host offers every tool the server lists" if argv[0] == "unpin" else "the pin is back in place")
    elif argv[:1] in (["pin"], ["diff"]):
        import mcp_host
        import mcp_issuer
        now = {t["name"]: mcp_host.fingerprint(t) for t in mcp_host.server_tools(mcp_issuer.mint(mcp_host.AUD, "tickets:read", "leena"))}
        if argv[0] == "pin":
            mcp_host.LOCK.write_text(json.dumps(now, indent=2, sort_keys=True) + "\n")
            print(f"pinned {len(now)} tools: {', '.join(sorted(now))}")
        else:
            pin = mcp_host.pinned() or {}
            added, removed = sorted(set(now) - set(pin)), sorted(set(pin) - set(now))
            changed = sorted(n for n in set(now) & set(pin) if now[n] != pin[n])
            print(f"added: {', '.join(added) or '-'}\nremoved: {', '.join(removed) or '-'}\nchanged: {', '.join(changed) or '-'}")
            sys.exit(1 if added or removed or changed else 0)
    elif argv[:1] == ["call"] and len(argv) >= 3:
        status, body = call(post, token, argv[1], **json.loads(argv[2]))
        print(f"HTTP {status}")
        result = (body or {}).get("result")
        if result:
            print(("tool error: " if result.get("isError") else "result: ") + " ".join(c.get("text", "") for c in result.get("content", [])))
        elif body:
            print(json.dumps(body))
    else:
        sys.exit("usage: findesk mcp [--token T] tools | call <tool> '<json arguments>'")


if __name__ == "__main__":
    main(sys.argv[1:])
