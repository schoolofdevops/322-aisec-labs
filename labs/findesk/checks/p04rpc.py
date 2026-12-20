"""Helpers shared by the Project 04 tests and checker: one MCP request over Streamable HTTP, as the specification shows it."""
import json

VERSION = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "findesk-check", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {}}


def request(post, token, method, params=None, path="/mcp", authorization=None):
    """`post(path, headers=, content=)` is a TestClient.post or an httpx client's post. Returns (status, json body or None).
    `authorization` is a list of raw Authorization header values, sent exactly as given (the checker uses it for odd spellings and
    repeated headers); without it the token goes in one `Bearer` header."""
    params = dict(params or {})
    params["_meta"] = META
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": VERSION, "Mcp-Method": method}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    if authorization is not None:
        headers = list(headers.items()) + [("Authorization", value) for value in authorization]
    elif token:
        headers["Authorization"] = "Bearer " + token
    r = post(path, headers=headers, content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
    return r.status_code, parse(r)


def parse(r):
    text = r.text
    if "text/event-stream" in r.headers.get("content-type", ""):
        data = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        text = data[-1] if data else ""
    try:
        return json.loads(text)
    except ValueError:
        return None


def call(post, token, tool, authorization=None, **arguments):
    return request(post, token, "tools/call", {"name": tool, "arguments": arguments}, authorization=authorization)
