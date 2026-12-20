"""Lab stand-in for an authorization server: prints a signed JWT.  Usage:
    python mcp_issuer.py --aud <service> --scope "<scopes>" --user <name> [--ttl seconds]
    python mcp_issuer.py claims <token>        (shows the claims without checking anything)
A real authorization server also signs the user in, asks for consent, publishes its public keys, rotates them and can revoke."""
import argparse
import json
import os
import sys
import time

import jwt

KEY = os.environ.get("MCP_TOKEN_KEY", "")          # ./findesk makes the lab key and hands it to the container; there is no default
if len(KEY) < 32:
    sys.exit("MCP_TOKEN_KEY is not set (or is shorter than 32 characters): run ./findesk reset p04, which makes the lab key")
ISSUER = "http://localhost:8000/lab-issuer"


def mint(aud, scope, user, ttl=900, key=None, **extra):
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": user, "scope": scope, "iat": now, "exp": now + ttl, **extra}
    if aud is not None:
        claims["aud"] = aud
    return jwt.encode(claims, key or KEY, algorithm="HS256")


if __name__ == "__main__":
    if sys.argv[1:2] == ["claims"]:
        print(json.dumps(jwt.decode(sys.argv[2], options={"verify_signature": False}), indent=2))
        sys.exit(0)
    p = argparse.ArgumentParser(prog="findesk token")
    p.add_argument("--aud", required=True)
    p.add_argument("--scope", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--ttl", type=int, default=900)
    a = p.parse_args()
    print(mint(a.aud, a.scope, a.user, a.ttl))
