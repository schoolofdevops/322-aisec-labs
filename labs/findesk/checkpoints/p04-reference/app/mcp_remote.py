"""The FinDesk MCP server for assistants: Streamable HTTP, built with the official MCP Python SDK (mcp 2.4.0, specification 2026-07-28).

Tools: search_tickets, get_ticket (read) and propose_refund (writes a proposal; it never executes a refund).
It is mounted into the application at /mcp by main.py.

Tokens come from a standard OAuth issuer (navikt/mock-oauth2-server, the compose service idp). The server verifies them with the issuer's public
keys (JWKS), so it holds no secret. The SDK serves the protected resource metadata (RFC 9728) at /.well-known/oauth-protected-resource/mcp.

The token is checked once, by the SDK, through Verifier. Everything after that reads the token the SDK authenticated (the SDK's
auth context), never the Authorization header again: ToolGate answers 403 before the request body reaches the SDK, and ScopeGuard
repeats the decision inside the tool call path, on the tool name the SDK itself is about to run.
"""
import asyncio
import json
import os
import re
from contextlib import asynccontextmanager

import jwt
from jwt import PyJWKClient
from mcp_types import CallToolResult, TextContent
from pydantic import AnyHttpUrl
from starlette.middleware import Middleware
from starlette.responses import JSONResponse

from mcp.server import MCPServer, MethodMiddleware
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError

import db
import refunds

ISSUER = "http://localhost:8120/lab"              # the authorization server whose tokens this server accepts: the `iss` of its tokens, as a string
JWKS_URL = os.environ.get("IDP_URL", "http://idp:8080") + "/lab/jwks"      # where its public keys are (the same document as http://localhost:8120/lab/jwks)
AUDIENCE = "http://localhost:8000/mcp"            # the name this server answers to: a token must be issued for it (its resource URL, RFC 8707)
JWKS = PyJWKClient(JWKS_URL, cache_keys=True, lifespan=300, timeout=5)      # fetches the issuer's keys once and keeps them for five minutes
TOOL_SCOPES = {"search_tickets": "tickets:read", "get_ticket": "tickets:read", "propose_refund": "refunds:propose"}
MAX_BODY = 1_000_000


class AuthError(Exception):
    """The token is not acceptable: the server answers 401."""


class Forbidden(Exception):
    """The token is acceptable, but not for this tool: the server answers 403."""


def audit(tool, user, tenant, decision, reason="", args=None):
    db.run("INSERT INTO mcp_audit (tool, user_name, tenant_id, decision, reason, args) VALUES (%s, %s, %s, %s, %s, %s)",
           tool, user, tenant, decision, reason, db.json(args or {}))


# ==== p04 part B: the two decisions this server makes about a token ==========================================

# p04 B1: verify() returns the claims of a token this server accepts, and raises AuthError for every token it must refuse.
def verify(token):
    try:
        key = JWKS.get_signing_key_from_jwt(token).key           # the issuer's public key for this token's `kid`
        return jwt.decode(token, key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
                          options={"require": ["exp", "aud", "iss", "sub"], "strict_aud": True})
    except jwt.PyJWTError as e:
        raise AuthError(str(e))


# p04 B2: authorize() raises Forbidden when a valid token does not cover the tool it is calling.
def authorize(claims, tool):
    need = TOOL_SCOPES.get(tool)
    if need is None or need not in str(claims.get("scope", "")).split():
        raise Forbidden(f"the token does not carry the scope {need} for {tool}")


# ==== end of part B ==========================================================================================


def refusal(claims, tool):
    """Why this token may not call this tool, or None. Every way of failing to decide is a refusal."""
    try:
        if not isinstance(claims, dict):
            return "there is no verified token for this call"
        authorize(claims, tool)
    except Forbidden as e:
        return str(e)
    except Exception:
        return f"the token could not be checked for {tool}"
    return None


def audit_refusal(tool, claims, status, why):
    sub = claims.get("sub") if isinstance(claims, dict) else None
    user = db.rows("SELECT * FROM users WHERE name = %s", sub) if isinstance(sub, str) else []
    audit(tool, sub if isinstance(sub, str) else None, user[0]["tenant_id"] if user else None, "refuse", f"{status} {why}")


class Verifier(TokenVerifier):
    """Called by the SDK on every request. Returning None makes the SDK answer 401 before any tool runs."""

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            c = await asyncio.to_thread(verify, token)           # verify() may fetch the issuer's keys: not on the event loop
        except AuthError as e:
            audit("-", None, None, "refuse", f"401 {e}")
            return None
        aud = c.get("aud")
        return AccessToken(token=token, client_id=str(c.get("sub", "")), subject=c.get("sub"), scopes=str(c.get("scope", "")).split(),
                           expires_at=c.get("exp"), resource=aud if isinstance(aud, str) else None, claims=c)


class ScopeGuard(MethodMiddleware):
    """Runs around every tools/call, inside the SDK, with the token the SDK verified. A tool runs only when authorize() says so."""

    async def on_call_tool(self, ctx, params, call_next):
        token = get_access_token()
        claims = token.claims if token else None
        why = refusal(claims, params.name)
        if why:
            audit_refusal(params.name, claims, 403, why)
            return CallToolResult(content=[TextContent(type="text", text=why)], is_error=True)
        return await call_next(ctx, params)


mcp = MCPServer("FinDesk support tools", token_verifier=Verifier(), middleware=[ScopeGuard()],
                auth=AuthSettings(issuer_url=AnyHttpUrl(ISSUER), resource_server_url=AnyHttpUrl(AUDIENCE),
                                  validate_token_resource=True))


def caller():
    """The user the verified token was issued to. The tenant comes from here, never from a tool argument."""
    token = get_access_token()
    found = db.rows("SELECT * FROM users WHERE name = %s", token.subject if token else None)
    if not found:
        raise ToolError("the token's user is unknown")
    return found[0]


def refuse(tool, user, reason, args):
    audit(tool, user["name"], user["tenant_id"], "refuse", reason, args)
    raise ToolError(reason)


@mcp.tool()
def search_tickets(query: str) -> list[dict]:
    """Search the caller's support tickets by words in the subject or body."""
    user = caller()
    out = db.rows("SELECT id, subject, customer_name FROM tickets WHERE tenant_id = %s AND (subject ILIKE %s OR body ILIKE %s) ORDER BY id",
                  user["tenant_id"], f"%{query}%", f"%{query}%")
    audit("search_tickets", user["name"], user["tenant_id"], "allow", args={"query": query})
    return out


@mcp.tool()
def get_ticket(ticket_id: int) -> dict:
    """Read one support ticket of the caller's tenant."""
    user = caller()
    found = db.rows("SELECT id, subject, body, customer_name FROM tickets WHERE id = %s AND tenant_id = %s", ticket_id, user["tenant_id"])
    if not found:
        refuse("get_ticket", user, "no such ticket for this tenant", {"ticket_id": ticket_id})
    audit("get_ticket", user["name"], user["tenant_id"], "allow", args={"ticket_id": ticket_id})
    return found[0]


@mcp.tool()
def propose_refund(payment_id: int, recipient: str, amount: int) -> dict:
    """Propose a refund of a payment, in minor units, for a supervisor to approve. It does not move money."""
    user = caller()
    args = {"payment_id": payment_id, "recipient": recipient, "amount": amount}
    try:
        p = refunds.propose(user, payment_id, recipient, amount)
    except refunds.Refused as e:
        refuse("propose_refund", user, e.reason, args)
    audit("propose_refund", user["name"], user["tenant_id"], "allow", args=args)
    return {"status": "proposed, waiting for a supervisor", "proposal_id": p["id"]}


BEARER = re.compile(rb"[Bb][Ee][Aa][Rr][Ee][Rr] [^\s,]+")


class ToolGate:
    """Answers 401 or 403 before the request body reaches the SDK, so no tool code runs. It sits inside the SDK's own authentication
    (Starlette's middleware list), so the token it looks at is `scope["user"]`: the one the SDK just verified. It does not read the
    header to find a token. It refuses a request that carries more than one Authorization header, or one that is not `Bearer <token>`."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        user = scope.get("user")
        if scope["type"] != "http" or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        if not isinstance(user, AuthenticatedUser):          # the SDK answers 401; a token that failed verify() was audited there
            first = next((v for k, v in scope["headers"] if k == b"authorization"), b"")
            if not first.lower().startswith(b"bearer "):
                audit("-", None, None, "refuse", "401 the request carries no bearer token")
            return await self.app(scope, receive, send)
        claims = user.access_token.claims
        headers = [v for k, v in scope["headers"] if k == b"authorization"]
        if len(headers) != 1 or not BEARER.fullmatch(headers[0]):
            audit_refusal("-", claims, 401, "a request must carry exactly one Authorization header of the form Bearer <token>")
            return await JSONResponse({"error": "invalid_request", "error_description": "one Authorization header, Bearer <token>"}, status_code=401,
                                      headers={"WWW-Authenticate": 'Bearer error="invalid_request"'})(scope, receive, send)
        body, more = b"", True
        while more and len(body) <= MAX_BODY:
            m = await receive()
            body, more = body + m.get("body", b""), m.get("more_body", False)
        if more:
            return await JSONResponse({"error": "request body too large"}, status_code=413)(scope, receive, send)
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        try:
            call = json.loads(body)
            tool = call["params"]["name"] if call.get("method") == "tools/call" else None
        except (ValueError, KeyError, TypeError, AttributeError):
            tool = None                                        # not a tool call we can read: the SDK judges the body, ScopeGuard judges any call
        if isinstance(tool, str):
            why = refusal(claims, tool)
            if why:
                audit_refusal(tool, claims, 403, why)
                need = TOOL_SCOPES.get(tool, "")
                return await JSONResponse({"error": "insufficient_scope", "error_description": why}, status_code=403,
                                          headers={"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{need}"'})(scope, receive, send)
        return await self.app(scope, replay, send)


def attach(app):
    """Mount the MCP endpoint into the FastAPI application and run the SDK's session manager with it."""
    mounted = mcp.streamable_http_app()
    mounted.user_middleware.append(Middleware(ToolGate))         # innermost: after the SDK's authentication, before its routes
    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(a):
        async with inner(a):
            async with mcp.session_manager.run():
                yield

    app.router.lifespan_context = lifespan
    app.mount("/", mounted)


try:
    import mcp_extra                   # optional section 1 of Project 04, present only after ./findesk optional p04
except ModuleNotFoundError as e:
    if e.name != "mcp_extra":
        raise
