"""Ask the lab's OAuth issuer for an access token, the way any client does. Used by the assistant host, the checker and the tests.

The request is the standard one: POST to the issuer's token endpoint with the client_credentials grant and the `resource` parameter
(RFC 8707) that names the server the token is for. The page shows the same request with curl. The issuer builds the `iss` claim from the
Host header of the request, so a client inside the Compose network sends the name a client on your machine uses: localhost:8120."""
import os

import httpx

IDP_URL = os.environ.get("IDP_URL", "http://idp:8080")      # the issuer as the containers reach it
ISSUER = "http://localhost:8120/lab"                         # the issuer's name: it appears in every token as `iss`
HOST = "localhost:8120"


def mint(aud, scope, user, **extra):
    """A token for `user` with the scopes in `scope`, issued for the resource `aud`. `extra` adds form fields (the checker asks for an expired token)."""
    form = {"grant_type": "client_credentials", "client_id": user, "client_secret": "lab", "scope": scope or "openid"}      # the issuer needs a scope value to fill the claim; "openid" opens no tool
    if aud is not None:
        form["resource"] = aud
    form.update(extra)
    r = httpx.post(f"{IDP_URL}/lab/token", data=form, headers={"Host": HOST}, timeout=15)
    r.raise_for_status()
    return r.json()["access_token"]
