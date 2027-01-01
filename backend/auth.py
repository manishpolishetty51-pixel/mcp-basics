"""Owner-approved sign-in for the HTTP transport, using a 4-digit code.

Each sign-in attempt gets its own code, printed only in the server's terminal. The owner passes it
to the person they want to let in. A code works once, only for the attempt that created it, and
expires after 15 minutes. Everything is held in memory, so restarting the server signs everyone out.
"""

import html
import logging
import os
import secrets
import time

from mcp.server.auth.provider import AccessToken, AuthorizationCode, construct_redirect_uri
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse
from urllib.parse import urlparse

logger = logging.getLogger("auth")

SCOPE = "restaurant"
CODE_TTL = 15 * 60  # how long a 4-digit code stays valid
SESSION_TTL = int(os.getenv("MCP_SESSION_HOURS", "24")) * 3600
MAX_TRIES_PER_CODE = 3
MAX_TRIES_TOTAL = 10  # wrong guesses across all codes before sign-in locks until restart
MAX_PENDING = 20
MAX_CLIENTS = 100

# The address people use to reach the server. Must be https unless it is localhost.
PUBLIC_URL = os.getenv("MCP_PUBLIC_URL", "http://127.0.0.1:8080").rstrip("/")


class OwnerCodeProvider:
    def __init__(self):
        self.clients = {}
        self.pending = {}  # request id -> sign-in attempt waiting for its code
        self.auth_codes = {}
        self.tokens = {}
        self.failures = 0

    async def get_client(self, client_id):
        return self.clients.get(client_id)

    async def register_client(self, client_info):
        if len(self.clients) >= MAX_CLIENTS:
            self.clients.pop(next(iter(self.clients)))
        self.clients[client_info.client_id] = client_info

    async def authorize(self, client, params):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v["expires_at"] > now}
        if len(self.pending) >= MAX_PENDING:
            self.pending.pop(next(iter(self.pending)))
        request_id = secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(10_000):04d}"
        self.pending[request_id] = {
            "code": code,
            "expires_at": now + CODE_TTL,
            "tries": 0,
            "client_id": client.client_id,
            "params": params,
        }
        # %r keeps a hostile client name from faking extra lines in the terminal.
        logger.warning(
            "SIGN-IN REQUEST from %r. Code: %s (valid 15 minutes). Share it only if you expect this person.",
            (client.client_name or "unknown")[:60],
            code,
        )
        return f"{PUBLIC_URL}/login?request_id={request_id}"

    def check_code(self, request_id, code):
        """Return (redirect_url, None) on success, otherwise (None, error message)."""
        if self.failures >= MAX_TRIES_TOTAL:
            return None, "Sign-in is locked. Ask the owner to restart the server."
        attempt = self.pending.get(request_id)
        if attempt is None or attempt["expires_at"] <= time.time():
            self.pending.pop(request_id, None)
            return None, "This request has expired. Connect again to get a new code."
        if not secrets.compare_digest(code.encode(), attempt["code"].encode()):
            attempt["tries"] += 1
            self.failures += 1
            logger.warning("Wrong sign-in code entered (%d of %d before lockout).", self.failures, MAX_TRIES_TOTAL)
            if attempt["tries"] >= MAX_TRIES_PER_CODE:
                del self.pending[request_id]
                return None, "Too many wrong codes. Connect again to get a new one."
            return None, "Wrong code."

        del self.pending[request_id]
        params = attempt["params"]
        value = secrets.token_urlsafe(32)
        self.auth_codes[value] = AuthorizationCode(
            code=value,
            scopes=[SCOPE],
            expires_at=time.time() + 60,
            client_id=attempt["client_id"],
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
        )
        return construct_redirect_uri(str(params.redirect_uri), code=value, state=params.state), None

    async def load_authorization_code(self, client, authorization_code):
        return self.auth_codes.get(authorization_code)

    async def exchange_authorization_code(self, client, authorization_code):
        from mcp.server.auth.provider import TokenError
        from mcp.shared.auth import OAuthToken

        if self.auth_codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "authorization code already used")
        token = secrets.token_urlsafe(32)
        self.tokens[token] = AccessToken(
            token=token,
            client_id=client.client_id,
            scopes=[SCOPE],
            expires_at=int(time.time()) + SESSION_TTL,
            resource=f"{PUBLIC_URL}/mcp",
        )
        return OAuthToken(access_token=token, token_type="Bearer", expires_in=SESSION_TTL, scope=SCOPE)

    # No refresh tokens: when a session ends, the person needs a new code.
    async def load_refresh_token(self, client, refresh_token):
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        raise NotImplementedError

    async def load_access_token(self, token):
        access = self.tokens.get(token)
        if access and access.expires_at <= time.time():
            del self.tokens[token]
            return None
        return access

    async def revoke_token(self, token):
        self.tokens.pop(token.token, None)


def auth_settings() -> AuthSettings:
    return AuthSettings(
        issuer_url=PUBLIC_URL,
        resource_server_url=f"{PUBLIC_URL}/mcp",
        required_scopes=[SCOPE],
        validate_token_resource=True,
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
        ),
        revocation_options=RevocationOptions(enabled=True),
    )


def transport_security() -> TransportSecuritySettings:
    """Accept localhost and the public address, also when a proxy sits in front."""
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", urlparse(PUBLIC_URL).netloc],
        allowed_origins=["http://127.0.0.1:*", "http://localhost:*", PUBLIC_URL],
    )


def _page(request_id: str, message: str = "", status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f"""<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in</title>
<h1>Restaurant MCP</h1>
<p>Ask the owner for your 4-digit code.</p>
<p role="alert">{html.escape(message)}</p>
<form method="post">
  <input type="hidden" name="request_id" value="{html.escape(request_id)}">
  <input name="code" inputmode="numeric" pattern="[0-9]{{4}}" maxlength="4" required autofocus
         autocomplete="off" aria-label="4-digit code">
  <button>Connect</button>
</form>""",
        status_code=status,
        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"},
    )


def add_login_route(mcp, provider: OwnerCodeProvider) -> None:
    @mcp.custom_route("/login", methods=["GET", "POST"])
    async def login(request: Request):
        if request.method == "GET":
            return _page(request.query_params.get("request_id", ""))
        form = await request.form()
        request_id = str(form.get("request_id", ""))
        redirect, error = provider.check_code(request_id, str(form.get("code", "")))
        if error:
            return _page(request_id, error, 403)
        return RedirectResponse(redirect, status_code=302, headers={"Cache-Control": "no-store"})
