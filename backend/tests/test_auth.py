"""The 4-digit sign-in flow over HTTP, driven the way an MCP client drives it."""

import base64
import hashlib
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import auth  # noqa: E402
import mcp_server  # noqa: E402

REDIRECT = "http://localhost:9999/callback"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
}


@pytest.fixture(scope="module")
def http():
    app = mcp_server.mcp.streamable_http_app(transport_security=auth.transport_security())
    with TestClient(app, base_url=auth.PUBLIC_URL, follow_redirects=False) as client:
        yield client


@pytest.fixture(autouse=True)
def clean():
    mcp_server.provider.__init__()


def register(http):
    res = http.post("/register", json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
    assert res.status_code == 201, res.text
    return res.json()["client_id"]


def start(http, client_id):
    """Begin a sign-in; return its request id and the code the owner would see."""
    res = http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "state": "xyz",
        },
    )
    assert res.status_code == 302, res.text
    request_id = parse_qs(urlparse(res.headers["location"]).query)["request_id"][0]
    return request_id, mcp_server.provider.pending[request_id]["code"]


def submit(http, request_id, code):
    return http.post("/login", data={"request_id": request_id, "code": code})


def wrong(code):
    return f"{(int(code) + 1) % 10_000:04d}"


def call_mcp(http, token=None):
    headers = {"Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return http.post("/mcp", json=INIT, headers=headers).status_code


def sign_in(http):
    client_id = register(http)
    request_id, code = start(http, client_id)
    res = submit(http, request_id, code)
    assert res.status_code == 302, res.text
    auth_code = parse_qs(urlparse(res.headers["location"]).query)["code"][0]
    res = http.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": auth_code,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_no_token_is_refused(http):
    assert call_mcp(http) == 401
    assert call_mcp(http, "made-up") == 401


def test_right_code_gives_access_without_refresh_token(http):
    token = sign_in(http)
    assert not token.get("refresh_token")
    assert call_mcp(http, token["access_token"]) == 200


def test_code_works_once(http):
    request_id, code = start(http, register(http))
    assert submit(http, request_id, code).status_code == 302
    assert submit(http, request_id, code).status_code == 403


def test_code_only_works_for_its_own_request(http):
    client_id = register(http)
    _, first = start(http, client_id)
    other_id, other = start(http, client_id)
    while other == first:
        other_id, other = start(http, client_id)
    assert submit(http, other_id, first).status_code == 403


def test_code_expires_after_15_minutes(http, monkeypatch):
    request_id, code = start(http, register(http))
    now = auth.time.time()
    monkeypatch.setattr(auth.time, "time", lambda: now + 15 * 60 + 1)
    assert submit(http, request_id, code).status_code == 403


def test_session_expires(http, monkeypatch):
    token = sign_in(http)["access_token"]
    now = auth.time.time()
    monkeypatch.setattr(auth.time, "time", lambda: now + auth.SESSION_TTL + 1)
    assert call_mcp(http, token) == 401


def test_three_wrong_codes_cancel_the_request(http):
    request_id, code = start(http, register(http))
    for _ in range(3):
        assert submit(http, request_id, wrong(code)).status_code == 403
    assert submit(http, request_id, code).status_code == 403


def test_ten_wrong_codes_lock_sign_in(http):
    client_id = register(http)
    for _ in range(auth.MAX_TRIES_TOTAL):
        request_id, code = start(http, client_id)
        submit(http, request_id, wrong(code))
    request_id, code = start(http, client_id)
    assert "locked" in submit(http, request_id, code).text
