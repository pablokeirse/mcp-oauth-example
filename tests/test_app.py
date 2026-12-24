"""The whole flow over HTTP, plus the ways someone could try to break it."""

import asyncio
import base64
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest
from mcp.server.auth.provider import TokenError
from starlette.testclient import TestClient

from mcp_oauth_example import oauth
from mcp_oauth_example.db import Database
from mcp_oauth_example.server import READ, WRITE, create_app

BASE = "http://127.0.0.1:8000"
CALLBACK = "http://localhost:9999/callback"
PASSWORDS = {"ana": "ana-test-password", "ben": "ben-test-password"}


class Harness:
    """Plays the MCP client and the user's browser."""

    def __init__(self, http: TestClient, db: Database) -> None:
        self.http = http
        self.db = db
        self.verifier = secrets.token_urlsafe(48)

    def register(self, **extra):
        body = {
            "client_name": "Test app",
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "none",
            **extra,
        }
        return self.http.post("/register", json=body)

    def authorize(self, client_id: str, scope: str = f"{READ} {WRITE}", **extra):
        digest = hashlib.sha256(self.verifier.encode()).digest()
        params = {
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": CALLBACK,
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
            "code_challenge_method": "S256",
            "state": "xyz",
            "scope": scope,
            "resource": f"{BASE}/mcp",
            **extra,
        }
        return self.http.get("/authorize", params=params)

    def start_login(self, client_id: str, **kwargs) -> str:
        return query(self.authorize(client_id, **kwargs))["request"]

    def submit(self, login_id: str, user="ana", password=None, action="approve"):
        password = PASSWORDS[user] if password is None else password
        data = {"request": login_id, "username": user, "password": password, "action": action}
        return self.http.post("/login", data=data)

    def get_code(self, client_id: str, user="ana", **kwargs) -> str:
        return query(self.submit(self.start_login(client_id, **kwargs), user))["code"]

    def swap_code(self, client_id: str, code: str, verifier: str | None = None):
        data = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": CALLBACK,
            "code_verifier": verifier or self.verifier,
        }
        return self.http.post("/token", data=data)

    def refresh(self, client_id: str, token: str):
        data = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token}
        return self.http.post("/token", data=data)

    def connect(self, user="ana", **kwargs) -> tuple[str, dict]:
        client_id = self.register().json()["client_id"]
        reply = self.swap_code(client_id, self.get_code(client_id, user, **kwargs))
        assert reply.status_code == 200, reply.text
        return client_id, reply.json()

    def rpc(self, token: str | None, method: str, params: dict, session: str | None = None):
        headers = {"Accept": "application/json, text/event-stream"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if session:
            headers["Mcp-Session-Id"] = session
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        return self.http.post("/mcp", json=body, headers=headers)

    def initialize(self, token: str | None):
        info = {"name": "test", "version": "1"}
        params = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": info}
        return self.rpc(token, "initialize", params)

    def call(self, token: str, tool: str, **arguments) -> dict:
        session = self.initialize(token).headers["mcp-session-id"]
        params = {"name": tool, "arguments": arguments}
        reply = self.rpc(token, "tools/call", params, session)
        data = re.search(r"^data: (\{.*)$", reply.text, re.M)
        return json.loads(data[1])["result"]


def query(reply) -> dict[str, str]:
    """The query parameters of the URL a reply redirects to."""
    assert reply.status_code in (302, 303), reply.text
    return {k: v[0] for k, v in parse_qs(urlsplit(reply.headers["location"]).query).items()}


@pytest.fixture
def app(tmp_path):
    db = Database(tmp_path / "test.db")
    for name, password in PASSWORDS.items():
        db.add_user(name, password)
    with TestClient(create_app(db, BASE), base_url=BASE, follow_redirects=False) as http:
        yield Harness(http, db)


# --- Finding the login ---


def test_no_token_tells_the_client_where_to_log_in(app):
    reply = app.initialize(None)
    assert reply.status_code == 401
    url = re.search(r'resource_metadata="([^"]+)"', reply.headers["www-authenticate"])[1]
    metadata = app.http.get(url).json()
    assert metadata["resource"] == f"{BASE}/mcp"
    server = app.http.get("/.well-known/oauth-authorization-server").json()
    assert server["code_challenge_methods_supported"] == ["S256"]


# --- Tools ---


def test_log_list_and_summary(app):
    token = app.connect()[1]["access_token"]
    app.call(token, "log_practice", topic="Python", minutes=30, notes="hash maps")
    app.call(token, "log_practice", topic="python", minutes=15)
    listed = app.call(token, "list_practice", topic="PYTHON")["structuredContent"]["result"]
    assert [s["minutes"] for s in listed] == [15, 30]
    totals = app.call(token, "practice_summary")["structuredContent"]["result"]
    assert [(t["minutes"], t["sessions"]) for t in totals] == [(45, 2)]


def test_summary_leaves_out_older_days(app):
    token = app.connect()[1]["access_token"]
    app.call(token, "log_practice", topic="Old", minutes=30, day="2020-01-01")
    assert app.call(token, "practice_summary")["structuredContent"]["result"] == []


def test_users_only_see_their_own_data(app):
    ana = app.connect("ana")[1]["access_token"]
    ben = app.connect("ben")[1]["access_token"]
    app.call(ana, "log_practice", topic="Secret", minutes=30)
    assert app.call(ben, "list_practice")["structuredContent"]["result"] == []
    assert app.call(ben, "practice_summary")["structuredContent"]["result"] == []


def test_read_only_token_cannot_write(app):
    token = app.connect(scope=READ)[1]["access_token"]
    result = app.call(token, "log_practice", topic="Python", minutes=30)
    assert result["isError"] and WRITE in result["content"][0]["text"]
    assert app.call(token, "list_practice")["structuredContent"]["result"] == []


@pytest.mark.parametrize("bad", [{"minutes": 0}, {"topic": ""}, {"day": "2999-01-01"}])
def test_bad_input_is_refused(app, bad):
    token = app.connect()[1]["access_token"]
    result = app.call(token, "log_practice", **{"topic": "Python", "minutes": 30, **bad})
    assert result["isError"]
    assert app.call(token, "list_practice")["structuredContent"]["result"] == []


# --- Registering and logging in ---


@pytest.mark.parametrize("uri", ["javascript:alert(1)", "http://evil.example/cb"])
def test_unsafe_redirect_uri_is_refused(app, uri):
    assert app.register(redirect_uris=[uri]).status_code == 400


def test_unregistered_redirect_uri_is_never_followed(app):
    client_id = app.register().json()["client_id"]
    reply = app.authorize(client_id, redirect_uri="https://evil.example/cb")
    assert reply.status_code == 400


def test_token_for_another_server_is_refused(app):
    client_id = app.register().json()["client_id"]
    reply = app.authorize(client_id, resource="https://other.example/mcp")
    assert query(reply)["error"] == "invalid_target"


def test_login_page_escapes_the_client_name(app):
    client_id = app.register(client_name="<script>x</script>").json()["client_id"]
    page = app.http.get("/login", params={"request": app.start_login(client_id)})
    assert "<script>" not in page.text and "&lt;script&gt;" in page.text
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


def test_client_that_names_no_scopes_gets_the_ones_it_registered(app):
    client_id = app.register(scope=READ).json()["client_id"]
    login_id = app.start_login(client_id, scope="")
    page = app.http.get("/login", params={"request": login_id})
    assert "Read your practice log" in page.text
    code = query(app.submit(login_id))["code"]
    assert app.swap_code(client_id, code).json()["scope"] == READ


def test_deny_sends_the_user_back_without_a_code(app):
    client_id = app.register().json()["client_id"]
    reply = app.submit(app.start_login(client_id), action="deny")
    assert query(reply) == {"error": "access_denied", "state": "xyz"}


@pytest.mark.parametrize("user", ["ana", "nobody"])
def test_wrong_password_and_unknown_user_look_the_same(app, user):
    login_id = app.start_login(app.register().json()["client_id"])
    reply = app.submit(login_id, user, "wrong")
    assert reply.status_code == 401 and "Wrong username or password." in reply.text


def test_login_locks_after_five_wrong_passwords(app):
    login_id = app.start_login(app.register().json()["client_id"])
    for _ in range(oauth.MAX_LOGIN_ATTEMPTS):
        app.submit(login_id, password="wrong")
    assert app.submit(login_id).status_code == 400


def test_login_works_once(app):
    login_id = app.start_login(app.register().json()["client_id"])
    assert app.submit(login_id).status_code == 303
    assert app.submit(login_id).status_code == 400


# --- Codes and tokens ---


def test_code_works_once(app):
    client_id = app.register().json()["client_id"]
    code = app.get_code(client_id)
    assert app.swap_code(client_id, code).status_code == 200
    assert app.swap_code(client_id, code).json()["error"] == "invalid_grant"


def test_two_requests_racing_for_one_code(app):
    """Both load the code before either swaps it. Only the first may get tokens."""
    client_id = app.register().json()["client_id"]
    code = app.get_code(client_id)
    provider = oauth.OAuthProvider(app.db, BASE, f"{BASE}/mcp")

    async def race():
        client = await provider.get_client(client_id)
        first = await provider.load_authorization_code(client, code)
        second = await provider.load_authorization_code(client, code)
        await provider.exchange_authorization_code(client, first)
        with pytest.raises(TokenError):
            await provider.exchange_authorization_code(client, second)

    asyncio.run(race())


def test_stolen_code_is_useless_without_the_verifier(app):
    client_id = app.register().json()["client_id"]
    reply = app.swap_code(client_id, app.get_code(client_id), verifier="x" * 43)
    assert reply.json()["error"] == "invalid_grant"


def test_code_belongs_to_one_client(app):
    code = app.get_code(app.register().json()["client_id"])
    other = app.register().json()["client_id"]
    assert app.swap_code(other, code).json()["error"] == "invalid_grant"


def test_refresh_replaces_both_tokens(app):
    client_id, old = app.connect()
    new = app.refresh(client_id, old["refresh_token"]).json()
    assert app.initialize(old["access_token"]).status_code == 401
    assert app.initialize(new["access_token"]).status_code == 200


def test_reusing_a_refresh_token_revokes_the_whole_login(app):
    client_id, old = app.connect()
    new = app.refresh(client_id, old["refresh_token"]).json()
    assert app.refresh(client_id, old["refresh_token"]).json()["error"] == "invalid_grant"
    assert app.initialize(new["access_token"]).status_code == 401
    assert app.refresh(client_id, new["refresh_token"]).json()["error"] == "invalid_grant"


def test_revoking_one_token_ends_the_login(app):
    client_id, tokens = app.connect()
    app.http.post("/revoke", data={"client_id": client_id, "token": tokens["access_token"]})
    assert app.initialize(tokens["access_token"]).status_code == 401
    assert app.refresh(client_id, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_expired_access_token_is_refused(app, monkeypatch):
    token = app.connect()[1]["access_token"]
    later = oauth.now() + oauth.ACCESS_TTL + 1
    monkeypatch.setattr(oauth, "now", lambda: later)
    assert app.initialize(token).status_code == 401


def test_nothing_secret_is_stored_as_plain_text(app):
    _, tokens = app.connect()
    stored = app.db.path.read_bytes()
    for secret in (tokens["access_token"], tokens["refresh_token"], PASSWORDS["ana"]):
        assert secret.encode() not in stored


def test_other_host_names_are_refused(app):
    token = app.connect()[1]["access_token"]
    app.http.headers["host"] = "evil.example"
    assert app.initialize(token).status_code == 421
