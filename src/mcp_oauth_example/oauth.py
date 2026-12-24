"""The authorization server: issues, rotates and revokes tokens.

The MCP SDK handles the HTTP endpoints, checks redirect URIs and verifies PKCE. This class
decides what is stored and which tokens are given out.
"""

import json
import secrets
import time

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .db import Database, hash_token

LOGIN_TTL = 10 * 60
CODE_TTL = 60
ACCESS_TTL = 60 * 60
REFRESH_TTL = 30 * 24 * 60 * 60
MAX_LOGIN_ATTEMPTS = 5


def now() -> int:
    return int(time.time())


class OAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, db: Database, base_url: str, resource_url: str) -> None:
        self.db = db
        self.base_url = base_url
        self.resource_url = resource_url

    # --- Step 1: the client registers itself ---

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        for uri in client_info.redirect_uris or []:
            local = uri.scheme == "http" and uri.host in ("localhost", "127.0.0.1", "[::1]")
            if uri.scheme != "https" and not local:
                raise RegistrationError(
                    "invalid_redirect_uri", "Redirect URIs must use https, or http on localhost"
                )
        with self.db.connect() as con:
            con.execute(
                "INSERT INTO clients (client_id, info) VALUES (?, ?)",
                (client_info.client_id, client_info.model_dump_json()),
            )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self.db.connect() as con:
            row = con.execute(
                "SELECT info FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        return OAuthClientInformationFull.model_validate_json(row["info"]) if row else None

    # --- Step 2: the user logs in and approves ---

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        """Remember what the client asked for and send the user to our login page."""
        if params.resource and params.resource.rstrip("/") != self.resource_url:
            raise AuthorizeError("invalid_target", "This server only issues tokens for itself")
        if not params.scopes:
            # The client didn't say what it wants, so use what it registered for.
            params.scopes = (client.scope or "").split()
        login_id = secrets.token_urlsafe(32)
        with self.db.connect() as con:
            con.execute("DELETE FROM pending_logins WHERE expires_at < ?", (now(),))
            con.execute(
                "INSERT INTO pending_logins (id_hash, client_id, params, expires_at)"
                " VALUES (?, ?, ?, ?)",
                (
                    hash_token(login_id),
                    client.client_id,
                    params.model_dump_json(),
                    now() + LOGIN_TTL,
                ),
            )
        return f"{self.base_url}/login?request={login_id}"

    def get_pending_login(self, login_id: str) -> tuple[str, AuthorizationParams] | None:
        """Return (client_id, params), or None if the login is unknown, expired or locked."""
        with self.db.connect() as con:
            row = con.execute(
                "SELECT client_id, params FROM pending_logins"
                " WHERE id_hash = ? AND expires_at >= ? AND attempts < ?",
                (hash_token(login_id), now(), MAX_LOGIN_ATTEMPTS),
            ).fetchone()
        if row is None:
            return None
        return row["client_id"], AuthorizationParams.model_validate_json(row["params"])

    def claim_login_attempt(self, login_id: str) -> bool:
        """Count one password attempt. False means there are no attempts left."""
        with self.db.connect() as con:
            cur = con.execute(
                "UPDATE pending_logins SET attempts = attempts + 1"
                " WHERE id_hash = ? AND expires_at >= ? AND attempts < ?",
                (hash_token(login_id), now(), MAX_LOGIN_ATTEMPTS),
            )
            return cur.rowcount == 1

    def finish_login(self, login_id: str, user_id: int | None) -> str | None:
        """End a login and return the URL that sends the user back to the client.

        A user_id means approved. None means the user pressed Deny.
        """
        with self.db.connect() as con:
            # Deleting and reading in one statement: only one request can finish a login.
            row = con.execute(
                "DELETE FROM pending_logins WHERE id_hash = ? AND expires_at >= ? RETURNING *",
                (hash_token(login_id), now()),
            ).fetchone()
            if row is None:
                return None
            params = AuthorizationParams.model_validate_json(row["params"])
            if user_id is None:
                return construct_redirect_uri(
                    str(params.redirect_uri), error="access_denied", state=params.state
                )
            code = secrets.token_urlsafe(32)
            con.execute("DELETE FROM auth_codes WHERE expires_at < ?", (now(),))
            con.execute(
                "INSERT INTO auth_codes (code_hash, client_id, user_id, params, expires_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (hash_token(code), row["client_id"], user_id, row["params"], now() + CODE_TTL),
            )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    # --- Step 3: the client swaps the code for tokens ---

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self.db.connect() as con:
            row = con.execute(
                "SELECT * FROM auth_codes WHERE code_hash = ? AND client_id = ?",
                (hash_token(authorization_code), client.client_id),
            ).fetchone()
        if row is None:
            return None
        params = AuthorizationParams.model_validate_json(row["params"])
        return AuthorizationCode(
            code=authorization_code,
            scopes=params.scopes or [],
            expires_at=row["expires_at"],
            client_id=row["client_id"],
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=self.resource_url,
            subject=str(row["user_id"]),
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self.db.connect() as con:
            # A code works once. If two requests race, only one of them deletes the row.
            cur = con.execute(
                "DELETE FROM auth_codes WHERE code_hash = ?", (hash_token(authorization_code.code),)
            )
            if cur.rowcount == 1:
                return self._issue_tokens(
                    con,
                    family_id=secrets.token_hex(16),
                    client_id=client.client_id,
                    user_id=int(authorization_code.subject),
                    scopes=authorization_code.scopes,
                    refresh_scopes=authorization_code.scopes,
                )
        raise TokenError("invalid_grant", "authorization code was already used")

    # --- Step 4: the client uses and refreshes its tokens ---

    async def load_access_token(self, token: str) -> AccessToken | None:
        row = self._load_token(token, "access")
        if row is None or row["expires_at"] < now():
            return None
        return AccessToken(
            token=token,
            client_id=row["client_id"],
            scopes=json.loads(row["scopes"]),
            expires_at=row["expires_at"],
            resource=self.resource_url,
            subject=str(row["user_id"]),
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        # An already used token is returned on purpose: exchange_refresh_token must see the reuse.
        row = self._load_token(refresh_token, "refresh")
        if row is None or row["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row["client_id"],
            scopes=json.loads(row["scopes"]),
            expires_at=row["expires_at"],
            resource=self.resource_url,
            subject=str(row["user_id"]),
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        """Swap a refresh token for a new pair. Each refresh token works once.

        If one is used twice, either the client or a thief holds an old copy. We can't tell which,
        so the whole login is revoked and the user has to log in again.
        """
        row = self._load_token(refresh_token.token, "refresh")
        if row is None:
            raise TokenError("invalid_grant", "refresh token does not exist")
        with self.db.connect() as con:
            cur = con.execute(
                "UPDATE tokens SET used = 1 WHERE token_hash = ? AND used = 0", (row["token_hash"],)
            )
            if cur.rowcount == 1:
                con.execute(
                    "DELETE FROM tokens WHERE family_id = ? AND kind = 'access'",
                    (row["family_id"],),
                )
                return self._issue_tokens(
                    con,
                    family_id=row["family_id"],
                    client_id=client.client_id,
                    user_id=row["user_id"],
                    scopes=scopes,
                    refresh_scopes=refresh_token.scopes,
                )
        # Outside the block above, because raising inside it would roll the change back.
        self._revoke_family(row["family_id"])
        raise TokenError("invalid_grant", "refresh token was already used")

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with self.db.connect() as con:
            row = con.execute(
                "SELECT family_id FROM tokens WHERE token_hash = ?", (hash_token(token.token),)
            ).fetchone()
        if row:
            self._revoke_family(row["family_id"])

    # --- Helpers ---

    def _load_token(self, token: str, kind: str):
        with self.db.connect() as con:
            return con.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND kind = ?", (hash_token(token), kind)
            ).fetchone()

    def _revoke_family(self, family_id: str) -> None:
        with self.db.connect() as con:
            con.execute("DELETE FROM tokens WHERE family_id = ?", (family_id,))

    @staticmethod
    def _issue_tokens(
        con,
        *,
        family_id: str,
        client_id: str,
        user_id: int,
        scopes: list[str],
        refresh_scopes: list[str],
    ) -> OAuthToken:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        con.execute("DELETE FROM tokens WHERE expires_at < ?", (now(),))
        for token, kind, granted, ttl in (
            (access, "access", scopes, ACCESS_TTL),
            (refresh, "refresh", refresh_scopes, REFRESH_TTL),
        ):
            con.execute(
                "INSERT INTO tokens"
                " (token_hash, kind, family_id, client_id, user_id, scopes, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    hash_token(token),
                    kind,
                    family_id,
                    client_id,
                    user_id,
                    json.dumps(granted),
                    now() + ttl,
                ),
            )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )
