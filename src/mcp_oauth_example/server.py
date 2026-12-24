"""The MCP server: three tools, each limited to the logged-in user's own data."""

from datetime import UTC, date, datetime, timedelta
from typing import Annotated
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.applications import Starlette

from .db import Database
from .login import LoginPage
from .oauth import OAuthProvider

READ = "practice:read"
WRITE = "practice:write"


class Session(BaseModel):
    id: int
    day: date
    topic: str
    minutes: int
    notes: str


class TopicTotal(BaseModel):
    topic: str
    minutes: int
    sessions: int


def today() -> date:
    return datetime.now(UTC).date()


def current_user(scope: str) -> int:
    """Return the logged-in user's id, if their token has this scope.

    The id only ever comes from the token. It is never a tool argument, because the model fills
    those in and could be talked into asking for someone else's data.
    """
    token = get_access_token()
    if token is None or token.subject is None:
        raise ToolError("Not logged in")
    if scope not in token.scopes:
        raise ToolError(f"This connection doesn't have the {scope} permission")
    return int(token.subject)


def create_server(db: Database, base_url: str) -> MCPServer:
    resource_url = f"{base_url}/mcp"
    provider = OAuthProvider(db, base_url, resource_url)
    server = MCPServer(
        "Practice Log",
        instructions="Log and review the user's practice sessions.",
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=base_url,
            resource_server_url=resource_url,
            validate_token_resource=True,
            required_scopes=[READ],
            scopes_supported=[READ, WRITE],
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=[READ, WRITE], default_scopes=[READ, WRITE]
            ),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    server.custom_route("/login", methods=["GET", "POST"])(LoginPage(provider).handle)

    @server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
    def log_practice(
        topic: Annotated[str, Field(min_length=1, max_length=80)],
        minutes: Annotated[int, Field(ge=1, le=1440)], # between 1 minute and 24 hours (1440 minutes)
        notes: Annotated[str, Field(max_length=2000)] = "",
        day: Annotated[date | None, Field(description="YYYY-MM-DD, default today")] = None,
    ) -> Session:
        """Save one practice session."""
        user_id = current_user(WRITE)
        day = day or today()
        # One day of slack: the user's date can be ahead of UTC.
        if day > today() + timedelta(days=1):
            raise ToolError("The day can't be in the future")
        new_id = db.add_practice(user_id, day.isoformat(), topic, minutes, notes)
        return Session(id=new_id, day=day, topic=topic, minutes=minutes, notes=notes)

    @server.tool(annotations=ToolAnnotations(read_only_hint=True))
    def list_practice(
        topic: Annotated[str | None, Field(description="Only this topic")] = None,
        limit: Annotated[int, Field(ge=1, le=100)] = 20,
    ) -> list[Session]:
        """List practice sessions, newest first."""
        return [Session(**row) for row in db.list_practice(current_user(READ), topic, limit)]

    @server.tool(annotations=ToolAnnotations(read_only_hint=True))
    def practice_summary(
        days: Annotated[int, Field(ge=1, le=365, description="Days back, including today")] = 7,
    ) -> list[TopicTotal]:
        """Total minutes and sessions per topic, most practised first."""
        since = today() - timedelta(days=days - 1)
        rows = db.practice_totals(current_user(READ), since.isoformat())
        return [TopicTotal(**row) for row in rows]

    return server


def create_app(db: Database, base_url: str) -> Starlette:
    """Build the web app. base_url is the public address, without a path."""
    base_url = base_url.rstrip("/")
    host = urlsplit(base_url).netloc
    return create_server(db, base_url).streamable_http_app(
        # Refuse requests for any other host name (DNS rebinding).
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=[host], allowed_origins=[base_url]
        ),
    )
