"""The page where the user logs in and approves the client."""

from html import escape

import anyio.to_thread
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .oauth import OAuthProvider

SCOPE_TEXT = {
    "practice:read": "Read your practice log",
    "practice:write": "Add sessions to your practice log",
}

HEADERS = {
    "Cache-Control": "no-store",
    # No scripts at all, and no other site may show this page in a frame (clickjacking).
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline';"
    " base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
}

PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log in to Practice Log</title>
<style>
  body {{ font: 16px/1.5 system-ui, sans-serif; padding: 0 1rem }}
  body {{ max-width: 24rem; margin: 10vh auto }}
  label {{ display: block; margin-top: 1rem }}
  input {{ width: 100%; box-sizing: border-box; padding: .5rem; font: inherit }}
  button {{ margin-top: 1.5rem; padding: .5rem 1rem; font: inherit }}
  .error {{ color: #b00020 }}
</style>
{body}
</html>"""


def page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(PAGE.format(body=body), status, HEADERS)


def expired() -> HTMLResponse:
    return page("<h1>Login expired</h1><p>Go back to your app and connect again.</p>", 400)


class LoginPage:
    def __init__(self, provider: OAuthProvider) -> None:
        self.provider = provider

    async def handle(self, request: Request) -> Response:
        if request.method == "GET":
            return await self.show(request.query_params.get("request", ""))
        return await self.submit(request)

    async def show(self, login_id: str, error: str = "", status: int = 200) -> Response:
        pending = self.provider.get_pending_login(login_id)
        if pending is None:
            return expired()
        client_id, params = pending
        client = await self.provider.get_client(client_id)
        # The client chose its own name, so also show where the user will really be sent.
        name = escape((client and client.client_name) or "An unnamed app")
        scopes = "".join(f"<li>{escape(SCOPE_TEXT.get(s, s))}</li>" for s in params.scopes or [])
        message = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
        return page(
            f"""<h1>Practice Log</h1>
<p><strong>{name}</strong> wants to:</p>
<ul>{scopes}</ul>
<p>You will be sent to <strong>{escape(params.redirect_uri.host or "")}</strong>.
Only continue if you started this.</p>
{message}
<form method="post" action="/login">
  <input type="hidden" name="request" value="{escape(login_id)}">
  <label>Username <input name="username" autocomplete="username" required autofocus></label>
  <label>Password
    <input name="password" type="password" autocomplete="current-password" required></label>
  <button name="action" value="approve">Log in and allow</button>
  <button name="action" value="deny" formnovalidate>Deny</button>
</form>""",
            status,
        )

    async def submit(self, request: Request) -> Response:
        form = await request.form(max_files=0)
        login_id = str(form.get("request", ""))

        user_id = None
        if form.get("action") == "approve":
            if not self.provider.claim_login_attempt(login_id):
                return expired()
            # Password hashing is slow on purpose, so it must not block the event loop.
            user_id = await anyio.to_thread.run_sync(
                self.provider.db.check_password,
                str(form.get("username", "")),
                str(form.get("password", "")),
            )
            if user_id is None:
                return await self.show(login_id, "Wrong username or password.", 401)

        url = self.provider.finish_login(login_id, user_id)
        return RedirectResponse(url, 303, HEADERS) if url else expired()
