# MCP server with its own OAuth login

A small [MCP](https://modelcontextprotocol.io) server that people log in to. An AI app such as Claude can connect to it, the user approves what the app may do, and every tool only touches that user's data.

The example is a practice log with three tools:

| Tool | What it does | Permission |
|---|---|---|
| `log_practice` | Save a practice session | `practice:write` |
| `list_practice` | List sessions, newest first | `practice:read` |
| `practice_summary` | Total time per topic | `practice:read` |

Built with Python, the official [MCP SDK](https://github.com/modelcontextprotocol/python-sdk) and SQLite. I built it with Claude Code.

## Run it

You need [uv](https://docs.astral.sh/uv/).

```sh
uv run mcp-oauth-example add-user demo
uv run mcp-oauth-example serve
```

In a second terminal, run the example client. It opens your browser to log in, then calls the tools:

```sh
uv run python examples/client.py
```

Or connect Claude Code, then log in through `/mcp`:

```sh
claude mcp add --transport http practice-log http://127.0.0.1:8000/mcp
```

## How the login works

```mermaid
sequenceDiagram
    participant C as MCP client
    participant S as This server
    participant U as User's browser
    C->>S: Call without a token
    S-->>C: 401, and where to find the login details
    C->>S: Register
    C->>U: Open the login page (with a PKCE challenge)
    U->>S: Log in and approve
    S-->>C: One-time code, through the browser
    C->>S: Swap the code for tokens (with the PKCE verifier)
    C->>S: Call tools with the access token
```

The SDK provides the OAuth endpoints and checks PKCE and redirect URIs. This repo adds the storage, the login page, the token rules and the tools.

## Design choices

- **The user id comes from the token, never from a tool argument.** The model fills in the arguments, so it could be tricked into asking for someone else's data.
- **Tokens are stored as hashes.** A leaked database contains no working tokens. Passwords use scrypt.
- **Refresh tokens work once.** If one is used twice, a copy may have been stolen, so the whole login is revoked.
- **Codes and logins are claimed in a single SQL statement.** Two requests at the same moment can't both succeed.
- **The login page shows where you will be sent.** Apps choose their own name, so the name alone proves nothing.

## Code

| File | Contents |
|---|---|
| `src/mcp_oauth_example/server.py` | Tools, permission check and setup |
| `src/mcp_oauth_example/oauth.py` | Issues, rotates and revokes tokens |
| `src/mcp_oauth_example/login.py` | Login and approval page |
| `src/mcp_oauth_example/db.py` | SQLite tables and queries |

```sh
uv run pytest
```

The tests run the full flow over HTTP and try to break it: reused codes, stolen refresh tokens, other users' data and unsafe redirects.

## Before using this for real

This is an example. A production version still needs:

- Rate limiting on `/login` and `/register`. Each login allows five password attempts, but nothing stops someone from starting new logins.
- HTTPS through a proxy, with `PUBLIC_URL` set to the public address.
- Encrypted client secrets. The SDK compares them as plain text, so they are stored that way.
- Clean-up of clients that registered but were never used.
