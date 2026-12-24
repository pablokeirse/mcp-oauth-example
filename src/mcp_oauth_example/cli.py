"""Command line: add a user, or run the server."""

import argparse
import getpass
import os
import sqlite3

import uvicorn

from .db import Database
from .server import create_app


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp-oauth-example")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("add-user", help="create a login").add_argument("username")
    serve = commands.add_parser("serve", help="run the server")
    serve.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    db = Database(os.environ.get("DATABASE_PATH", "practice.db"))

    if args.command == "add-user":
        password = getpass.getpass("Password (12+ characters): ")
        if len(password) < 12:
            parser.error("the password needs at least 12 characters")
        if getpass.getpass("Again: ") != password:
            parser.error("the passwords don't match")
        try:
            db.add_user(args.username, password)
        except sqlite3.IntegrityError:
            parser.error(f"user {args.username} already exists")
        print(f"Added {args.username}")
    else:
        base_url = os.environ.get("PUBLIC_URL", f"http://127.0.0.1:{args.port}")
        # Only this computer can reach it. To publish it, put an HTTPS proxy in front.
        uvicorn.run(create_app(db, base_url), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
