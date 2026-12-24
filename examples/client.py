"""Connect like a real MCP client would: log in through the browser, then call the tools."""

import asyncio
import sys

import httpx2
from mcp import Client
from mcp.client.oauth import BrowserAuth
from mcp.client.streamable_http import streamable_http_client


async def main(url: str) -> None:
    async with httpx2.AsyncClient(auth=BrowserAuth("Example client"), timeout=300) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            tools = await client.list_tools()
            print("Tools:", ", ".join(tool.name for tool in tools.tools))
            await client.call_tool("log_practice", {"topic": "Python", "minutes": 45})
            summary = await client.call_tool("practice_summary", {"days": 7})
            print("Summary:", summary.structured_content)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/mcp"))
