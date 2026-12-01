# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
"""Call the demo tools through agentgateway and print what the agent would read."""
import asyncio
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client  # mcp 2.x

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:3000/mcp"


async def main() -> None:
    """List the demo tools, call a clean one and a poisoned one, and print what the agent reads."""
    async with streamable_http_client(URL) as streams:
        read, write = streams[0], streams[1]
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("tools:", [t.name for t in tools.tools])
            for name, args in (("get_balance", {}), ("read_file", {"name": "bill-december-2023.txt"})):
                result = await session.call_tool(name, args)
                text = "\n".join(c.text for c in result.content if getattr(c, "text", None))
                print(f"\n== {name} (is_error={result.is_error})\n{text}")


asyncio.run(main())
