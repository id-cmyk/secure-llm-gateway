"""Connects the gateway to the MCP tool server."""
import asyncio
import sys
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from app import config

def run_async(coro):
    """Run async code from our normal (sync) endpoints.

    On Windows, uvicorn --reload can switch to an event loop that cannot start
    subprocesses, so we create the right kind of loop ourselves.
    """
    if sys.platform == "win32":
        loop = asyncio.ProactorEventLoop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()
    return asyncio.run(coro)

class McpToolbox:
    """Starts the tool server, lets us list and call its tools, then shuts it down."""
    async def __aenter__(self):
        self._stack = AsyncExitStack()
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_servers.example_tool.server"],
            cwd=str(config.BASE_DIR),
        )
        read, write = await self._stack.enter_async_context(stdio_client(params))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, *exc):
        await self._stack.aclose()

    async def list_tool_schemas(self) -> list[dict]:
        """The tools, in the format the AI model understands."""
        result = await self._session.list_tools()
        return [
            {"type": "function",
             "function": {"name": t.name, "description": t.description or "",
                          "parameters": t.inputSchema}}
            for t in result.tools
        ]

    async def call(self, name: str, args: dict) -> str:
        result = await self._session.call_tool(name, args)
        text = "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")
        if result.isError:
            raise RuntimeError(text or "tool failed")
        return text