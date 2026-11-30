"""Connects the gateway to the MCP tool server."""
# execute asynchronous operations
import asyncio 
import sys
# manage multiple async operations and properly closes them 
from contextlib import AsyncExitStack 

# create a MCP communication session with server, Define the server start
from mcp import ClientSession, StdioServerParameters 
# establish the communication with the server through standard input/output 
from mcp.client.stdio import stdio_client

from app import config

def run_async(coro):
    """Run async MCP operations from the normal (sync) endpoints.
    coro is the coroutine, an asynchronous operation that can be executed.

    On Windows, uvicorn --reload can switch to an event loop that cannot start
    subprocesses, this create a loop to support the MCP process.
    """
    if sys.platform == "win32":
        # loop implementation for sub process-communication through asyncio
        loop = asyncio.ProactorEventLoop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close() # closes even if there's an error
    return asyncio.run(coro) # for other OS (Linux or macOS)

class McpToolbox:
    """Starts the tool server, lets the program to list and call its tools, then shuts it down."""
    async def __aenter__(self): # entry method
        """starts the server and establishes the connection"""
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

    async def __aexit__(self, *exc): # exit method 
        """closes the connection and cleans up resources"""
        await self._stack.aclose()

    async def list_tool_schemas(self) -> list[dict]:
        """retrieve available tools and descriptios , in the format the AI model understands."""
        result = await self._session.list_tools()
        return [
            {"type": "function",
             "function": {"name": t.name, "description": t.description or "",
                          "parameters": t.inputSchema}}
            for t in result.tools
        ]
    
    async def call(self, name: str, args: dict) -> str:
        """execute a requested call"""
        result = await self._session.call_tool(name, args)
        text = "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")
        if result.isError:
            raise RuntimeError(text or "tool failed")
        return text