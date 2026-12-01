"""Pooled async MCP client manager.

Each pooled connection owns a long-lived supervisor task that spawns the FastMCP stdio server,
holds the ``ClientSession`` open, and transparently respawns it if the subprocess dies. Callers
borrow a connection from an ``asyncio.Queue`` so concurrent tickets never share a session
mid-request beyond the pool size. Tools are discovered via ``list_tools`` (never hard-coded).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult, TextContent

from responder.config import Settings
from responder.errors import PermanentToolError, ToolNotFoundError, TransientToolError
from responder.observability import get_logger

log = get_logger("mcp.client")

SERVER_MODULES: dict[str, str] = {
    "itsm": "responder.mcp_tools.itsm_server",
    "ops": "responder.mcp_tools.enterprise_ops_server",
}


@dataclass(frozen=True, slots=True)
class ToolSpec:
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]

    def as_prompt_schema(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "parameters": self.input_schema}


class _PooledConnection:
    def __init__(self, server: str, index: int, params: StdioServerParameters) -> None:
        self.server = server
        self.index = index
        self._params = params
        self.session: ClientSession | None = None
        self.ready = asyncio.Event()
        self._wake = asyncio.Event()
        self._closing = False
        self._task: asyncio.Task[None] | None = None

    async def start(self, timeout: float) -> None:
        self._task = asyncio.create_task(self._supervise(), name=f"mcp-{self.server}-{self.index}")
        await asyncio.wait_for(self.ready.wait(), timeout)

    def mark_broken(self) -> None:
        self._wake.set()

    async def stop(self) -> None:
        self._closing = True
        self._wake.set()
        if self._task:
            try:
                await asyncio.wait_for(self._task, 10)
            except (TimeoutError, asyncio.CancelledError):
                self._task.cancel()

    async def _supervise(self) -> None:
        backoff = 0.5
        while not self._closing:
            try:
                async with stdio_client(self._params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        self.session = session
                        self.ready.set()
                        backoff = 0.5
                        log.info("mcp_connected", server=self.server, conn=self.index)
                        await self._wake.wait()
            except Exception as exc:  # noqa: BLE001 - supervisor must survive any failure
                log.warning("mcp_connection_lost", server=self.server, conn=self.index, error=repr(exc))
            finally:
                self.session = None
                self.ready.clear()
                self._wake.clear()
            if not self._closing:
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 10.0)


class MCPClientManager:
    """Discovers and invokes tools on all configured MCP servers through a connection pool."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._pools: dict[str, asyncio.Queue[_PooledConnection]] = {}
        self._connections: list[_PooledConnection] = []
        self._tools: dict[str, ToolSpec] = {}

    # -- lifecycle -------------------------------------------------------------
    def _server_params(self, module: str) -> StdioServerParameters:
        s = self._settings
        env = dict(os.environ)
        env.update(
            {
                "ITSM_DB_PATH": str(s.itsm_db_path),
                "OPS_DB_PATH": str(s.ops_db_path),
                "OPS_FAULT_INJECTION": s.ops_fault_injection,
                "OPS_SIMULATED_LATENCY_MS": str(s.ops_simulated_latency_ms),
                "LOG_LEVEL": s.log_level,
                "PYTHONUNBUFFERED": "1",
            }
        )
        return StdioServerParameters(command=sys.executable, args=["-m", module], env=env)

    async def start(self) -> None:
        for server, module in SERVER_MODULES.items():
            queue: asyncio.Queue[_PooledConnection] = asyncio.Queue()
            params = self._server_params(module)
            # The first connection initialises the SQLite schema; start it before the rest.
            first = _PooledConnection(server, 0, params)
            await first.start(self._settings.mcp_startup_timeout_seconds)
            conns = [first]
            rest = [_PooledConnection(server, i, params) for i in range(1, self._settings.mcp_pool_size)]
            await asyncio.gather(*(c.start(self._settings.mcp_startup_timeout_seconds) for c in rest))
            conns.extend(rest)
            for conn in conns:
                queue.put_nowait(conn)
            self._connections.extend(conns)
            self._pools[server] = queue
            await self._discover(server, first)
        log.info("mcp_ready", tools=sorted(self._tools))

    async def stop(self) -> None:
        await asyncio.gather(*(c.stop() for c in self._connections), return_exceptions=True)
        self._connections.clear()
        self._pools.clear()

    async def _discover(self, server: str, conn: _PooledConnection) -> None:
        assert conn.session is not None
        listing = await conn.session.list_tools()
        for tool in listing.tools:
            if tool.name in self._tools:
                raise RuntimeError(f"tool {tool.name!r} exported by multiple MCP servers")
            self._tools[tool.name] = ToolSpec(
                server=server,
                name=tool.name,
                description=(tool.description or "").strip(),
                input_schema=tool.inputSchema,
            )

    # -- discovery -------------------------------------------------------------
    @property
    def tool_names(self) -> frozenset[str]:
        return frozenset(self._tools)

    def get_spec(self, tool: str) -> ToolSpec:
        try:
            return self._tools[tool]
        except KeyError as exc:
            raise ToolNotFoundError(f"no MCP server exposes tool {tool!r}") from exc

    def specs_for(self, allowed: tuple[str, ...] | frozenset[str]) -> list[ToolSpec]:
        """Only the schemas a given agent is permitted to see (JIT tool exposure)."""
        return [self._tools[name] for name in allowed if name in self._tools]

    # -- invocation ------------------------------------------------------------
    async def call_tool(self, tool: str, arguments: dict[str, Any], timeout: float | None = None) -> Any:
        """Invoke a tool and return its decoded JSON result.

        Raises TransientToolError (retryable), PermanentToolError or ToolNotFoundError.
        """
        spec = self.get_spec(tool)
        timeout = timeout or self._settings.harness_tool_timeout_seconds
        pool = self._pools[spec.server]
        conn = await pool.get()
        try:
            try:
                await asyncio.wait_for(conn.ready.wait(), timeout)
            except TimeoutError as exc:
                raise TransientToolError(f"MCP server {spec.server!r} not ready") from exc
            session = conn.session
            if session is None:
                raise TransientToolError(f"MCP server {spec.server!r} reconnecting")
            try:
                result = await session.call_tool(
                    tool, arguments, read_timeout_seconds=timedelta(seconds=timeout)
                )
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, anyio.EndOfStream) as exc:
                conn.mark_broken()
                raise TransientToolError(f"MCP transport to {spec.server!r} lost: {exc!r}") from exc
            except Exception as exc:
                # McpError covers request timeouts and protocol errors - treat as transient.
                raise TransientToolError(f"MCP call {tool} failed: {exc}") from exc
        finally:
            pool.put_nowait(conn)
        return self._decode(tool, result)

    @staticmethod
    def _decode(tool: str, result: CallToolResult) -> Any:
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        if result.isError:
            if "TRANSIENT" in text:
                raise TransientToolError(text)
            raise PermanentToolError(text or f"tool {tool} failed")
        structured = getattr(result, "structuredContent", None)
        if structured is not None:
            if set(structured) == {"result"}:
                return structured["result"]
            return structured
        try:
            return json.loads(text) if text else None
        except json.JSONDecodeError:
            return text
