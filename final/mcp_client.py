"""Connect to both local MCP servers. Run this file for an offline stdio demo."""

import asyncio
import json
import os
import re
import sys
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal

from anyio import BrokenResourceError, ClosedResourceError, EndOfStream
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError
from mcp.types import PaginatedRequestParams, Tool
from openai.types.chat import ChatCompletionFunctionToolParam
from referencing import Registry
from referencing.exceptions import Unresolvable

from config import PROJECT_DIR

Mode = Literal["demo", "live"]
_SERVERS = {
    "intelligence": "servers.threat_intel_server",
    "defensive": "servers.defensive_server",
}
_PROVIDER_KEYS = ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY")
_TOOL_NAME = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_READ_TIMEOUT = timedelta(seconds=12)
_DISCOVERY_TIMEOUT = 20
_TOOL_TIMEOUT = 15
_MAX_DISCOVERY_PAGES = 8
_TRANSPORT_ERRORS = (
    BrokenResourceError,
    ClosedResourceError,
    EndOfStream,
    ExceptionGroup,
    OSError,
    RuntimeError,
    ValueError,
)


class MCPClientError(RuntimeError):
    """Expose a stable error code and a message suitable for the UI."""

    def __init__(self, code: str, message: str) -> None:
        """Store a sanitized client failure with a machine-readable category."""
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class _Route:
    """Bind a discovered tool and its input validator to one open session."""

    source: str
    session: ClientSession
    tool: Tool
    validator: Draft202012Validator


def _server_parameters(source: str, mode: Mode) -> StdioServerParameters:
    """Select fixed modules and pass only relevant process API credentials."""
    args = ["-m", _SERVERS[source]]
    env = {"PYTHONIOENCODING": "utf-8"}
    if source == "intelligence":
        args.extend(["--mode", mode])
        if mode == "live":
            env.update(
                {key: os.environ[key] for key in _PROVIDER_KEYS if key in os.environ}
            )
    return StdioServerParameters(
        command=sys.executable, args=args, cwd=PROJECT_DIR, env=env
    )


class MCPClient:
    """Validate and route calls during one asynchronous investigation."""

    def __init__(self, routes: dict[str, _Route]) -> None:
        """Use routes populated by the MCP discovery handshake."""
        self._routes = routes

    def tool_sources(self) -> dict[str, str]:
        """Return discovered tool names and the servers that own them."""
        return {name: route.source for name, route in sorted(self._routes.items())}

    def openai_tools(self) -> list[ChatCompletionFunctionToolParam]:
        """Adapt MCP discovery metadata to OpenAI Chat Completions function tools."""
        return [
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": route.tool.description or name,
                    "parameters": deepcopy(route.validator.schema),
                    "strict": False,
                },
            }
            for name, route in sorted(self._routes.items())
        ]

    async def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Reject invalid arguments and return structured output from the correct server."""
        route = self._routes.get(name)
        if route is None:
            raise MCPClientError(
                "unknown_tool", "The tool is unavailable in this MCP session."
            )
        try:
            # The wire format accepts JSON values only, including finite numbers.
            json.dumps(arguments, allow_nan=False)
        except (OverflowError, RecursionError, TypeError, ValueError):
            raise MCPClientError(
                "invalid_arguments", "Tool arguments must be valid JSON."
            ) from None
        try:
            valid = isinstance(arguments, dict) and route.validator.is_valid(arguments)
        except Unresolvable:
            raise MCPClientError(
                "tool_discovery",
                "The tool input schema contains an unresolved reference.",
            ) from None
        if not valid:
            raise MCPClientError(
                "invalid_arguments", f"Arguments do not match the schema for {name}."
            )

        try:
            async with asyncio.timeout(_TOOL_TIMEOUT):
                result = await route.session.call_tool(name, arguments=arguments)
        except TimeoutError:
            raise MCPClientError(
                "timeout", f"{name} exceeded its MCP time limit."
            ) from None
        except McpError as error:
            if error.error.code == 408:
                raise MCPClientError(
                    "timeout", f"{name} exceeded its MCP time limit."
                ) from None
            raise MCPClientError(
                "protocol_error", f"MCP could not complete {name}."
            ) from None
        except _TRANSPORT_ERRORS:
            raise MCPClientError(
                "protocol_error", f"MCP could not complete {name}."
            ) from None
        if result.isError or result.structuredContent is None:
            raise MCPClientError(
                "tool_error", f"{name} did not return a structured result."
            )
        return result.structuredContent


async def _discover(
    session: ClientSession, source: str, routes: dict[str, _Route]
) -> None:
    """Read bounded discovery pages and validate the published argument schemas."""
    cursor = None
    for _ in range(_MAX_DISCOVERY_PAGES):
        params = None if cursor is None else PaginatedRequestParams(cursor=cursor)
        page = await session.list_tools(params=params)
        for tool in page.tools:
            if tool.name in routes or not _TOOL_NAME.fullmatch(tool.name):
                raise MCPClientError(
                    "tool_discovery", "MCP published an invalid or duplicate tool name."
                )
            schema = deepcopy(tool.inputSchema)
            if schema.get("type") != "object":
                raise MCPClientError(
                    "tool_discovery", "MCP tool arguments must use an object schema."
                )
            schema.setdefault("additionalProperties", False)
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError:
                raise MCPClientError(
                    "tool_discovery", "MCP published an invalid input schema."
                ) from None
            # Resolve schema references locally. Discovery must not authorize network access.
            routes[tool.name] = _Route(
                source, session, tool, Draft202012Validator(schema, registry=Registry())
            )
        cursor = page.nextCursor
        if cursor is None:
            return
    raise MCPClientError(
        "tool_discovery", "MCP tool discovery exceeded its page limit."
    )


@asynccontextmanager
async def connect_mcp(mode: Mode = "demo") -> AsyncIterator[MCPClient]:
    """Open both local sessions in the current task and close them on every exit."""
    if mode not in ("demo", "live"):
        raise ValueError("MCP mode must be demo or live.")
    stack = AsyncExitStack()
    routes: dict[str, _Route] = {}
    try:
        for source in _SERVERS:
            try:
                reader, writer = await stack.enter_async_context(
                    stdio_client(_server_parameters(source, mode))
                )
                session = await stack.enter_async_context(
                    ClientSession(reader, writer, read_timeout_seconds=_READ_TIMEOUT)
                )
                async with asyncio.timeout(_DISCOVERY_TIMEOUT):
                    await session.initialize()
                    await _discover(session, source, routes)
            except MCPClientError:
                raise
            except TimeoutError:
                raise MCPClientError(
                    "timeout", f"MCP setup timed out for {source}."
                ) from None
            except McpError as error:
                if error.error.code == 408:
                    raise MCPClientError(
                        "timeout", f"MCP setup timed out for {source}."
                    ) from None
                raise MCPClientError(
                    "connection", f"Unable to connect to the {source} MCP server."
                ) from None
            except _TRANSPORT_ERRORS:
                raise MCPClientError(
                    "connection", f"Unable to connect to the {source} MCP server."
                ) from None
        yield MCPClient(routes)
    finally:
        routes.clear()
        # Close without injecting investigation errors into the SDK task groups.
        try:
            await stack.aclose()
        except _TRANSPORT_ERRORS:
            raise MCPClientError(
                "connection", "An MCP session did not close cleanly."
            ) from None


async def _demo() -> None:
    """Discover both servers and correlate two real calls with a third tool."""
    async with connect_mcp() as client:
        tools = client.tool_sources()
        for source in _SERVERS:
            names = ", ".join(name for name, owner in tools.items() if owner == source)
            print(f"Connected to {source} over MCP stdio. Tools: {names}")
        intel = await client.call(
            "check_virustotal", {"indicator": "203.0.113.42", "indicator_type": "ip"}
        )
        sample = (PROJECT_DIR / "samples" / "auth.log").read_text(encoding="utf-8")
        analysis = await client.call("analyze_auth_logs", {"text": sample})
        risk = await client.call(
            "calculate_risk_score",
            {
                "intelligence": [intel],
                "log_findings": analysis["findings"],
                "simulated": True,
            },
        )
        print(
            f"check_virustotal: {intel['status']} (synthetic evidence, "
            f"{intel['stats']['malicious']} malicious verdicts)"
        )
        print(
            f"analyze_auth_logs: {analysis['parsed_events']} events, {len(analysis['findings'])} findings"
        )
        print(
            f"calculate_risk_score: {risk['score']}/100 ({risk['severity']}, simulated investigation)"
        )


if __name__ == "__main__":
    try:
        asyncio.run(_demo())
    except MCPClientError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from None
