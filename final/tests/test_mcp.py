"""Verify the custom client's real transport, routing, and failure boundaries."""

import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock

import pytest
from mcp.shared.exceptions import McpError
from mcp.types import CallToolResult, ErrorData, ListToolsResult, Tool

import mcp_client
from config import PROJECT_DIR
from mcp_client import MCPClientError, connect_mcp

_IP_ARGUMENTS = {"indicator": "203.0.113.42", "indicator_type": "ip"}


def test_client_connects_and_routes_tools(tmp_path, monkeypatch):
    """Discover and call both real server processes from an unrelated working directory."""
    monkeypatch.chdir(tmp_path)

    async def verify():
        """Check real results, OpenAI descriptors, and invalid arguments over one session."""
        async with connect_mcp() as client:
            sources = client.tool_sources()
            assert sources == {
                "check_virustotal": "intelligence",
                "check_abuseipdb": "intelligence",
                "check_otx": "intelligence",
                "extract_indicators": "defensive",
                "analyze_auth_logs": "defensive",
                "calculate_risk_score": "defensive",
                "recommend_actions": "defensive",
            }
            definitions = {
                tool["function"]["name"]: tool for tool in client.openai_tools()
            }
            assert definitions.keys() == sources.keys()
            vt = definitions["check_virustotal"]
            assert vt["type"] == "function" and vt["function"]["description"]
            schema = vt["function"]["parameters"]
            assert set(schema["required"]) == set(_IP_ARGUMENTS)
            assert schema["additionalProperties"] is False
            schema["required"].clear()

            intel = await client.call("check_virustotal", _IP_ARGUMENTS)
            assert intel["status"] == "ok" and intel["simulated"]
            assert intel["stats"]["malicious"] == 19
            sample = (PROJECT_DIR / "samples" / "auth.log").read_text(encoding="utf-8")
            log = await client.call("analyze_auth_logs", {"text": sample})
            assert log["parsed_events"] == 7
            assert len(log["findings"]) == 2
            score = await client.call(
                "calculate_risk_score",
                {
                    "intelligence": [intel],
                    "log_findings": log["findings"],
                    "simulated": True,
                },
            )
            assert score["score"] == 100
            for invalid in (
                {},
                {**_IP_ARGUMENTS, "mode": "live"},
                {"indicator": "fixture"},
            ):
                with pytest.raises(MCPClientError) as error:
                    await client.call("check_virustotal", invalid)
                assert error.value.code == "invalid_arguments"
            with pytest.raises(MCPClientError) as error:
                await client.call("unknown", {})
            assert error.value.code == "unknown_tool"
        assert client.tool_sources() == {}
        with pytest.raises(MCPClientError) as error:
            await client.call("check_virustotal", _IP_ARGUMENTS)
        assert error.value.code == "unknown_tool"

    asyncio.run(verify())


def test_pagination():
    """Follow a typed next-page cursor and retain tool ownership across discovery pages."""
    schema = {"type": "object", "properties": {}}
    session = AsyncMock()
    session.list_tools.side_effect = [
        ListToolsResult(
            tools=[Tool(name="first", inputSchema=schema)], nextCursor="next"
        ),
        ListToolsResult(tools=[Tool(name="second", inputSchema=schema)]),
    ]
    routes = {}
    asyncio.run(mcp_client._discover(session, "defensive", routes))
    assert set(routes) == {"first", "second"}
    assert session.list_tools.await_args_list[1].kwargs["params"].cursor == "next"


def test_client_rejects_external_schema_reference():
    """Fail closed when a schema would require fetching a remote document."""
    schema = {
        "type": "object",
        "properties": {"value": {"$ref": "https://example.org/schema"}},
    }
    session = AsyncMock()
    session.list_tools.return_value = ListToolsResult(
        tools=[Tool(name="lookup", inputSchema=schema)]
    )
    routes = {}

    async def run():
        """Discover the schema and verify validation ends before any MCP call."""
        await mcp_client._discover(session, "intelligence", routes)
        with pytest.raises(MCPClientError) as error:
            await mcp_client.MCPClient(routes).call("lookup", {"value": "fixture"})
        assert error.value.code == "tool_discovery"
        session.call_tool.assert_not_awaited()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("effect", "code"),
    [
        (McpError(ErrorData(code=408, message="raw timeout details")), "timeout"),
        (
            McpError(ErrorData(code=-32603, message="raw protocol details")),
            "protocol_error",
        ),
        (CallToolResult(isError=True, content=[]), "tool_error"),
    ],
)
def test_call_errors(monkeypatch, effect, code):
    """Translate server error details to safe, distinct client failure categories."""
    kwargs = (
        {"side_effect": effect}
        if isinstance(effect, Exception)
        else {"return_value": effect}
    )
    monkeypatch.setattr(mcp_client.ClientSession, "call_tool", AsyncMock(**kwargs))

    async def verify():
        """Exercise the error translation on a discovered tool."""
        async with connect_mcp() as client:
            with pytest.raises(MCPClientError) as error:
                await client.call("check_virustotal", _IP_ARGUMENTS)
            assert error.value.code == code
            assert "raw " not in str(error.value)

    asyncio.run(verify())


def test_partial_connection_closes_started_session(monkeypatch):
    """Close the first real transport after the second fails to start."""
    original = mcp_client.stdio_client
    closed = []

    @asynccontextmanager
    async def stdio(parameters):
        """Record the first transport's closure and fail before starting the second."""
        if "servers.defensive_server" in parameters.args:
            raise OSError("raw local connection details")
        try:
            async with original(parameters) as streams:
                yield streams
        finally:
            closed.append(True)

    monkeypatch.setattr(mcp_client, "stdio_client", stdio)

    async def verify():
        """Confirm the failed connection surfaces only sanitized information."""
        with pytest.raises(MCPClientError) as error:
            async with connect_mcp():
                pytest.fail("Connection should not have opened.")
        assert error.value.code == "connection"
        assert "defensive" in str(error.value)
        assert "raw " not in str(error.value)
        assert closed == [True]

    asyncio.run(verify())


def test_server_environment(monkeypatch):
    """Keep LLM credentials out of both child environments and provider keys live-only."""
    monkeypatch.setenv("OPENAI_API_KEY", "model-fixture")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "provider-fixture")
    for source, mode in (("intelligence", "demo"), ("defensive", "live")):
        env = mcp_client._server_parameters(source, mode).env
        assert "ABUSEIPDB_API_KEY" not in env
        assert "OPENAI_API_KEY" not in env
    env = mcp_client._server_parameters("intelligence", "live").env
    assert env["ABUSEIPDB_API_KEY"] == "provider-fixture"
    assert "OPENAI_API_KEY" not in env
