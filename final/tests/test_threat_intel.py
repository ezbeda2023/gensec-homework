"""Exercise provider contracts and real MCP transport without network access."""

import asyncio
import base64
import sys
from urllib.parse import quote

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config import PROJECT_DIR, Settings
from servers import threat_intel_server as intel
from validation import validate_indicator


@pytest.mark.parametrize(
    ("provider", "value", "url", "header", "params"),
    [
        (
            "VirusTotal",
            "a" * 32,
            "https://www.virustotal.com/api/v3/files/" + "a" * 32,
            "x-apikey",
            {},
        ),
        (
            "VirusTotal",
            "https://example.org/demo",
            "https://www.virustotal.com/api/v3/urls/"
            + base64.urlsafe_b64encode(b"https://example.org/demo")
            .decode()
            .rstrip("="),
            "x-apikey",
            {},
        ),
        (
            "AbuseIPDB",
            "2606:4700::1111",
            "https://api.abuseipdb.com/api/v2/check",
            "Key",
            {"ipAddress": "2606:4700::1111", "maxAgeInDays": 90},
        ),
        (
            "OTX",
            "2606:4700::1111",
            "https://otx.alienvault.com/api/v1/indicators/IPv6/2606%3A4700%3A%3A1111/general",
            "X-OTX-API-KEY",
            {},
        ),
        (
            "OTX",
            "https://example.org/a?x=y",
            "https://otx.alienvault.com/api/v1/indicators/url/"
            + quote("https://example.org/a?x=y", safe="")
            + "/general",
            "X-OTX-API-KEY",
            {},
        ),
    ],
)
def test_documented_requests(monkeypatch, provider, value, url, header, params):
    """Check request destinations, credential headers, and IOC encoding."""
    settings = Settings(
        virustotal_api_key="fixture", abuseipdb_api_key="fixture", otx_api_key="fixture"
    )
    monkeypatch.setattr(intel, "load_settings", lambda: settings)
    assert intel._request(provider, validate_indicator(value)) == (
        url,
        {header: "fixture"},
        params,
    )


def test_http_get(monkeypatch):
    """Pass the lookup through HTTPX with a mock transport and verify its method."""
    original = httpx.AsyncClient

    def respond(request):
        """Check the actual HTTP request without opening any sockets."""
        assert request.method == "GET"
        assert request.content == b""
        assert request.url.host == "api.abuseipdb.com"
        assert request.url.params["ipAddress"] == "8.8.8.8"
        assert request.headers["Key"] == "fixture"
        return httpx.Response(
            200, json={"data": {"totalReports": 7, "abuseConfidenceScore": 91}}
        )

    def client(**kwargs):
        """Keep the server's timeout and redirect settings under test."""
        assert not kwargs["follow_redirects"]
        assert not kwargs["trust_env"]
        return original(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(intel.httpx, "AsyncClient", client)
    monkeypatch.setattr(
        intel, "load_settings", lambda: Settings(abuseipdb_api_key="fixture")
    )
    result = asyncio.run(intel._lookup("AbuseIPDB", "8.8.8.8", "ip", "live"))
    assert result.status == "ok"
    assert result.stats == {"totalReports": 7, "abuseConfidenceScore": 91}
    assert not result.simulated


@pytest.mark.parametrize(
    ("provider", "value", "kind", "mode", "status"),
    [
        ("VirusTotal", "8.8.8.8", "ip", "live", "unsupported"),
        ("VirusTotal", "example.org", "domain", "live", "unsupported"),
        ("VirusTotal", "https://example.org/", "url", "live", "missing_credentials"),
        ("OTX", "192.168.0.1", "ip", "demo", "unsupported"),
        ("OTX", "https://[::1]/", "url", "live", "unsupported"),
        ("OTX", "https://example.org/?fixture=value", "url", "live", "unsupported"),
        ("VirusTotal", "https://example.org/?", "url", "live", "unsupported"),
        ("OTX", "server.internal", "domain", "live", "unsupported"),
        ("OTX", "https://router.home.arpa/", "url", "live", "unsupported"),
        ("OTX", "bad address", "ip", "demo", "invalid_input"),
        ("OTX", "192.0.2.99", "ip", "demo", "no_data"),
        ("OTX", "example.org", "domain", "demo", "no_data"),
        ("VirusTotal", "192.0.2.44", "ip", "demo", "rate_limited"),
        ("AbuseIPDB", "192.0.2.44", "ip", "demo", "timeout"),
        ("OTX", "192.0.2.44", "ip", "demo", "provider_error"),
    ],
)
def test_status_without_network(monkeypatch, provider, value, kind, mode, status):
    """Verify offline failures and live guards before any HTTP call."""
    monkeypatch.setattr(intel, "load_settings", Settings)

    async def fail(*args):
        """Fail immediately if the lookup reaches the HTTP code path."""
        pytest.fail("Unexpected HTTP call")

    monkeypatch.setattr(intel, "_get", fail)
    result = asyncio.run(intel._lookup(provider, value, kind, mode))
    assert result.status == status
    assert result.simulated == (mode == "demo")
    assert result.evidence is None


def test_stdio_registration_and_demo_calls():
    """Launch FastMCP with stdio and invoke each dynamically discovered tool."""

    async def verify():
        """Check live protocol schemas and structured synthetic results."""
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "servers.threat_intel_server"],
            cwd=PROJECT_DIR,
            env={"VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "OTX_API_KEY": ""},
        )
        expected = {
            "check_virustotal": ("VirusTotal", "malicious", 19),
            "check_abuseipdb": ("AbuseIPDB", "totalReports", 38),
            "check_otx": ("OTX", "count", 7),
        }
        async with (
            asyncio.timeout(20),
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert {tool.name for tool in tools} == set(expected)
            for tool in tools:
                assert set(tool.inputSchema["required"]) == {
                    "indicator",
                    "indicator_type",
                }
                assert tool.outputSchema
                call = await session.call_tool(
                    tool.name, {"indicator": "203.0.113.42", "indicator_type": "ip"}
                )
                source, stat, value = expected[tool.name]
                assert not call.isError
                assert call.structuredContent["source"] == source
                assert call.structuredContent["status"] == "ok"
                assert call.structuredContent["simulated"] is True
                assert call.structuredContent["stats"][stat] == value

    asyncio.run(verify())
