"""Verify privacy, export fidelity, and failure reporting."""

import asyncio
import json
from contextlib import asynccontextmanager

import agent
from agent import InvestigationResult, investigate
from mcp_client import MCPClientError
from report import build_report, export_json, export_markdown, has_partial_results


def test_exports_exclude_unapproved_fields_and_redact_urls():
    """Export selected evidence fields while dropping secrets and raw log arguments."""
    unsafe_url = (
        "https://private-user:private-pass@example.org/private-path?token=hidden"
    )
    result = InvestigationResult("url", unsafe_url, "demo")
    result.intelligence = [
        {
            "source": "VirusTotal",
            "indicator": unsafe_url,
            "indicator_type": "url",
            "status": "ok",
            "stats": {"malicious": 7, "untrusted": "provider-secret"},
            "raw_response": "provider-secret",
            "source_timestamp": "2026-12-08T18:00:00+00:00",
        }
    ]
    result.log_analysis = {
        "status": "ok",
        "parsed_events": 1,
        "skipped_lines": 0,
        "raw_log": "raw-log-secret",
        "findings": [],
    }
    result.trace = [
        {
            "event": "mcp_call",
            "tool": "analyze_auth_logs",
            "status": "ok",
            "origin": "local",
            "arguments": {"text": "raw-log-secret", "log_characters": 14},
            "extra": "api-key-secret",
        },
        {
            "event": "mcp_call",
            "tool": "check_virustotal",
            "status": "ok",
            "origin": "llm",
            "arguments": {"indicator": unsafe_url, "indicator_type": "url"},
        },
    ]
    snapshot = build_report(result)
    assert snapshot["indicator"] == "https://example.org/[redacted]"
    assert snapshot["intelligence"][0]["stats"] == {"malicious": 7}
    assert snapshot["trace"][0]["arguments"] == {"log_characters": 14}
    assert snapshot["trace"][1]["arguments"] == {}
    for export in (export_json(snapshot), export_markdown(snapshot)):
        for value in (
            "private-user",
            "private-pass",
            "private-path",
            "token=hidden",
            "provider-secret",
            "raw-log-secret",
            "api-key-secret",
        ):
            assert value not in export
        assert "2026-12-08T18:00:00+00:00" in export
    assert json.loads(export_json(snapshot)) == snapshot
    assert "No risk" not in export_markdown(snapshot)
    assert "**Risk score** Unknown" in export_markdown(snapshot)


def test_connection_failure_is_exportable(monkeypatch):
    """Return and export an actionable unknown assessment when MCP setup fails."""

    @asynccontextmanager
    async def unavailable(mode):
        """Simulate a client startup failure without launching a subprocess."""
        raise MCPClientError(
            "connection", "Unable to connect to the defensive MCP server."
        )
        yield

    monkeypatch.setattr(agent, "connect_mcp", unavailable)
    result = asyncio.run(investigate("203.0.113.42", use_llm=False))
    snapshot = build_report(result)
    assert has_partial_results(snapshot)
    assert snapshot["risk"]["status"] == "unavailable"
    assert snapshot["risk"]["score"] is None
    assert "Unable to connect" in export_markdown(snapshot)
    assert "scoring tool did not return" in export_markdown(snapshot)


def test_missing_live_credentials_keep_score_unknown(monkeypatch):
    """Exercise the real OTX MCP server with an explicitly blank API key."""
    monkeypatch.setenv("OTX_API_KEY", "")
    result = asyncio.run(
        investigate("example.org", "domain", mode="live", use_llm=False)
    )
    snapshot = build_report(result)
    assert has_partial_results(snapshot)
    assert len(snapshot["intelligence"]) == 1
    assert snapshot["intelligence"][0]["status"] == "missing_credentials"
    assert snapshot["risk"]["status"] == "insufficient_evidence"
    assert snapshot["risk"]["score"] is None
    assert "Configure the OTX API key" in export_markdown(snapshot)
