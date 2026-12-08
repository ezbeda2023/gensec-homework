"""Verify local defensive analysis and the actual MCP stdio tool contracts."""

import asyncio
import json
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config import PROJECT_DIR
from defensive_analysis import analyze_auth_logs, extract_indicators
from defensive_scoring import _severity, calculate_risk_score, recommend_actions

IP = "203.0.113.42"


def _sample():
    """Read the synthetic OpenSSH example shipped with the application."""
    return (PROJECT_DIR / "samples" / "auth.log").read_text(encoding="utf-8")


def _event(timestamp, result="failure", user="demo-user", ip=IP):
    """Create one JSON Lines authentication fixture."""
    return json.dumps(
        {"timestamp": timestamp, "result": result, "user": user, "ip": ip}
    )


def _vt(stats, indicator=IP, simulated=True, status="ok"):
    """Create a normalized VirusTotal result for scoring tests."""
    return {
        "source": "VirusTotal",
        "status": status,
        "simulated": simulated,
        "indicator": indicator,
        "indicator_type": "ip",
        "stats": stats,
    }


def _abuse(score=96):
    """Create normalized community abuse evidence for scoring tests."""
    return {
        **_vt({"abuseConfidenceScore": score, "totalReports": 8}),
        "source": "AbuseIPDB",
    }


def test_extraction():
    """Deduplicate canonical forms and retain recognized types in source order."""
    digest = "ABCDEF01" * 8
    result = extract_indicators(
        f"{IP}, {IP} EXAMPLE.ORG. example.org: <https://example.org/a> "
        f"(http://[::1]) {digest} {digest.lower()} [2001:db8::1] 999.2.3.4"
    )
    assert [(item["kind"], item["value"]) for item in result["indicators"]] == [
        ("ip", IP),
        ("domain", "example.org"),
        ("url", "https://example.org/a"),
        ("url", "http://[::1]/"),
        ("hash", digest.lower()),
        ("ip", "2001:db8::1"),
    ]
    assert result["indicators"][3]["public_ip"] is False
    assert result["indicators"][4]["hash_algorithm"] == "sha256"
    assert not result["truncated"]


def test_extraction_limit():
    """Cap distinct outputs and distinguish duplicates from actual truncation."""
    values = " ".join(f"host-{index}.example.org" for index in range(50))
    assert not extract_indicators(f"{values} host-0.example.org")["truncated"]
    result = extract_indicators(f"{values} extra.example.org")
    assert len(result["indicators"]) == 50
    assert result["truncated"]


def test_extraction_skips_oversized_tokens():
    """Skip an oversized URL and continue extracting later indicators."""
    text = "https://example.org/" + ")" * 5000 + " other.example.org"
    result = extract_indicators(text)
    assert [item["value"] for item in result["indicators"]] == ["other.example.org"]


def test_sample_analysis():
    """Identify both patterns without emitting account names or raw logs."""
    result = analyze_auth_logs(_sample())
    assert result["status"] == "ok"
    assert result["parsed_events"] == 7
    assert result["skipped_lines"] == 1
    assert [
        (item["pattern"], item["failure_count"]) for item in result["findings"]
    ] == [
        ("success_after_failures", 5),
        ("repeated_failures", 5),
    ]
    output = json.dumps(result)
    assert "demo-admin" not in output
    assert "sshd[" not in output


def test_jsonl_window_and_account_matching():
    """Sort events and include the exact five-minute boundary."""
    failures = [_event(f"2026-12-08T12:00:0{i}Z") for i in range(5)]
    success = _event("2026-12-08T12:05:00Z", "success")
    another = _event("2026-12-08T12:04:59Z", "success", user="another")
    result = analyze_auth_logs(
        "\n".join([success, another, *reversed(failures), success])
    )
    assert [item["pattern"] for item in result["findings"]] == [
        "success_after_failures",
        "repeated_failures",
    ]
    assert result["findings"][0]["failure_count"] == 5
    cross_account = analyze_auth_logs("\n".join([another, *failures]))
    assert [item["pattern"] for item in cross_account["findings"]] == [
        "repeated_failures"
    ]
    outside_window = _event("2026-12-08T12:05:01Z", "success")
    late = analyze_auth_logs("\n".join([*failures, outside_window]))
    assert [item["pattern"] for item in late["findings"]] == ["repeated_failures"]


def test_unsupported_and_sparse_logs():
    """Distinguish an unsupported format from a valid log without suspicious patterns."""
    unknown = analyze_auth_logs("Dec 8 12:00:00 host sshd: unsupported")
    assert (unknown["status"], unknown["skipped_lines"], unknown["findings"]) == (
        "unsupported_log_format",
        1,
        [],
    )
    clean = analyze_auth_logs(_event("2026-12-08T12:00:00Z", "success"))
    assert clean["status"] == "ok" and not clean["findings"]


@pytest.mark.parametrize(
    ("score", "label"),
    [
        (0, "low"),
        (24, "low"),
        (25, "moderate"),
        (49, "moderate"),
        (50, "high"),
        (74, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_scoring_boundaries(score, label):
    """Verify each inclusive severity boundary."""
    assert _severity(score) == label


def test_risk_correlation_and_exported_factors():
    """Use the strongest correlated signals and keep confidence separate."""
    findings = analyze_auth_logs(_sample())["findings"]
    vt = _vt({"malicious": 19})
    result = calculate_risk_score([vt, _abuse(), vt], findings, simulated=True)
    assert result["score"] == 100
    assert result["severity"] == "critical"
    assert result["confidence"] == "high"
    assert result["provider_points"] == {"AbuseIPDB": 55, "VirusTotal": 55}
    assert result["log_points"] == 75
    assert result["formula"] == "min(100, 55 strongest provider + 75 log)"
    assert any(
        "Verify the successful session" in action
        for action in recommend_actions(result)
    )
    unrelated = calculate_risk_score(
        [_vt({"malicious": 19}, indicator="192.0.2.10")], findings, simulated=True
    )
    assert unrelated["score"] == 75
    assert unrelated["indicator"] == IP


def test_insufficient_and_conflicting_evidence():
    """Ignore weak, mismatched-mode and failed results and surface conflict."""
    harmless = _vt({"malicious": 0, "suspicious": 0, "harmless": 67})
    low = calculate_risk_score([harmless], [], simulated=True)
    assert (low["score"], low["severity"], low["confidence"]) == (10, "low", "low")
    conflicting = calculate_risk_score([harmless, _abuse()], [], simulated=True)
    assert conflicting["score"] == 55
    assert conflicting["confidence"] == "low"
    assert conflicting["conflicting_signals"]
    unknown = calculate_risk_score(
        [
            harmless,
            _vt({"malicious": 19}, simulated=False, status="timeout"),
            _vt({"harmless": 67}, simulated=False),
        ],
        [],
        simulated=False,
    )
    assert unknown["score"] is None
    assert (unknown["status"], unknown["severity"]) == (
        "insufficient_evidence",
        "unknown",
    )
    assert "Collect additional telemetry" in recommend_actions(unknown)[0]


def test_defensive_stdio():
    """Discover and execute each defensive tool via the SDK's actual client session."""

    async def verify():
        """Verify the four tool contracts and feed real outputs into downstream tools."""
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "servers.defensive_server"],
            cwd=PROJECT_DIR,
        )
        async with (
            asyncio.timeout(20),
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert {tool.name for tool in tools} == {
                "extract_indicators",
                "analyze_auth_logs",
                "calculate_risk_score",
                "recommend_actions",
            }
            assert all(tool.outputSchema for tool in tools)
            extraction = await session.call_tool(
                "extract_indicators", {"text": _sample()}
            )
            analysis = await session.call_tool("analyze_auth_logs", {"text": _sample()})
            assert not extraction.isError and not analysis.isError
            assert extraction.structuredContent["indicators"][0]["value"] == IP
            score = await session.call_tool(
                "calculate_risk_score",
                {
                    "intelligence": [],
                    "log_findings": analysis.structuredContent["findings"],
                    "simulated": True,
                },
            )
            assert not score.isError
            assert score.structuredContent["score"] == 75
            recs = await session.call_tool(
                "recommend_actions", {"risk": score.structuredContent}
            )
            assert not recs.isError
            assert recs.structuredContent["actions"]

    asyncio.run(verify())
