"""Serve passive reputation lookups over MCP using live or synthetic data."""

import argparse
import asyncio
import base64
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from typing import Literal
from urllib.parse import quote

import httpx
from mcp.server.fastmcp import FastMCP

from config import PROJECT_DIR, load_settings
from validation import (
    Indicator,
    IndicatorKind,
    live_lookup_limitation,
    validate_indicator,
)

Mode = Literal["demo", "live"]
Provider = Literal["VirusTotal", "AbuseIPDB", "OTX"]
Status = Literal[
    "ok",
    "no_data",
    "unsupported",
    "invalid_input",
    "missing_credentials",
    "rate_limited",
    "timeout",
    "provider_error",
]
_ERRORS: dict[int, tuple[Status, str]] = {
    401: ("provider_error", "Provider rejected the API credentials."),
    403: ("provider_error", "Provider denied access to this report."),
    404: ("no_data", "No matching provider report was found."),
    408: ("timeout", "The provider lookup timed out."),
    429: ("rate_limited", "Provider quota or rate limit reached."),
    504: ("timeout", "The provider lookup timed out."),
}


@dataclass
class IntelligenceResult:
    """Compact provider evidence shared with the agent through MCP."""

    source: Provider
    indicator: str | None
    indicator_type: IndicatorKind
    simulated: bool
    status: Status = "no_data"
    stats: dict[str, int] = field(default_factory=dict)
    evidence: str | None = None
    evidence_quality: str = "unavailable"
    source_timestamp: str | None = None
    retrieved_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    error: str | None = None


@cache
def _fixtures() -> dict:
    """Load synthetic provider responses from the project directory."""
    path = PROJECT_DIR / "samples" / "demo_intelligence.json"
    return json.loads(path.read_text(encoding="utf-8"))["responses"]


def _request(
    provider: Provider, indicator: Indicator
) -> tuple[str, dict[str, str], dict]:
    """Build a GET request to a fixed provider host and documented route."""
    settings = load_settings()
    value = indicator.value
    if provider == "AbuseIPDB":
        return (
            "https://api.abuseipdb.com/api/v2/check",
            {"Key": settings.abuseipdb_api_key},
            {"ipAddress": value, "maxAgeInDays": 90},
        )
    if provider == "OTX":
        slug = {
            "ip": "IPv6" if ":" in value else "IPv4",
            "domain": "domain",
            "url": "url",
            "hash": "file",
        }[indicator.kind]
        return (
            f"https://otx.alienvault.com/api/v1/indicators/{slug}/{quote(value, safe='')}/general",
            {"X-OTX-API-KEY": settings.otx_api_key},
            {},
        )
    # VirusTotal URL reports accept an unpadded URL-safe base64 identifier.
    if indicator.kind == "url":
        value = (
            base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        )
    collection = {"hash": "files", "url": "urls"}[indicator.kind]
    return (
        f"https://www.virustotal.com/api/v3/{collection}/{value}",
        {"x-apikey": settings.virustotal_api_key},
        {},
    )


async def _get(url: str, headers: dict[str, str], params: dict) -> tuple[int, dict]:
    """Retrieve bounded JSON without redirects, retries, or environment proxies."""
    async with (
        asyncio.timeout(8),
        httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client,
        client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", **headers},
            params=params or None,
        ) as response,
    ):
        if response.status_code != 200:
            return response.status_code, {}
        body = bytearray()
        async for chunk in response.aiter_bytes(chunk_size=16384):
            body.extend(chunk)
            if len(body) > 4 * 1024 * 1024:
                raise ValueError("Response is too large.")
        payload = json.loads(body)
        if not isinstance(payload, dict):
            raise TypeError("Expected a JSON object.")
        return 200, payload


def _object(value: object) -> dict:
    """Treat optional provider objects as empty when absent or malformed."""
    return value if isinstance(value, dict) else {}


def _counts(data: dict, *fields: str) -> dict[str, int]:
    """Extract only explicitly allowed nonnegative integer counters."""
    return {
        field: data[field]
        for field in fields
        if type(data.get(field)) is int and data[field] >= 0
    }


def _timestamp(value: object) -> str | None:
    """Normalize timestamps and exclude unexpected provider text."""
    try:
        if type(value) is int:
            return datetime.fromtimestamp(value, UTC).isoformat()
        if isinstance(value, str) and len(value) <= 40:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is not None:
                return parsed.astimezone(UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None
    return None


def _normalize(result: IntelligenceResult, body: dict) -> None:
    """Translate documented counters into evidence without forwarding provider prose."""
    if result.source == "VirusTotal":
        attributes = _object(_object(body.get("data")).get("attributes"))
        result.stats = _counts(
            _object(attributes.get("last_analysis_stats")),
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
            "timeout",
            "confirmed-timeout",
            "failure",
            "type-unsupported",
        )
        result.source_timestamp = _timestamp(attributes.get("last_analysis_date"))
        meaningful = any(
            result.stats.get(key, 0)
            for key in ("malicious", "suspicious", "harmless", "undetected")
        )
        if meaningful:
            result.evidence = "Engine verdict counts from the latest available report."
            result.evidence_quality = "engine_consensus"
    elif result.source == "AbuseIPDB":
        data = _object(body.get("data"))
        result.stats = _counts(
            data, "abuseConfidenceScore", "totalReports", "numDistinctUsers"
        )
        if result.stats.get("abuseConfidenceScore", 0) > 100:
            result.stats.pop("abuseConfidenceScore")
        result.source_timestamp = _timestamp(data.get("lastReportedAt"))
        if result.stats.get("totalReports", 0) > 0:
            result.evidence = "Community abuse reports within the last 90 days."
            result.evidence_quality = "community_reports"
    else:
        result.stats = _counts(_object(body.get("pulse_info")), "count")
        if result.stats.get("count", 0) > 0:
            result.evidence = (
                "Indicator appears in community threat intelligence pulses."
            )
            result.evidence_quality = "community_pulses"
    if result.evidence is not None:
        result.status = "ok"
    else:
        result.error = "Provider returned no usable reputation evidence."


async def _lookup(
    provider: Provider, value: str, kind: IndicatorKind, mode: Mode
) -> IntelligenceResult:
    """Validate a lookup and use exactly one configured source of evidence."""
    result = IntelligenceResult(
        source=provider, indicator=None, indicator_type=kind, simulated=mode == "demo"
    )
    try:
        indicator = validate_indicator(value, kind)
    except ValueError as error:
        result.status, result.error = "invalid_input", str(error)
        return result
    result.indicator = indicator.value

    if provider == "AbuseIPDB" and kind != "ip":
        result.status, result.error = (
            "unsupported",
            "AbuseIPDB supports public IP addresses.",
        )
        return result
    try:
        fixture = (
            _fixtures().get(provider, {}).get(indicator.value)
            if mode == "demo"
            else None
        )
        if indicator.public_ip is False and fixture is None:
            result.status, result.error = (
                "unsupported",
                "The IP address is private or reserved.",
            )
            return result
        if mode == "demo":
            status, body = (
                (fixture["status"], fixture.get("body", {})) if fixture else (404, {})
            )
        else:
            limitation = live_lookup_limitation(indicator)
            if limitation:
                result.status, result.error = "unsupported", limitation
                return result
            # VirusTotal documents scan and dataset inclusion for IP and domain report queries.
            if provider == "VirusTotal" and kind in {"ip", "domain"}:
                result.status = "unsupported"
                result.error = (
                    "VirusTotal IP and domain queries can initiate provider scanning."
                )
                return result
            url, headers, params = _request(provider, indicator)
            if not all(headers.values()):
                result.status, result.error = (
                    "missing_credentials",
                    f"Configure the {provider} API key.",
                )
                return result
            status, body = await _get(url, headers, params)
    except (TimeoutError, httpx.TimeoutException):
        status, body = 408, {}
    except (httpx.HTTPError, OSError, TypeError, ValueError):
        result.status, result.error = (
            "provider_error",
            "Unable to retrieve a valid provider response.",
        )
        return result

    if status == 200:
        _normalize(result, body)
    else:
        result.status, result.error = _ERRORS.get(
            status, ("provider_error", f"Provider returned HTTP {status}.")
        )
    return result


def create_server(mode: Mode) -> FastMCP:
    """Register all three tools with a fixed mode for the server lifetime."""
    server = FastMCP("ThreatLens Intelligence")

    @server.tool()
    async def check_virustotal(
        indicator: str, indicator_type: IndicatorKind
    ) -> IntelligenceResult:
        """Check VirusTotal report evidence for URLs and file hashes, or demo fixtures."""
        return await _lookup("VirusTotal", indicator, indicator_type, mode)

    @server.tool()
    async def check_abuseipdb(
        indicator: str, indicator_type: IndicatorKind
    ) -> IntelligenceResult:
        """Check recent AbuseIPDB community reports for an IPv4 or IPv6 address."""
        return await _lookup("AbuseIPDB", indicator, indicator_type, mode)

    @server.tool()
    async def check_otx(
        indicator: str, indicator_type: IndicatorKind
    ) -> IntelligenceResult:
        """Check OTX pulse associations for an IP, domain, URL, or file hash."""
        return await _lookup("OTX", indicator, indicator_type, mode)

    return server


def main() -> None:
    """Start the stdio server. Demo is the default and never uses HTTP."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("demo", "live"), default="demo")
    # HTTPX INFO records contain the full request URL, including OTX indicator paths.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    create_server(parser.parse_args().mode).run(transport="stdio")


if __name__ == "__main__":
    main()
