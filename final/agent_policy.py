"""Constrain lookups to validated targets and expose only useful model data."""

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from mcp_client import Mode
from validation import Indicator, validate_indicator

_DEMO_NETWORKS = tuple(
    ip_network(cidr)
    for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
_PROVIDER_STATS = {
    "check_virustotal": ("malicious", "suspicious", "harmless", "undetected"),
    "check_abuseipdb": ("abuseConfidenceScore", "totalReports", "numDistinctUsers"),
    "check_otx": ("count",),
}
_STATUSES = {
    "ok",
    "no_data",
    "unsupported",
    "invalid_input",
    "missing_credentials",
    "rate_limited",
    "timeout",
    "provider_error",
}


@dataclass(frozen=True)
class Lookup:
    """Bind a provider and opaque model reference to a host-approved indicator."""

    tool: str
    target: str
    indicator: Indicator

    def model_arguments(self) -> dict[str, str]:
        """Expose the target reference and type without the original value."""
        return {"indicator": self.target, "indicator_type": self.indicator.kind}

    def mcp_arguments(self) -> dict[str, str]:
        """Send the validated indicator only to its approved MCP provider tool."""
        return {
            "indicator": self.indicator.value,
            "indicator_type": self.indicator.kind,
        }


def log_targets(
    findings: list[dict], mode: Mode, limit: int
) -> tuple[list[Indicator], bool]:
    """Pick a bounded set of unique public source IPs tied to actual findings."""
    targets: dict[str, Indicator] = {}
    for finding in findings:
        indicator = validate_indicator(finding["ip"], "ip")
        demo_address = mode == "demo" and any(
            ip_address(indicator.value) in network for network in _DEMO_NETWORKS
        )
        if (indicator.public_ip or demo_address) and indicator.value not in targets:
            if len(targets) == limit:
                return list(targets.values()), True
            targets[indicator.value] = indicator
    return list(targets.values()), False


def approved_lookups(targets: list[Indicator], mode: Mode) -> list[Lookup]:
    """List passive providers allowed for each validated indicator and mode."""
    lookups = []
    for index, indicator in enumerate(targets, 1):
        if mode == "live" and indicator.public_ip is False:
            continue
        # URL query parameters can contain credentials or identifying information.
        if mode == "live" and indicator.kind == "url" and "?" in indicator.value:
            continue
        providers = []
        if mode == "demo" or indicator.kind in ("hash", "url"):
            providers.append("check_virustotal")
        if indicator.kind == "ip":
            providers.append("check_abuseipdb")
        providers.append("check_otx")
        lookups.extend(Lookup(tool, f"target-{index}", indicator) for tool in providers)
    return lookups


def public_label(value: str, kind: str) -> str:
    """Display URL authorities while keeping paths and queries out of reports."""
    if kind == "url":
        parsed = urlsplit(value)
        authority = parsed.netloc.rsplit("@", 1)[-1]
        return f"{parsed.scheme}://{authority}/[redacted]"
    return value


def model_observation(lookup: Lookup, result: dict) -> dict:
    """Filter provider output to trusted status codes and numeric observations."""
    raw_status = result.get("status")
    status = (
        raw_status
        if isinstance(raw_status, str) and raw_status in _STATUSES
        else "tool_error"
    )
    raw_stats = result.get("stats")
    raw_stats = raw_stats if isinstance(raw_stats, dict) else {}
    stats = {
        name: raw_stats[name]
        for name in _PROVIDER_STATS[lookup.tool]
        if type(raw_stats.get(name)) is int and 0 <= raw_stats[name] <= 1_000_000_000
    }
    return {
        "tool": lookup.tool,
        "target": lookup.target,
        "status": status,
        "stats": stats,
    }
