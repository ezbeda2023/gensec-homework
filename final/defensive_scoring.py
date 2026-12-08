"""Score evidence with a deterministic, per-indicator rubric.

Add the strongest provider contribution to the strongest local log pattern,
cap at 100, and return the highest-scoring indicator. Missing provider data
adds no points and cannot make an investigation low risk by itself. Matching
sources increase confidence without adding correlated provider points.

VirusTotal contributes 55 for five or more malicious verdicts, 30 for any
other positive verdict, or 10 for ten or more harmless/undetected verdicts
with explicit zero malicious and suspicious verdicts. AbuseIPDB contributes
55 for a score of at least 80 with at least three reports, or 25 for other
positive scores with reports. OTX contributes 30 for three or more pulses
or 15 for one or two pulses. Local source bursts contribute 40 and successes
after failures contribute 75. Bands start at 0, 25, 50, and 75.
"""

from dataclasses import dataclass, field

from defensive_analysis import FAILURE_THRESHOLD
from validation import validate_indicator

_LOG_POINTS = {"repeated_failures": 40, "success_after_failures": 75}


@dataclass
class Evidence:
    """Track the strongest signal per provider and authentication source."""

    providers: dict[str, int] = field(default_factory=dict)
    log_pattern: str | None = None

    @property
    def log_points(self) -> int:
        """Return points for the strongest log pattern."""
        return _LOG_POINTS.get(self.log_pattern or "", 0)

    @property
    def points(self) -> int:
        """Combine the strongest external signal with the strongest log signal."""
        return min(100, max(self.providers.values(), default=0) + self.log_points)


def _count(stats: dict, key: str) -> int:
    """Use nonnegative integer counts only."""
    value = stats.get(key)
    return value if type(value) is int and value >= 0 else 0


def _provider_points(source: str, stats: dict) -> int | None:
    """Map each provider's documented statistics to rubric points."""
    if source == "VirusTotal":
        malicious = _count(stats, "malicious")
        suspicious = _count(stats, "suspicious")
        if malicious >= 5:
            return 55
        if malicious or suspicious:
            return 30
        if (
            type(stats.get("malicious")) is int
            and stats["malicious"] == 0
            and type(stats.get("suspicious")) is int
            and stats["suspicious"] == 0
            and _count(stats, "harmless") + _count(stats, "undetected") >= 10
        ):
            return 10
    elif source == "AbuseIPDB":
        score = _count(stats, "abuseConfidenceScore")
        reports = _count(stats, "totalReports")
        if 80 <= score <= 100 and reports >= 3:
            return 55
        if 0 < score <= 100 and reports > 0:
            return 25
    elif source == "OTX":
        pulses = _count(stats, "count")
        if pulses:
            return 30 if pulses >= 3 else 15
    return None


def _subject(value: object, kind: object) -> tuple[str, str] | None:
    """Canonicalize evidence subjects before grouping related observations."""
    if not isinstance(value, str) or kind not in ("ip", "domain", "url", "hash"):
        return None
    try:
        indicator = validate_indicator(value, kind)
    except ValueError:
        return None
    return indicator.kind, indicator.value


def _severity(score: int) -> str:
    """Translate numeric risk into the fixed assignment bands."""
    if score < 25:
        return "low"
    if score < 50:
        return "moderate"
    return "high" if score < 75 else "critical"


def calculate_risk_score(
    intelligence: list[dict], log_findings: list[dict], simulated: bool
) -> dict:
    """Score each subject independently and return the highest supported risk."""
    subjects: dict[tuple[str, str], Evidence] = {}
    for entry in intelligence:
        source, stats = entry.get("source"), entry.get("stats")
        if (
            entry.get("status") != "ok"
            or entry.get("simulated") is not simulated
            or not isinstance(source, str)
            or not isinstance(stats, dict)
        ):
            continue
        subject = _subject(entry.get("indicator"), entry.get("indicator_type"))
        points = _provider_points(source, stats)
        if subject is not None and points is not None:
            providers = subjects.setdefault(subject, Evidence()).providers
            providers[source] = max(points, providers.get(source, 0))

    for finding in log_findings:
        pattern = finding.get("pattern")
        if pattern not in ("repeated_failures", "success_after_failures"):
            continue
        subject = _subject(finding.get("ip"), "ip")
        if subject is None or _count(finding, "failure_count") < FAILURE_THRESHOLD:
            continue
        group = subjects.setdefault(subject, Evidence())
        if _LOG_POINTS[pattern] > group.log_points:
            group.log_pattern = pattern

    if not subjects:
        return {
            "status": "insufficient_evidence",
            "score": None,
            "severity": "unknown",
            "confidence": "unknown",
            "simulated": simulated,
            "formula": "No observations met the scoring criteria.",
        }
    kind, value = min(
        subjects, key=lambda subject: (-subjects[subject].points, subject)
    )
    selected = subjects[(kind, value)]
    provider_points = max(selected.providers.values(), default=0)
    positive_sources = sum(points > 10 for points in selected.providers.values())
    conflicting = 10 in selected.providers.values() and (
        positive_sources > 0 or selected.log_points > 0
    )
    # Treat the two community-report providers as one channel for confidence.
    channels = sum(
        (
            selected.providers.get("VirusTotal", 0) > 10,
            any(source != "VirusTotal" for source in selected.providers),
            bool(selected.log_points),
        )
    )
    confidence = "low" if conflicting or channels == 0 else "moderate"
    if not conflicting and channels >= 2:
        confidence = "high"
    return {
        "status": "scored",
        "score": selected.points,
        "severity": _severity(selected.points),
        "confidence": confidence,
        "simulated": simulated,
        "indicator": value,
        "indicator_type": kind,
        "provider_points": dict(sorted(selected.providers.items())),
        "log_pattern": selected.log_pattern,
        "log_points": selected.log_points,
        "conflicting_signals": conflicting,
        "formula": f"min(100, {provider_points} strongest provider + {selected.log_points} log)",
    }


def recommend_actions(risk: dict) -> list[str]:
    """Return evidence-specific review steps without performing remediation."""
    if risk.get("status") != "scored":
        return [
            "Collect additional telemetry or try another approved reputation source."
        ]
    actions = []
    if risk.get("log_pattern") == "success_after_failures":
        actions.append(
            "Verify the successful session with the account owner and identity logs."
        )
    if risk.get("log_pattern"):
        actions.append("Review the affected host's authentication and firewall logs.")
    if risk.get("provider_points"):
        actions.append(
            "Compare provider evidence against local DNS, proxy, or endpoint telemetry."
        )
    if risk.get("conflicting_signals"):
        actions.append(
            "Check observation dates and verify the conflicting evidence independently."
        )
    if risk.get("severity") in ("high", "critical"):
        actions.append("Escalate the evidence to security personnel for review.")
    else:
        actions.append(
            "Monitor for related activity and reassess if new evidence appears."
        )
    return actions
