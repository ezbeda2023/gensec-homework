"""Extract indicators and assess authentication evidence without network access.

Supported input is OpenSSH with timezone-aware ISO timestamps, or JSON Lines
with timestamp, ip, user, and result (success/failure) string fields. Malformed
and unsupported lines are counted and skipped. Equal timestamps use file order.
A source burst requires five failures in an inclusive 300-second window.
Successful login correlation requires five preceding failures for that source
and account in the window. A success clears that account's pending failures.
"""

import json
import re
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta

from validation import (
    MAX_INDICATOR_LENGTH,
    Indicator,
    validate_indicator,
    validate_log_text,
)

MAX_INDICATORS = 50
FAILURE_THRESHOLD = 5
FAILURE_WINDOW = timedelta(minutes=5)
_MAX_FINDINGS = 50
_TOKENS = re.compile(
    r"(?P<url>https?://[^\s<>\"']+)|"
    r"(?P<token>[\w:.%-]+)",
    re.IGNORECASE,
)
_SSH = re.compile(
    r"(?P<timestamp>\S+)\s+\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s+"
    r"(?P<result>Accepted|Failed) (?:password|publickey|keyboard-interactive(?:/pam)?)"
    r" for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+(?:\s+.*)?"
)
_JSON_FIELDS = {"timestamp", "ip", "user", "result"}
_PATTERNS = {
    "repeated_failures": "Repeated failures from this source suggest possible credential guessing.",
    "success_after_failures": "A success followed repeated failures from the same source and account.",
}


def extract_indicators(text: str) -> dict:
    """Return up to 50 canonical, distinct indicators in source order."""
    text = validate_log_text(text)
    indicators: dict[tuple[str, str], Indicator] = {}
    for match in _TOKENS.finditer(text):
        raw = match.group()
        if len(raw) > MAX_INDICATOR_LENGTH:
            continue
        if match.lastgroup == "url":
            # Common prose delimiters can follow a URL. The validator checks the remainder.
            value = raw.rstrip(".,;")
            for opening, closing in ("()", "[]", "{}"):
                while value.endswith(closing) and value.count(closing) > value.count(
                    opening
                ):
                    value = value[:-1]
            candidates = (value,)
        else:
            value = raw.strip(".")
            candidates = (
                (value, value.removesuffix(":")) if value.count(":") == 1 else (value,)
            )
        for candidate in candidates:
            try:
                indicator = validate_indicator(candidate)
            except ValueError:
                continue
            key = (indicator.kind, indicator.value)
            if key not in indicators and len(indicators) == MAX_INDICATORS:
                return {
                    "indicators": [asdict(item) for item in indicators.values()],
                    "truncated": True,
                }
            indicators[key] = indicator
            break
    return {
        "indicators": [asdict(item) for item in indicators.values()],
        "truncated": False,
    }


@dataclass(frozen=True)
class AuthEvent:
    """Normalized local event. Account names remain inside the analyzer."""

    timestamp: datetime
    ip: str
    user: str
    result: str


@dataclass
class FailureHistory:
    """Maintain rolling timestamps per source IP and per account on that IP."""

    source: deque[datetime] = field(default_factory=deque)
    accounts: dict[str, deque[datetime]] = field(default_factory=dict)


def _parse_auth_line(line: str) -> AuthEvent:
    """Read an ISO-timestamped OpenSSH event or a normalized JSON Lines record."""
    if line.startswith("{"):
        record = json.loads(line)
        if (
            not isinstance(record, dict)
            or record.keys() != _JSON_FIELDS
            or not all(isinstance(value, str) for value in record.values())
        ):
            raise ValueError("Invalid authentication record.")
    else:
        match = _SSH.fullmatch(line)
        if match is None:
            raise ValueError("Unsupported authentication line.")
        record = match.groupdict()
        record["result"] = "success" if record["result"] == "Accepted" else "failure"

    if record["result"] not in {"success", "failure"} or not (
        0 < len(record["user"]) <= 64 and record["user"].isprintable()
    ):
        raise ValueError("Invalid authentication event.")
    timestamp = datetime.fromisoformat(record["timestamp"])
    if timestamp.tzinfo is None:
        raise ValueError("The timestamp must include a timezone.")
    address = validate_indicator(record["ip"], "ip")
    return AuthEvent(
        timestamp.astimezone(UTC), address.value, record["user"], record["result"]
    )


def _expire(timestamps: deque[datetime], cutoff: datetime) -> None:
    """Discard events outside the inclusive five-minute window."""
    while timestamps and timestamps[0] < cutoff:
        timestamps.popleft()


def analyze_auth_logs(text: str) -> dict:
    """Find rolling IP bursts and same-IP, same-account successes after failures."""
    events: list[AuthEvent] = []
    skipped = 0
    for raw_line in validate_log_text(text).splitlines():
        line = raw_line.strip()
        if line:
            try:
                events.append(_parse_auth_line(line))
            except (OverflowError, RecursionError, ValueError):
                skipped += 1

    histories: dict[str, FailureHistory] = {}
    findings: dict[tuple[str, str], dict] = {}
    for event in sorted(events, key=lambda item: item.timestamp):
        history = histories.setdefault(event.ip, FailureHistory())
        account = history.accounts.setdefault(event.user, deque())
        # Compute the cutoff without underflow on valid year-1 timestamps.
        cutoff = max(event.timestamp, datetime.min.replace(tzinfo=UTC) + FAILURE_WINDOW)
        cutoff -= FAILURE_WINDOW
        _expire(history.source, cutoff)
        _expire(account, cutoff)

        if event.result == "failure":
            history.source.append(event.timestamp)
            account.append(event.timestamp)
            pattern, failures = "repeated_failures", history.source
        else:
            pattern, failures = "success_after_failures", account
        if len(failures) >= FAILURE_THRESHOLD:
            key = (event.ip, pattern)
            if key not in findings or len(failures) > findings[key]["failure_count"]:
                findings[key] = {
                    "pattern": pattern,
                    "ip": event.ip,
                    "failure_count": len(failures),
                    "first_failure_at": failures[0].isoformat(),
                    "observed_at": event.timestamp.isoformat(),
                    "description": _PATTERNS[pattern],
                }
        if event.result == "success":
            account.clear()

    ordered = sorted(
        findings.values(),
        key=lambda item: (
            item["pattern"] != "success_after_failures",
            -item["failure_count"],
        ),
    )
    return {
        "status": "ok" if events else "unsupported_log_format",
        "parsed_events": len(events),
        "skipped_lines": skipped,
        "threshold": FAILURE_THRESHOLD,
        "window_seconds": int(FAILURE_WINDOW.total_seconds()),
        "truncated": len(ordered) > _MAX_FINDINGS,
        "findings": ordered[:_MAX_FINDINGS],
        "limitation": "Authentication patterns are heuristic and require corroboration.",
    }
