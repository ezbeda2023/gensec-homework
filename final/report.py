"""Build a versioned evidence snapshot and export it as JSON or Markdown."""

import json
import re
from typing import TYPE_CHECKING

from agent_policy import public_label

if TYPE_CHECKING:
    from agent import InvestigationResult

WORKFLOW_LABELS = {
    "deterministic": "Deterministic",
    "llm": "LLM-driven",
    "hybrid": "LLM + deterministic fallback",
}
_PROVIDER_FIELDS = (
    "source",
    "indicator_type",
    "status",
    "evidence",
    "evidence_quality",
    "source_timestamp",
    "retrieved_at",
    "error",
    "simulated",
)
_METRICS = (
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "timeout",
    "confirmed-timeout",
    "failure",
    "type-unsupported",
    "abuseConfidenceScore",
    "totalReports",
    "numDistinctUsers",
    "count",
)
_LOG_FIELDS = (
    "status",
    "parsed_events",
    "skipped_lines",
    "threshold",
    "window_seconds",
    "truncated",
)
_FINDING_FIELDS = (
    "pattern",
    "ip",
    "failure_count",
    "first_failure_at",
    "observed_at",
    "description",
)
_RISK_FIELDS = (
    "status",
    "score",
    "severity",
    "confidence",
    "formula",
    "indicator_type",
    "simulated",
    "log_points",
    "log_pattern",
    "conflicting_signals",
)
_TRACE_COUNTERS = ("log_characters", "provider_results", "log_findings")
_PROVIDER_FAILURES = {
    "missing_credentials",
    "rate_limited",
    "timeout",
    "provider_error",
}


def _fields(source: dict, names: tuple[str, ...]) -> dict:
    """Copy only fields belonging to the report schema."""
    return {name: source[name] for name in names if name in source}


def _safe_indicator(value: str | None, kind: str) -> str | None:
    """Repeat URL redaction at the export boundary."""
    return public_label(value, kind) if value else None


def _trace_entry(event: dict) -> dict:
    """Export the MCP trace's explicitly approved fields and argument summaries."""
    item = _fields(event, ("event", "tool", "status", "origin", "decision"))
    if event["event"] == "skills_selected":
        item["skills"] = list(event["skills"])
    if event["event"] == "mcp_call":
        args = event["arguments"]
        safe = {key: args[key] for key in _TRACE_COUNTERS if type(args.get(key)) is int}
        if type(args.get("simulated")) is bool:
            safe["simulated"] = args["simulated"]
        if args.get("severity") in ("low", "moderate", "high", "critical", "unknown"):
            safe["severity"] = args["severity"]
        reference = args.get("indicator")
        if isinstance(reference, str) and re.fullmatch(
            r"target-[1-9][0-9]*", reference
        ):
            safe["indicator"] = reference
            if args.get("indicator_type") in ("ip", "domain", "url", "hash"):
                safe["indicator_type"] = args["indicator_type"]
        item["arguments"] = safe
    return item


def _limitations(result: "InvestigationResult", intelligence: list[dict]) -> list[str]:
    """Explain the effect of observed gaps on the assessment."""
    notes = list(result.warnings)
    for item in intelligence:
        status = item["status"]
        if status != "ok":
            reason = item.get("error") or status.replace("_", " ").capitalize()
            notes.append(f"{item['source']} ({status.replace('_', ' ')}) — {reason}")
    if result.log_analysis and result.log_analysis.get("findings"):
        notes.append("Authentication findings are heuristic and require corroboration.")
    if result.risk.get("conflicting_signals"):
        notes.append(
            "Evidence sources disagree, which lowers confidence in the assessment."
        )
    if result.risk["status"] == "insufficient_evidence":
        notes.append(
            "Evidence was insufficient for a risk score. Reputation remains unknown."
        )
    elif result.risk["status"] == "unavailable":
        notes.append(
            "The scoring tool did not return an assessment. Review the collected evidence."
        )
    return list(dict.fromkeys(notes))


def build_report(result: "InvestigationResult") -> dict:
    """Project recorded outputs into a report without serializing internal agent state."""
    intelligence = [
        {
            **_fields(item, _PROVIDER_FIELDS),
            "indicator": _safe_indicator(item.get("indicator"), item["indicator_type"]),
            "stats": {
                name: value
                for name, value in _fields(item.get("stats", {}), _METRICS).items()
                if type(value) is int
            },
        }
        for item in result.intelligence
    ]
    log = result.log_analysis
    log_analysis = (
        None
        if log is None
        else {
            **_fields(log, _LOG_FIELDS),
            "findings": [
                _fields(finding, _FINDING_FIELDS) for finding in log["findings"]
            ],
        }
    )
    risk = _fields(result.risk, _RISK_FIELDS)
    if result.risk.get("indicator") is not None:
        risk["indicator"] = _safe_indicator(
            result.risk["indicator"], result.risk["indicator_type"]
        )
    if "provider_points" in result.risk:
        risk["provider_points"] = dict(result.risk["provider_points"])
    trace = [_trace_entry(event) for event in result.trace]
    return {
        "schema_version": 1,
        "investigation_id": result.investigation_id,
        "timestamp": result.timestamp,
        "kind": result.kind,
        "indicator": _safe_indicator(result.indicator, result.kind),
        "mode": result.mode,
        "workflow": result.workflow,
        "executive_summary": result.executive_summary,
        "intelligence": intelligence,
        "log_analysis": log_analysis,
        "indicator_counts": dict(result.indicator_counts),
        "risk": risk,
        "actions": list(result.actions),
        "limitations": _limitations(result, intelligence),
        "selected_skills": list(result.selected_skills),
        "trace": trace,
    }


def has_partial_results(report: dict) -> bool:
    """Identify interrupted, failed, or unsupported analysis in collected reports."""
    if report["risk"]["status"] == "unavailable":
        return True
    if any(item["status"] in _PROVIDER_FAILURES for item in report["intelligence"]):
        return True
    if (report["log_analysis"] or {}).get("status") == "unsupported_log_format":
        return True
    return any(
        item.get("status")
        in {
            "timeout",
            "interrupted",
            "protocol_error",
            "tool_error",
            "unknown_tool",
            "invalid_arguments",
        }
        for item in report["trace"]
    )


def export_json(report: dict) -> str:
    """Serialize the projected snapshot as strict, UTF-8-friendly JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _plain(value: object) -> str:
    """Keep data fields literal in Markdown and prevent injected report structure."""
    return re.sub(r"([\\`*_\[\]<>])", r"\\\1", " ".join(str(value).splitlines()))


def export_markdown(report: dict) -> str:
    """Render the same evidence used in the JSON export as a readable report."""
    risk = report["risk"]
    score = risk["score"]
    rating = "Unknown" if score is None else f"{score}/100"
    lines = [
        "## ThreatLens AI investigation report",
        "",
        f"- **Investigation ID** {_plain(report['investigation_id'])}",
        f"- **Recorded at** {_plain(report['timestamp'])}",
        f"- **Subject** {_plain(report['indicator'] or 'Authentication logs')} ({report['kind']})",
        f"- **Intelligence** {'Simulated' if report['mode'] == 'demo' else 'Live'}",
        f"- **Workflow** {WORKFLOW_LABELS[report['workflow']]}",
        "",
        "### Executive summary",
        "",
        _plain(report["executive_summary"]),
        "",
        "### Risk assessment",
        "",
        f"- **Risk score** {rating}",
        f"- **Severity** {risk['severity'].capitalize()}",
        f"- **Confidence** {risk['confidence'].capitalize()}",
    ]
    if risk.get("formula"):
        lines.append(f"- **Calculation** {_plain(risk['formula'])}")
    if risk.get("indicator"):
        lines.append(f"- **Scored subject** {_plain(risk['indicator'])}")
    if risk.get("provider_points"):
        points = ", ".join(
            f"{source} {points}" for source, points in risk["provider_points"].items()
        )
        lines.append(f"- **Provider contributions** {_plain(points)}")
    if risk.get("log_pattern"):
        pattern = risk["log_pattern"].replace("_", " ")
        lines.append(
            f"- **Local contribution** {_plain(pattern)} ({risk['log_points']} points)"
        )

    lines.extend(["", "### Threat intelligence", ""])
    if not report["intelligence"]:
        lines.append("No provider results were recorded.")
    for item in report["intelligence"]:
        status = item["status"].replace("_", " ")
        lines.append(
            f"- **{_plain(item['source'])}** · {_plain(item['indicator'] or 'Unknown')} · {status}"
        )
        for key, label in (
            ("evidence", "Evidence"),
            ("error", "Detail"),
            ("source_timestamp", "Source timestamp"),
            ("retrieved_at", "Retrieved at"),
        ):
            if item.get(key):
                lines.append(f"  - {label} · {_plain(item[key])}")
        if item["stats"]:
            stats = ", ".join(
                f"{name} {value}" for name, value in item["stats"].items()
            )
            lines.append(f"  - Observations · {_plain(stats)}")

    log = report["log_analysis"]
    if log:
        lines.extend(
            [
                "",
                "### Authentication findings",
                "",
                f"Parsed {log['parsed_events']} events and skipped {log['skipped_lines']} lines.",
            ]
        )
        for finding in log["findings"]:
            pattern = finding["pattern"].replace("_", " ")
            lines.append(
                f"- **{_plain(pattern.capitalize())}** · {_plain(finding['ip'])} · "
                f"{finding['failure_count']} failures from {_plain(finding['first_failure_at'])} "
                f"through {_plain(finding['observed_at'])}. {_plain(finding['description'])}"
            )
    tools = [
        f"{item['tool']} · {item['status']} · {item['origin']}"
        for item in report["trace"]
        if item["event"] == "mcp_call"
    ]
    for title, entries in (
        ("Recommended actions", report["actions"]),
        ("Limitations and errors", report["limitations"]),
        ("Selected skills", report["selected_skills"]),
        ("MCP execution", tools),
    ):
        if entries:
            lines.extend(
                ["", f"### {title}", "", *(f"- {_plain(item)}" for item in entries)]
            )
    return "\n".join(lines) + "\n"
