"""Streamlit entry point for ThreatLens AI."""

import asyncio
import json
from dataclasses import asdict

import streamlit as st

from agent import InvestigationResult, investigate
from config import PROJECT_DIR, load_settings
from validation import MAX_INDICATOR_LENGTH, MAX_LOG_BYTES

_TYPES = {
    "auto": "Auto-detect indicator",
    "ip": "IP address",
    "domain": "Domain",
    "url": "HTTP or HTTPS URL",
    "hash": "File hash",
    "log": "Authentication log",
}
_SAMPLES = {
    "High-risk IP": ("ip", "203.0.113.42"),
    "Low-risk IP": ("ip", "198.51.100.10"),
    "Unknown reputation": ("ip", "192.0.2.99"),
    "Provider failures": ("ip", "192.0.2.44"),
    "Private IP": ("ip", "192.168.1.10"),
    "Invalid IP": ("ip", "999.2.3.4"),
    "IPv6 reputation": ("ip", "2001:db8::42"),
    "URL reputation": ("url", "https://example.com/demo"),
    "Suspicious authentication": ("log", None),
}
_WORKFLOWS = {
    "deterministic": "Deterministic",
    "llm": "LLM-driven",
    "hybrid": "LLM + deterministic fallback",
}
_STYLES = """
<style>
.stMainBlockContainer { max-width: 1400px; padding-top: 2.4rem; }
.st-key-hero {
    background: linear-gradient(112deg, #0c182e 12%, #153350 72%, #14545b 100%);
    border: 1px solid #284861;
    border-radius: 1rem;
    padding: 1.65rem 2rem;
    margin-bottom: 0.35rem;
}
.st-key-hero h1 {
    color: #f4f9ff;
    font-size: clamp(2.2rem, 5vw, 3.3rem);
    letter-spacing: -0.047em;
    line-height: 1.08;
    padding: 0;
}
.st-key-hero [data-testid="stCaptionContainer"] p {
    color: #c9deee;
    font-size: 1rem;
    margin-top: 0.2rem;
}
.st-key-metrics [data-testid="stMetric"] {
    border-radius: 0.65rem;
    background: var(--secondary-background-color);
    padding: 0.6rem 0.75rem;
}
@media (max-width: 640px) {
    .stMainBlockContainer { padding-top: 1.5rem; }
    .st-key-hero { padding: 1.2rem; }
}
</style>
"""


def _clear_result() -> None:
    """Hide previous results once the current case's inputs change."""
    st.session_state.pop("result", None)


def _change_mode() -> None:
    """Reset log enrichment before a live case can send IPs to providers."""
    if st.session_state["mode"] == "live":
        st.session_state["enrich_logs"] = False
    _clear_result()


def _load_sample() -> None:
    """Load the selected fixture before dependent widgets are rendered."""
    _clear_result()
    sample = st.session_state["sample"]
    if sample is None:
        return
    kind, value = _SAMPLES[sample]
    st.session_state["kind"] = kind
    st.session_state["mode"] = "demo"
    if kind == "log":
        st.session_state["log_source"] = "Paste text"
        st.session_state["log_text"] = (PROJECT_DIR / "samples/auth.log").read_text(
            encoding="utf-8"
        )
        st.session_state["enrich_logs"] = True
    else:
        st.session_state["indicator"] = value


def _log_input() -> str | bytes | None:
    """Accept one UTF-8 text source without mixing pasted and uploaded logs."""
    source = st.radio(
        "Log source",
        ("Paste text", "Upload file"),
        horizontal=True,
        key="log_source",
        on_change=_clear_result,
    )
    if source == "Paste text":
        return st.text_area(
            "Authentication log",
            height=160,
            max_chars=MAX_LOG_BYTES,
            key="log_text",
            placeholder="Paste timezone-aware OpenSSH or JSONL records",
            on_change=_clear_result,
        )
    uploaded = st.file_uploader(
        "Upload authentication log",
        type=("txt", "log", "jsonl"),
        max_upload_size=1,
        key="log_upload",
        on_change=_clear_result,
        help="Use a UTF-8 text file of up to 256 KiB.",
    )
    return uploaded.getvalue() if uploaded is not None else None


def _case_controls() -> None:
    """Collect the case parameters and run one new investigation per submission."""
    with st.container(border=True):
        st.subheader("New investigation")
        st.selectbox(
            "Sample investigation",
            list(_SAMPLES),
            index=None,
            placeholder="Choose a sample",
            key="sample",
            on_change=_load_sample,
        )
        kind = st.selectbox(
            "Investigation type",
            list(_TYPES),
            format_func=_TYPES.__getitem__,
            key="kind",
            on_change=_clear_result,
        )
        mode = st.radio(
            "Intelligence mode",
            ("demo", "live"),
            horizontal=True,
            key="mode",
            format_func={"demo": "Simulated", "live": "Live"}.__getitem__,
            on_change=_change_mode,
        )
        if mode == "demo":
            st.info("Simulated intelligence uses synthetic provider data.")
        else:
            st.caption("Live lookups send approved indicators to reputation providers.")

        if kind == "log":
            value = _log_input()
            enrich = st.checkbox(
                "Enrich source IPs from findings",
                key="enrich_logs",
                on_change=_clear_result,
                help="Live enrichment allows eligible public source IPs to be sent to providers.",
            )
        else:
            value = st.text_input(
                "Indicator",
                placeholder="IP, domain, URL, or file hash",
                max_chars=MAX_INDICATOR_LENGTH,
                key="indicator",
                on_change=_clear_result,
            )
            enrich = False

        llm_ready = not load_settings().missing_llm_settings
        use_llm = st.toggle(
            "Use OpenAI tool calling",
            value=llm_ready,
            disabled=not llm_ready,
            key="use_llm",
            on_change=_clear_result,
        )
        if llm_ready and use_llm:
            st.caption("OpenAI can select tools in either intelligence mode.")
        elif llm_ready:
            st.caption("Deterministic workflow selected.")
        else:
            st.caption(
                "Deterministic fallback · Configure OPENAI_API_KEY and OPENAI_MODEL to enable OpenAI."
            )

        if st.button("Investigate", type="primary", width="stretch", key="investigate"):
            _clear_result()
            if value is None:
                st.error("Choose an authentication log file.")
                return
            progress = st.status("Running investigation over MCP...", expanded=False)
            try:
                result = asyncio.run(
                    investigate(
                        value,
                        kind,
                        mode=mode,
                        use_llm=use_llm and llm_ready,
                        enrich_logs=enrich,
                    )
                )
            except ValueError as error:
                progress.update(label="Input needs attention", state="error")
                st.error(str(error))
                return
            except (OSError, RuntimeError, ExceptionGroup):
                progress.update(label="Investigation interrupted", state="error")
                st.error(
                    "The investigation could not finish. Check the local MCP setup and retry."
                )
                return
            st.session_state["result"] = result
            progress.update(label="Investigation finished", state="complete")


def _overview(result: InvestigationResult) -> None:
    """Show findings, scoring factors, and human review steps."""
    st.write(result.executive_summary)
    if result.risk.get("status") == "scored":
        with st.expander("Risk calculation"):
            st.text(result.risk["formula"])
            st.json(
                {
                    "Provider contributions": result.risk["provider_points"],
                    "Local pattern points": result.risk["log_points"],
                    "Conflicting signals": result.risk["conflicting_signals"],
                },
                expanded=False,
            )
    if result.log_analysis:
        st.subheader("Authentication findings")
        log = result.log_analysis
        st.caption(
            f"{log['parsed_events']} events parsed · {log['skipped_lines']} lines skipped"
        )
        if result.indicator_counts:
            counts = ", ".join(
                f"{kind.upper()} {count}"
                for kind, count in result.indicator_counts.items()
            )
            st.caption(f"Indicators extracted locally · {counts}")
        for finding in log["findings"]:
            st.markdown(f"**{finding['pattern'].replace('_', ' ').capitalize()}**")
            st.text(
                f"{finding['ip']} · {finding['failure_count']} failures · {finding['observed_at']}"
            )
            st.caption(finding["description"])
        if not log["findings"]:
            st.caption("No authentication pattern met the configured threshold.")
    st.subheader("Recommended actions")
    if result.actions:
        for action in result.actions:
            st.write(f"- {action}")
    else:
        st.caption("No recommendations were returned.")
    if result.warnings:
        st.subheader("Limitations")
        for warning in result.warnings:
            st.warning(warning)


def _intelligence(result: InvestigationResult) -> None:
    """Display each provider's evidence and status separately."""
    if not result.intelligence:
        st.info("No provider results were returned for this case.")
        return
    table = [
        {
            "Provider": item["source"],
            "Indicator": item["indicator"],
            "Status": item["status"].replace("_", " ").capitalize(),
            "Data": "Simulated" if item["simulated"] else "Live",
        }
        for item in result.intelligence
    ]
    st.dataframe(table, hide_index=True, width="stretch")
    for item in result.intelligence:
        with st.expander(
            f"{item['source']} · {item['indicator'] or 'Indicator unavailable'}"
        ):
            if item["evidence"]:
                st.write(item["evidence"])
            if item["error"]:
                st.caption(item["error"])
            if item["stats"]:
                st.json(item["stats"])
            st.caption(f"Retrieved {item['retrieved_at']}")
            if item["source_timestamp"]:
                st.caption(f"Source timestamp {item['source_timestamp']}")


def _activity(result: InvestigationResult) -> None:
    """Show selected skills, discovered tools, and sanitized runtime actions."""
    st.subheader("Selected skills")
    st.write(", ".join(result.selected_skills) or "No skills were loaded.")
    if result.available_tools:
        with st.expander("Discovered MCP tools"):
            for name, server in result.available_tools.items():
                st.text(f"{name} · {server}")
    st.subheader("Execution trace")
    for event in result.trace:
        if event["event"] == "mcp_call":
            with st.expander(
                f"{event['tool']} · {event['status']} · {event['origin']}"
            ):
                st.json(event["arguments"])
        elif event["event"] == "skills_selected":
            st.caption(f"Loaded {', '.join(event['skills'])}")
        else:
            st.caption(event["decision"])


def _report_preview(result: InvestigationResult) -> str:
    """Build a readable snapshot of the current case for the report tab."""
    lines = [
        "## Investigation report",
        "",
        f"- **Investigation** {result.investigation_id}",
        f"- **Recorded at** {result.timestamp}",
        f"- **Subject** {result.indicator or _TYPES[result.kind]}",
        f"- **Intelligence** {'Simulated' if result.mode == 'demo' else 'Live'}",
        f"- **Workflow** {_WORKFLOWS[result.workflow]}",
        "",
        result.executive_summary,
        "",
        f"**Confidence** {result.risk['confidence'].capitalize()}",
        "",
    ]
    groups = {
        "Threat intelligence": [
            f"{item['source']} — {item['status'].replace('_', ' ')}"
            for item in result.intelligence
        ],
        "Authentication findings": [
            f"{item['pattern'].replace('_', ' ')} — {item['ip']} ({item['failure_count']} failures)"
            for item in (result.log_analysis or {}).get("findings", [])
        ],
        "Recommended actions": result.actions,
        "Limitations": result.warnings,
    }
    for title, entries in groups.items():
        if entries:
            lines.extend([f"### {title}", "", *(f"- {entry}" for entry in entries), ""])
    return "\n".join(lines)


def _results(result: InvestigationResult | None) -> None:
    """Render the case assessment and four evidence views."""
    if result is None:
        with st.container(border=True):
            st.subheader("Investigation results")
            st.caption(
                "Choose a sample or enter your own evidence to start an investigation."
            )
        return

    st.subheader("Investigation results")
    if result.indicator:
        st.text(result.indicator)
    intelligence = (
        "Simulated intelligence" if result.mode == "demo" else "Live intelligence"
    )
    st.caption(f"{intelligence} · {_WORKFLOWS[result.workflow]}")
    with st.container(key="metrics"):
        risk, severity, confidence = st.columns(3)
        score = result.risk["score"]
        risk.metric("Risk score", "Unknown" if score is None else f"{score}/100")
        severity.metric("Severity", result.risk["severity"].capitalize())
        confidence.metric("Confidence", result.risk["confidence"].capitalize())
    overview, intelligence_tab, activity, report = st.tabs(
        ["Overview", "Threat Intelligence", "Agent Activity", "Report"]
    )
    with overview:
        _overview(result)
    with intelligence_tab:
        _intelligence(result)
    with activity:
        _activity(result)
    with report:
        snapshot = _report_preview(result)
        st.markdown(snapshot)
        filename = f"threatlens-{result.investigation_id[:8]}"
        markdown, json_download = st.columns(2)
        markdown.download_button(
            "Download Markdown",
            snapshot,
            f"{filename}.md",
            "text/markdown",
            on_click="ignore",
        )
        json_download.download_button(
            "Download JSON",
            json.dumps(asdict(result), indent=2),
            f"{filename}.json",
            "application/json",
            on_click="ignore",
        )


def main() -> None:
    """Render an investigation workspace backed by the agent's MCP lifecycle."""
    st.set_page_config(
        page_title="ThreatLens AI", page_icon=":material/shield:", layout="wide"
    )
    st.html(_STYLES)
    with st.container(key="hero"):
        st.title("ThreatLens AI", anchor=False)
        st.caption("Investigate suspicious indicators and authentication activity.")
    controls, results = st.columns([1, 1.65], gap="large")
    with controls:
        _case_controls()
    with results:
        _results(st.session_state.get("result"))


if __name__ == "__main__":
    main()
