"""Exercise the dashboard and its actual offline agent and MCP integrations."""

from streamlit.testing.v1 import AppTest

import agent
from config import PROJECT_DIR, Settings


def _dashboard(monkeypatch):
    """Load the actual app with the LLM disabled by missing test configuration."""
    monkeypatch.setattr(agent, "load_settings", Settings)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", "")
    ui = AppTest.from_file(str(PROJECT_DIR / "app.py"), default_timeout=30)
    return ui.run()


def test_demo_cases_and_repeated_investigations(monkeypatch):
    """Load samples, confirm outcomes, and clear stale evidence on case changes."""
    ui = _dashboard(monkeypatch)
    assert not ui.exception
    assert ui.title[0].value == "ThreatLens AI"
    assert "synthetic" in ui.info[0].value
    assert ui.toggle(key="use_llm").proto.disabled

    ui.selectbox(key="sample").select("High-risk IP").run()
    assert ui.text_input(key="indicator").value == "203.0.113.42"
    ui.button(key="investigate").click().run()
    assert not ui.exception
    assert [metric.value for metric in ui.metric] == ["55/100", "High", "High"]
    assert [tab.label for tab in ui.tabs] == [
        "Overview",
        "Threat Intelligence",
        "Agent Activity",
        "Report",
    ]
    assert {item.proto.label for item in ui.get("download_button")} == {
        "Download Markdown",
        "Download JSON",
    }
    first_id = ui.session_state["result"].investigation_id

    ui.selectbox(key="sample").select("Provider failures").run()
    assert not ui.metric
    ui.button(key="investigate").click().run()
    assert not ui.exception
    result = ui.session_state["result"]
    assert result.investigation_id != first_id
    assert result.workflow == "deterministic"
    assert {item["status"] for item in result.intelligence} == {
        "rate_limited",
        "timeout",
        "provider_error",
    }
    assert ui.metric[0].value == "Unknown"

    ui.selectbox(key="sample").select("Invalid IP").run()
    ui.button(key="investigate").click().run()
    assert not ui.exception
    assert "IPv4 or IPv6" in ui.error[0].value
    assert not ui.metric


def test_uploaded_authentication_log(monkeypatch):
    """Run an uploaded synthetic log and verify findings and privacy in the dashboard."""
    ui = _dashboard(monkeypatch)
    ui.selectbox(key="kind").select("log").run()
    ui.radio(key="log_source").set_value("Upload file").run()
    sample = (PROJECT_DIR / "samples/auth.log").read_bytes()
    ui.file_uploader(key="log_upload").set_value(
        ("auth.log", sample, "text/plain")
    ).run()
    ui.button(key="investigate").click().run()
    assert not ui.exception
    assert ui.metric[0].value == "75/100"
    result = ui.session_state["result"]
    assert result.log_analysis["parsed_events"] == 7
    assert len(result.log_analysis["findings"]) == 2
    assert result.intelligence == []
    assert "demo-admin" not in repr(result)
    assert result.selected_skills == ["log-analysis", "incident-reporting"]

    ui.checkbox(key="enrich_logs").check().run()
    ui.radio(key="mode").set_value("live").run()
    assert not ui.exception
    assert not ui.checkbox(key="enrich_logs").value
    assert not ui.metric
