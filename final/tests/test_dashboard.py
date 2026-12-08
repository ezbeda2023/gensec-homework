"""Exercise the dashboard and its actual offline agent and MCP integrations."""

import json

from streamlit.delta_generator import DeltaGenerator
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
    downloads = {}
    download_button = DeltaGenerator.download_button

    def capture(self, label, data, file_name, mime, **kwargs):
        """Record the bytes and metadata provided to the real download widget."""
        downloads[label] = (data, file_name, mime)
        return download_button(self, label, data, file_name, mime, **kwargs)

    monkeypatch.setattr(DeltaGenerator, "download_button", capture)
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
    markdown, md_name, md_type = downloads["Download Markdown"]
    payload, json_name, json_type = downloads["Download JSON"]
    data = json.loads(payload)
    assert (md_name, md_type) == (f"threatlens-{first_id[:8]}.md", "text/markdown")
    assert (json_name, json_type) == (
        f"threatlens-{first_id[:8]}.json",
        "application/json",
    )
    assert markdown.rstrip() in [item.value for item in ui.markdown]
    assert data["investigation_id"] == first_id and data["risk"]["score"] == 55
    assert "strongest provider" in markdown
    assert r"calculate\_risk\_score" in markdown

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


def test_conflicting_and_unsupported_samples(monkeypatch):
    """Make conflicting partial results and unsupported logs visible in both views."""
    ui = _dashboard(monkeypatch)
    ui.selectbox(key="sample").select("Conflicting evidence").run()
    ui.button(key="investigate").click().run()
    assert not ui.exception
    assert [metric.value for metric in ui.metric] == ["55/100", "High", "Low"]
    assert any(
        "Some investigation steps could not complete" in item.value
        for item in ui.warning
    )
    assert any("lowers confidence" in item.value for item in ui.markdown)
    assert any("rate limited" in item.value for item in ui.markdown)

    ui.selectbox(key="sample").select("Unsupported log format").run()
    ui.button(key="investigate").click().run()
    assert not ui.exception
    assert ui.metric[0].value == "Unknown"
    result = ui.session_state["result"]
    assert result.log_analysis["status"] == "unsupported_log_format"
    assert result.log_analysis["skipped_lines"] == 1
    assert result.intelligence == []
    assert any("supported authentication format" in item.value for item in ui.markdown)
