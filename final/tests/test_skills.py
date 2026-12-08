"""Verify ThreatLens selects trusted instructions for the investigation context."""

import pytest

import skill_loader
from skill_loader import SkillLoadError, load_skills, skill_context


@pytest.mark.parametrize("kind", ["ip", "domain", "url", "hash"])
def test_select_indicator_skills(kind, tmp_path, monkeypatch):
    """Resolve project instructions independently of the current working directory."""
    monkeypatch.chdir(tmp_path)
    skills = load_skills(kind)
    assert tuple(skill.name for skill in skills) == (
        "threat-intelligence",
        "incident-reporting",
    )
    context = skill_context(skills)
    assert all(skill.instructions in context for skill in skills)
    assert "check_otx" in context
    assert "calculate_risk_score" in context
    assert "analyze_auth_logs" not in context


def test_log_enrichment_requires_host_decision():
    """Load passive lookup instructions only after the host permits log enrichment."""
    local = load_skills("log")
    enriched = load_skills("log", enrich_log_indicators=True)
    assert tuple(skill.name for skill in local) == (
        "log-analysis",
        "incident-reporting",
    )
    assert tuple(skill.name for skill in enriched) == (
        "log-analysis",
        "threat-intelligence",
        "incident-reporting",
    )
    local_context = skill_context(local)
    assert "analyze_auth_logs" in local_context
    assert "check_otx" not in local_context
    assert "check_otx" in skill_context(enriched)


def test_kind_does_not_accept_paths():
    """Reject file names and unvalidated investigation types."""
    with pytest.raises(ValueError, match="validated"):
        load_skills("../incident_reporting")


@pytest.mark.parametrize(
    "content",
    [
        None,
        "missing metadata",
        "---\nname: log-analysis\ndescription: Description\n---\n\nInstructions",
        "---\nname: threat-intelligence\ndescription: Description\n---\n  ",
    ],
)
def test_corrupt_or_missing_skill_is_reported(content, tmp_path, monkeypatch):
    """Detect absent files, mismatched metadata, and empty instructions."""
    folder = tmp_path / "skills" / "threat_intelligence"
    folder.mkdir(parents=True)
    if content is not None:
        (folder / "SKILL.md").write_text(content, encoding="utf-8")
    monkeypatch.setattr(skill_loader, "PROJECT_DIR", tmp_path)
    with pytest.raises(SkillLoadError, match="threat_intelligence"):
        load_skills("ip")
