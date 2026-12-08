"""Select and load repository-owned instructions for validated investigations."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from config import PROJECT_DIR
from validation import IndicatorKind

InvestigationKind = IndicatorKind | Literal["log"]
_HEADER = re.compile(r"---\nname: ([a-z0-9-]+)\ndescription: ([^\n]+)\n---\n")


class SkillLoadError(RuntimeError):
    """Indicate a missing or malformed checked-in skill."""


@dataclass(frozen=True)
class Skill:
    """Name for the execution trace and instructions for the model context."""

    name: str
    description: str
    instructions: str


def _read_skill(folder: str) -> Skill:
    """Read the project's two-field YAML header and Markdown body."""
    try:
        content = (PROJECT_DIR / "skills" / folder / "SKILL.md").read_text(
            encoding="utf-8"
        )
    except (OSError, UnicodeError) as error:
        raise SkillLoadError(f"Unable to read the {folder} skill.") from error
    header = _HEADER.match(content)
    if header and header[1] == folder.replace("_", "-"):
        instructions = content[header.end() :].strip()
        description = header[2].strip()
        if instructions and description:
            return Skill(header[1], description, instructions)
    raise SkillLoadError(
        f"The {folder} skill has invalid metadata or empty instructions."
    )


def load_skills(
    kind: InvestigationKind, *, enrich_log_indicators: bool = False
) -> tuple[Skill, ...]:
    """Select skills by validated type and a host-approved log enrichment decision."""
    if kind == "log":
        folders = (
            ("log_analysis", "threat_intelligence")
            if enrich_log_indicators
            else ("log_analysis",)
        )
    elif kind in ("ip", "domain", "url", "hash"):
        folders = ("threat_intelligence",)
    else:
        raise ValueError("Select a validated indicator or log investigation type.")
    return tuple(_read_skill(folder) for folder in (*folders, "incident_reporting"))


def skill_context(skills: Sequence[Skill]) -> str:
    """Format selected instructions for inclusion in the agent's system context."""
    return "\n\n".join(f"## {skill.name}\n\n{skill.instructions}" for skill in skills)
