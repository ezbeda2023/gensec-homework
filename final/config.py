"""Load ThreatLens settings without printing credentials or requiring API access."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

PROJECT_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Settings:
    """Optional credentials for passive intelligence and the LLM workflow."""

    openai_api_key: str = field(default="", repr=False)
    openai_model: str = ""
    virustotal_api_key: str = field(default="", repr=False)
    abuseipdb_api_key: str = field(default="", repr=False)
    otx_api_key: str = field(default="", repr=False)

    @property
    def missing_llm_settings(self) -> tuple[str, ...]:
        """Identify which environment variables enable the LLM workflow."""
        return tuple(
            name
            for name, value in (
                ("OPENAI_API_KEY", self.openai_api_key),
                ("OPENAI_MODEL", self.openai_model),
            )
            if not value
        )


def load_settings(env_file: Path | None = None) -> Settings:
    """Read final/.env by default and give process variables precedence."""
    values = dotenv_values(
        env_file if env_file is not None else PROJECT_DIR / ".env",
        interpolate=False,
    )

    def read(name: str) -> str:
        """Return a trimmed value with an empty default."""
        return (os.environ.get(name, values.get(name)) or "").strip()

    return Settings(
        openai_api_key=read("OPENAI_API_KEY"),
        openai_model=read("OPENAI_MODEL"),
        virustotal_api_key=read("VIRUSTOTAL_API_KEY"),
        abuseipdb_api_key=read("ABUSEIPDB_API_KEY"),
        otx_api_key=read("OTX_API_KEY"),
    )
