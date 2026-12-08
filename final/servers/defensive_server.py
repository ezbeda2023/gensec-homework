"""Expose ThreatLens local analysis through the official stdio MCP transport."""

from mcp.server.fastmcp import FastMCP

import defensive_analysis
import defensive_scoring

_MAX_SCORE_ENTRIES = 200


def create_server() -> FastMCP:
    """Register local defensive tools. The server uses no network credentials."""
    server = FastMCP("ThreatLens Defensive Analysis")

    @server.tool(structured_output=True)
    def extract_indicators(text: str) -> dict[str, object]:
        """Extract up to 50 distinct IPs, DNS names, HTTP(S) URLs, and file hashes."""
        return defensive_analysis.extract_indicators(text)

    @server.tool(structured_output=True)
    def analyze_auth_logs(text: str) -> dict[str, object]:
        """Analyze ISO-timestamped OpenSSH or JSONL locally for authentication patterns."""
        return defensive_analysis.analyze_auth_logs(text)

    @server.tool(structured_output=True)
    def calculate_risk_score(
        intelligence: list[dict], log_findings: list[dict], simulated: bool
    ) -> dict[str, object]:
        """Score observed provider results and local findings for the chosen mode."""
        if (
            len(intelligence) > _MAX_SCORE_ENTRIES
            or len(log_findings) > _MAX_SCORE_ENTRIES
        ):
            raise ValueError(
                "Provide at most 200 intelligence results and 200 log findings."
            )
        return defensive_scoring.calculate_risk_score(
            intelligence, log_findings, simulated
        )

    @server.tool(structured_output=True)
    def recommend_actions(risk: dict) -> dict[str, object]:
        """Suggest read-only defensive review steps from a calculated risk result."""
        return {"actions": defensive_scoring.recommend_actions(risk)}

    return server


if __name__ == "__main__":
    create_server().run(transport="stdio")
