"""Export findings to Markdown and JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gqlstrike.types import Finding


def export_json(findings: list[Finding], path: Path, metadata: dict[str, Any] | None = None) -> None:
    """Write findings and metadata as JSON."""
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "GQLStrike",
        "version": _version(),
        "metadata": metadata or {},
        "findings": findings,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_markdown(
    body: str,
    path: Path,
    findings: list[Finding] | None = None,
) -> None:
    """Write Markdown report (typically AI or template body)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        f.write(body)
        if findings:
            f.write("\n\n---\n\n## Appendix: Machine-readable summary\n\n")
            f.write(f"- Total findings: {len(findings)}\n")


def _version() -> str:
    try:
        from gqlstrike import __version__

        return str(__version__)
    except Exception:
        return "0.0.0"
