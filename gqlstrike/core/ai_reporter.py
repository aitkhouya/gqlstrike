"""LLM-assisted report generation via Ollama with template fallback."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from gqlstrike.types import Finding

logger = logging.getLogger(__name__)

OLLAMA_URL_DEFAULT = "http://localhost:11434/api/generate"
OLLAMA_MODEL_DEFAULT = "qwen2.5-coder:7b"


async def generate_ai_markdown(
    findings: list[Finding],
    target_url: str,
    *,
    ollama_url: str = OLLAMA_URL_DEFAULT,
    model: str = OLLAMA_MODEL_DEFAULT,
    timeout: float = 120.0,
) -> str:
    """
    Call Ollama `/api/generate` with findings JSON.
    Returns structured Markdown with OWASP references; falls back on failure.
    """
    payload = {
        "model": model,
        "prompt": _build_prompt(findings, target_url),
        "stream": False,
        "options": {"temperature": 0.2},
    }
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.post(ollama_url, json=payload)
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, json.JSONDecodeError, ValueError) as e:
        logger.warning("Ollama unavailable or error: %s — using template report", e)
        return template_markdown_report(findings, target_url)

    text = ""
    if isinstance(data, dict):
        text = str(data.get("response", "") or "")
    if not text.strip():
        logger.warning("Empty Ollama response — using template report")
        return template_markdown_report(findings, target_url)

    if "## Executive Summary" not in text and "# " not in text[:80]:
        # Model returned prose without headings — wrap lightly
        return _wrap_ollama_output(text, findings, target_url)

    return text


def _build_prompt(findings: list[Finding], target_url: str) -> str:
    findings_json = json.dumps(findings, indent=2)
    return f"""You are a senior application security engineer writing a GraphQL assessment report.

Target URL: {target_url}

Findings (JSON):
{findings_json}

Write a professional Markdown report with EXACTLY these sections and headings:

## Executive Summary
(2-4 sentences for leadership)

## Technical Details
(For each finding: title, severity, CVSS, confidence, category, evidence summary)

## Remediation Advice
(Prioritized, actionable steps)

## OWASP API Security References
(Map findings to OWASP API Security Top 10 2023 where applicable)

Use tables where helpful. Do not fabricate CVEs. If findings are empty, state that no issues were detected by automated checks.
"""


def _wrap_ollama_output(body: str, findings: list[Finding], target_url: str) -> str:
    header = f"# GQLStrike AI Report\n\n**Target:** `{target_url}`\n\n"
    stats = f"**Findings count:** {len(findings)}\n\n---\n\n"
    return header + stats + "## Model output\n\n" + body.strip() + "\n"


def template_markdown_report(findings: list[Finding], target_url: str) -> str:
    """Deterministic Markdown when Ollama is unreachable."""
    lines: list[str] = [
        "# GQLStrike Security Report",
        "",
        "> Generated in template mode (Ollama unavailable or disabled).",
        "",
        f"**Target:** `{target_url}`",
        "",
        "## Executive Summary",
        "",
    ]
    if not findings:
        lines.append(
            "Automated checks did not produce security findings. "
            "This does not guarantee absence of vulnerabilities."
        )
    else:
        crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in findings if f["severity"] == "HIGH")
        lines.append(
            f"The assessment recorded **{len(findings)}** finding(s): "
            f"{crit} CRITICAL, {high} HIGH (by automated severity heuristics). "
            "Validate each item manually before remediation planning."
        )
    lines.extend(["", "## Technical Details", ""])
    if not findings:
        lines.append("_No findings._")
    else:
        lines.append("| ID | Severity | CVSS | Confidence | Title |")
        lines.append("|---|----------|------|-------------|-------|")
        for f in findings:
            lines.append(
                f"| `{f['id']}` | {f['severity']} | {f['cvss_score']} | "
                f"{f['confidence']} | {f['title']} |"
            )
        lines.extend(["", "### Evidence excerpts", ""])
        for f in findings[:20]:
            lines.append(f"#### {f['title']}")
            lines.append("")
            lines.append("```")
            lines.append(f["evidence"][:4000])
            lines.append("```")
            lines.append("")
    lines.extend(
        [
            "## Remediation Advice",
            "",
            "- Disable GraphQL introspection in production unless required.",
            "- Enforce object-level and field-level authorization in every resolver.",
            "- Use persisted queries or allow-lists for production clients.",
            "- Rate-limit and authenticate batch endpoints.",
            "- Avoid verbose errors; log details server-side only.",
            "",
            "## OWASP API Security References",
            "",
            "- [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-api0-2023-broken-object-level-authorization/)",
            "",
        ]
    )
    return "\n".join(lines)
