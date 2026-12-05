"""Markdown / JSON / SARIF reports for authz findings."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gqlstrike.core.authz import AuthzReport, CoverageGap
from gqlstrike.types import AuthzFinding


def _version() -> str:
    try:
        from gqlstrike import __version__

        return str(__version__)
    except Exception:  # noqa: BLE001
        return "0.0.0"


def export_authz_json(report: AuthzReport, path: Path) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "GQLStrike",
        "mode": "authz",
        "version": _version(),
        "metadata": report.metadata,
        "identities": report.identities,
        "paths": [
            {
                "path_id": p.path_id,
                "kind": p.kind,
                "target_type": p.target_type,
                "root_field": p.root_field,
            }
            for p in report.paths
        ],
        "coverage": [{"reason": c.reason, "detail": c.detail} for c in report.coverage],
        "findings": report.findings,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def export_authz_markdown(report: AuthzReport, path: Path) -> None:
    lines: list[str] = []
    url = report.metadata.get("url", "")
    lines.append("# GQLStrike authz report")
    lines.append("")
    lines.append(f"- Generated: {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"- Tool: GQLStrike {_version()} (authz)")
    lines.append(f"- Target: `{url}`")
    lines.append(f"- Identities: {', '.join(report.identities)}")
    lines.append(
        f"- Paths discovered: {report.metadata.get('path_count')} "
        f"(cross-testable: {report.metadata.get('testable_path_count')})"
    )
    lines.append("")
    lines.append("> Authorized testing only. Use only on systems you own or have "
                 "explicit written permission to assess.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    leaks = [f for f in report.findings if f.get("outcome") in {"LEAK_OBJECT", "LEAK_FIELD"}]
    lines.append(f"- Findings: **{len(leaks)}** authorization leak(s)")
    by_cat: dict[str, int] = {}
    for f in leaks:
        by_cat[f.get("category", "?")] = by_cat.get(f.get("category", "?"), 0) + 1
    for k, v in sorted(by_cat.items()):
        lines.append(f"  - {k}: {v}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not leaks:
        lines.append("No confirmed BOLA/BOPLA leaks in this run.")
        lines.append("")
    for f in leaks:
        lines.append(f"### [{f.get('severity')}] {f.get('title')}")
        lines.append("")
        lines.append(f"- ID: `{f.get('id')}`")
        lines.append(f"- Category: `{f.get('category')}` / {f.get('owasp')}")
        lines.append(f"- Confidence: {f.get('confidence')} · CVSS-like: {f.get('cvss_score')}")
        lines.append(f"- Path: `{f.get('path_id')}` ({f.get('path_kind')})")
        lines.append(f"- Object: type=`{f.get('id_type')}` id=`{f.get('object_id')}`")
        if f.get("leaked_sensitive_fields"):
            lines.append(
                "- Sensitive fields: "
                + ", ".join(f"`{x}`" for x in f["leaked_sensitive_fields"])
            )
        lines.append("")
        lines.append(f.get("description") or "")
        lines.append("")
        lines.append("#### Evidence")
        lines.append("")
        for ev in f.get("evidence") or []:
            lines.append(f"**Phase `{ev.get('phase')}`** — identity `{ev.get('identity')}` "
                         f"— HTTP {ev.get('status')}")
            lines.append("")
            lines.append("Request headers (masked):")
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(ev.get("request_headers") or {}, indent=2))
            lines.append("```")
            lines.append("")
            lines.append("Query:")
            lines.append("")
            lines.append("```graphql")
            lines.append(ev.get("query") or "")
            lines.append("```")
            lines.append("")
            lines.append("Variables:")
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(ev.get("variables") or {}, indent=2))
            lines.append("```")
            lines.append("")
            lines.append("Response (truncated):")
            lines.append("")
            lines.append("```json")
            lines.append(ev.get("response_body") or "")
            lines.append("```")
            lines.append("")
            lines.append("curl (masked):")
            lines.append("")
            lines.append("```bash")
            lines.append(ev.get("curl") or "")
            lines.append("```")
            lines.append("")
            lines.append("Raw HTTP (masked, Burp-importable):")
            lines.append("")
            lines.append("```http")
            lines.append(ev.get("raw_http") or "")
            lines.append("```")
            lines.append("")
        lines.append("#### Remediation")
        lines.append("")
        lines.append(f.get("remediation") or "")
        lines.append("")

    lines.append("## Coverage gaps")
    lines.append("")
    if not report.coverage:
        lines.append("No coverage gaps recorded.")
    else:
        lines.append(
            "The following were **not fully tested**. An empty findings list does "
            "not mean the API is free of authorization bugs."
        )
        lines.append("")
        for c in report.coverage:
            lines.append(f"- `{c.reason}`: {c.detail}")
    lines.append("")
    lines.append("## Path inventory")
    lines.append("")
    for p in report.paths:
        lines.append(f"- `{p.path_id}` ({p.kind}) → `{p.target_type}`")
    lines.append("")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def export_authz_sarif(report: AuthzReport, path: Path) -> None:
    """Minimal SARIF 2.1.0 export for authz leaks."""
    rules = {
        "bola": {
            "id": "bola",
            "name": "BrokenObjectLevelAuthorization",
            "shortDescription": {"text": "Broken Object Level Authorization"},
            "fullDescription": {
                "text": "An identity could read another identity's object via a GraphQL path."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "api1", "bola"]},
        },
        "bopla": {
            "id": "bopla",
            "name": "BrokenObjectPropertyLevelAuthorization",
            "shortDescription": {"text": "Broken Object Property Level Authorization"},
            "fullDescription": {
                "text": "Sensitive fields were exposed through an alternate GraphQL path."
            },
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "api3", "bopla"]},
        },
    }
    results = []
    for f in report.findings:
        if f.get("outcome") not in {"LEAK_OBJECT", "LEAK_FIELD"}:
            continue
        cat = f.get("category") or "bola"
        results.append(
            {
                "ruleId": cat,
                "level": "error",
                "message": {"text": f.get("title") or ""},
                "properties": {
                    "path_id": f.get("path_id"),
                    "attacker": f.get("attacker"),
                    "victim": f.get("victim"),
                    "object_id": f.get("object_id"),
                    "id_type": f.get("id_type"),
                    "outcome": f.get("outcome"),
                    "cvss_score": f.get("cvss_score"),
                },
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "GQLStrike",
                        "version": _version(),
                        "informationUri": "https://github.com/aitkhouya/gqlstrike",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
