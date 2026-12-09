"""Response analysis, heuristic CVSS, and confidence scoring."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from gqlstrike.types import Confidence, Finding, Severity

_VERBOSE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sql syntax", re.I), "SQL error text"),
    (re.compile(r"postgresql|mysql|sqlite|ora-\d|mssql", re.I), "Database fingerprint"),
    (re.compile(r"stack trace|at\s+\w+\.\w+\(", re.I), "Stack trace"),
    (re.compile(r"/var/www|/home/|c:\\\\", re.I), "Filesystem path"),
    (re.compile(r"internal server error", re.I), "Generic internal error"),
    (re.compile(r"graphql validation failed", re.I), "Verbose GraphQL validation"),
]

_CATEGORY_CVSS: dict[str, tuple[float, float]] = {
    "introspection": (5.3, 0.5),
    "idor": (7.5, 0.7),
    "bola": (7.5, 0.7),
    "mass_assignment": (6.5, 0.6),
    "auth_bypass": (8.1, 0.8),
    "batching": (5.3, 0.5),
    "information_disclosure": (6.0, 0.6),
    "injection": (8.6, 0.9),
    "rate_limit": (4.0, 0.4),
    "graphql_misconfiguration": (5.0, 0.5),
    "field_suggestions": (3.1, 0.2),
}


def _clamp_cvss(x: float) -> float:
    return max(0.0, min(10.0, round(x, 1)))


def _confidence_from_signals(strong: int, weak: int) -> Confidence:
    score = strong * 2 + weak
    if score >= 4:
        return "high"
    if score >= 2:
        return "medium"
    return "low"


def _severity_from_cvss(cvss: float) -> Severity:
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss >= 0.1:
        return "LOW"
    return "INFO"


def heuristic_cvss(category: str, modifiers: dict[str, Any] | None = None) -> float:
    """Compute a heuristic CVSS-like score (0–10) from category and modifiers."""
    base, var = _CATEGORY_CVSS.get(category, (5.0, 0.5))
    m = modifiers or {}
    score = base
    if m.get("confirmed_data_leak"):
        score += 1.2
    if m.get("auth_context_changed"):
        score += 1.0
    if m.get("large_response_delta"):
        score += 0.5
    if m.get("verbose_error"):
        score += 0.4
    key = json.dumps([category, sorted(m.items())], sort_keys=True)
    h = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    jitter = (h % 1000) / 1000.0 * var - var / 2
    return _clamp_cvss(score + jitter)


def compare_responses(
    baseline_size: int,
    baseline_body: str,
    test_size: int,
    test_body: str,
) -> dict[str, Any]:
    """Compare two JSON/text bodies for size and structural hints."""
    delta = test_size - baseline_size
    ratio = (test_size / baseline_size) if baseline_size > 0 else 1.0
    leak_suspect = delta > max(200, baseline_size * 0.25) and test_size > baseline_size

    struct_diff = False
    try:
        bj = json.loads(baseline_body)
        tj = json.loads(test_body)
        struct_diff = type(bj) != type(tj) or (
            isinstance(bj, dict) and isinstance(tj, dict) and set(bj.keys()) != set(tj.keys())
        )
    except json.JSONDecodeError:
        pass

    return {
        "size_delta": delta,
        "size_ratio": ratio,
        "leak_suspect": leak_suspect,
        "structural_difference": struct_diff,
    }


def has_data(body: Any) -> bool:
    """True when a GraphQL response carries at least one non-null value under `data`."""
    if not isinstance(body, dict):
        return False
    data = body.get("data")
    return isinstance(data, dict) and any(v is not None for v in data.values())


def operation_succeeded(body: Any) -> bool:
    """True when a GraphQL response has non-null data and no `errors`."""
    if not isinstance(body, dict):
        return False
    errs = body.get("errors")
    return has_data(body) and not (isinstance(errs, list) and errs)


def analyze_graphql_errors(errors: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Flag verbose GraphQL errors that may leak implementation details."""
    findings: list[dict[str, Any]] = []
    if not errors:
        return findings
    for err in errors:
        msg = str(err.get("message", ""))
        for pat, label in _VERBOSE_PATTERNS:
            if pat.search(msg):
                findings.append(
                    {
                        "label": label,
                        "message_snippet": msg[:500],
                        "extensions": err.get("extensions"),
                    }
                )
                break
    return findings


def build_finding(
    title: str,
    category: str,
    description: str,
    evidence: str,
    remediation: str,
    *,
    modifiers: dict[str, Any] | None = None,
    owasp: str | None = None,
) -> Finding:
    """Construct a Finding with CVSS and confidence from heuristics."""
    mods = dict(modifiers or {})
    cvss = heuristic_cvss(category, mods)
    sev = _severity_from_cvss(cvss)

    strong = int(mods.get("confirmed_data_leak", False))
    strong += int(mods.get("verbose_error", False))
    weak = int(mods.get("large_response_delta", False))
    weak += int(mods.get("structural_difference", False))
    conf = _confidence_from_signals(strong, weak)

    fid = hashlib.sha256(f"{title}|{evidence[:200]}".encode()).hexdigest()[:12]
    out: Finding = {
        "id": fid,
        "title": title,
        "severity": sev,
        "confidence": conf,
        "cvss_score": cvss,
        "category": category,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
    }
    if owasp:
        out["owasp"] = owasp
    return out


def analyze_introspection_exposed(enabled: bool) -> list[Finding]:
    """Report if introspection returned schema data (full or partial)."""
    if not enabled:
        return []
    return [
        build_finding(
            title="GraphQL schema exposed via introspection",
            category="graphql_misconfiguration",
            description="Introspection returned `__schema` data (full dump or partial), "
            "which aids attackers in crafting targeted queries.",
            evidence="Introspection query produced schema types/fields in the response",
            remediation="Disable introspection in production or gate behind auth; use persisted queries.",
            modifiers={"verbose_error": False},
            owasp="API8:2023 — Security Misconfiguration",
        )
    ]


def analyze_suggestions_enabled(
    *,
    introspection_enabled: bool,
    method: str | None,
    suggested_fields: list[str] | None,
) -> list[Finding]:
    """
    Report when introspection is disabled but the server still returns
    "Did you mean …" field suggestions (schema can be rebuilt by typos).
    """
    if introspection_enabled:
        return []
    fields = [f for f in (suggested_fields or []) if isinstance(f, str) and f]
    if not fields:
        return []
    if method not in {None, "suggestion_enumeration", "partial", "unknown"}:
        # Full introspection already covers schema exposure.
        return []
    sample = ", ".join(fields[:12])
    more = f" (+{len(fields) - 12} more)" if len(fields) > 12 else ""
    return [
        build_finding(
            title="Introspection disabled but field suggestions enabled",
            category="field_suggestions",
            description=(
                "The GraphQL endpoint refuses introspection, yet validation errors "
                "include 'Did you mean …' hints. An attacker can rebuild large parts "
                "of the schema by probing typos."
            ),
            evidence=f"method={method}; suggested_fields={sample}{more}",
            remediation=(
                "Disable field suggestions in production (GraphQL.js "
                "NoSchemaIntrospectionCustomRule alone is not enough; strip or "
                "disable didYouMean / suggestion middleware)."
            ),
            modifiers={"verbose_error": True},
            owasp="API8:2023 — Security Misconfiguration",
        )
    ]


def aggregate_findings(*groups: list[Finding]) -> list[Finding]:
    """Merge finding lists and dedupe by id."""
    seen: set[str] = set()
    out: list[Finding] = []
    for g in groups:
        for f in g:
            if f["id"] in seen:
                continue
            seen.add(f["id"])
            out.append(f)
    out.sort(key=lambda x: (-x["cvss_score"], x["severity"]))
    return out
