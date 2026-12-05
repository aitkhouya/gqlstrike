"""Shared type definitions for GQLStrike."""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from typing_extensions import NotRequired


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Confidence = Literal["high", "medium", "low"]


class Finding(TypedDict):
    """A single security finding."""

    id: str
    title: str
    severity: Severity
    confidence: Confidence
    cvss_score: float
    category: str
    description: str
    evidence: str
    remediation: str
    owasp: NotRequired[str]


class ScanContext(TypedDict, total=False):
    """Metadata passed through the scan pipeline."""

    url: str
    baseline_response_size: int
    graphql_errors: list[dict[str, Any]]


class GraphQLErrorItem(TypedDict, total=False):
    """Subset of GraphQL error object."""

    message: str
    locations: list[dict[str, int]]
    path: list[str | int]
    extensions: dict[str, Any]


class IntrospectionResult(TypedDict, total=False):
    """Result of introspection or suggestion-based enumeration."""

    success: bool
    schema: dict[str, Any]
    raw_response: dict[str, Any]
    method: Literal["introspection", "suggestion_enumeration", "partial"]
    discovered_types: list[str]
    discovered_fields: list[str]
    errors: list[str]


class Identity(TypedDict, total=False):
    """A named authorization identity (a set of HTTP headers)."""

    name: str
    headers: dict[str, str]
    anonymous: bool


class AuthzPhaseEvidence(TypedDict, total=False):
    """One request/response phase kept as replayable proof."""

    phase: str  # e.g. "victim-baseline", "attacker-cross", "anonymous", "control"
    identity: str
    query: str
    variables: dict[str, Any]
    status: int
    request_headers: dict[str, str]  # secrets already masked
    response_body: str  # truncated if needed
    curl: str
    raw_http: str


class AuthzFinding(TypedDict, total=False):
    """A single authorization finding on one path between two identities."""

    id: str
    title: str
    severity: Severity
    confidence: Confidence
    cvss_score: float
    category: str  # "bola" | "bopla"
    owasp: str
    outcome: str  # see gqlstrike.core.authz_classify.Outcome
    attacker: str
    victim: str
    id_type: str
    object_id: str
    path_id: str
    path_kind: str  # direct | node | nodes | nested
    leaked_fields: list[str]
    leaked_sensitive_fields: list[str]
    description: str
    evidence: list[AuthzPhaseEvidence]
    remediation: str
