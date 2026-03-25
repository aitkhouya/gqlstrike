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
