"""Named identities, secret masking, and GraphQL transport for authz."""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from gqlstrike.types import Identity

logger = logging.getLogger(__name__)

_SENSITIVE_HEADER_NAMES = re.compile(
    r"(authorization|cookie|set-cookie|x-api-key|api-key|x-auth|token|secret|password)",
    re.I,
)
_TOKENISH = re.compile(
    r"(Bearer\s+)([A-Za-z0-9._\-+=/]{8,})|"
    r"(eyJ[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*)|"
    r"(session[_-]?\w*=)([^\s;]{8,})",
    re.I,
)


def parse_header_line(line: str) -> tuple[str, str]:
    """Parse ``Name: value`` into a (name, value) pair."""
    if ":" not in line:
        raise ValueError(f"Header must look like 'Name: value', got: {line!r}")
    name, _, val = line.partition(":")
    name = name.strip()
    if not name:
        raise ValueError(f"Empty header name in: {line!r}")
    return name, val.strip()


def parse_identity_option(spec: str) -> Identity:
    """
    Parse ``name=Header: value`` or ``name=Authorization: Bearer …``.

    Only the first ``=`` separates the identity name from the header line so
    values may contain ``=``.
    """
    if "=" not in spec:
        raise ValueError(
            "Identity must look like 'name=Header: value' "
            f"(got {spec!r})"
        )
    name, _, rest = spec.partition("=")
    name = name.strip()
    if not name:
        raise ValueError("Identity name must not be empty")
    h_name, h_val = parse_header_line(rest)
    return {
        "name": name,
        "headers": {h_name: h_val},
        "anonymous": False,
    }


def merge_identity_headers(
    identity: Identity,
    common: dict[str, str] | None = None,
) -> dict[str, str]:
    """Combine shared headers with identity-specific ones (identity wins)."""
    out = dict(common or {})
    for k, v in (identity.get("headers") or {}).items():
        out[k] = v
    return out


def mask_secret(value: str) -> str:
    """Mask Bearer tokens, JWTs, and session cookies while keeping a short prefix."""

    def _repl(m: re.Match[str]) -> str:
        if m.group(1):  # Bearer …
            token = m.group(2)
            keep = min(4, len(token))
            return f"{m.group(1)}{token[:keep]}…[REDACTED]"
        if m.group(3):  # JWT
            jwt = m.group(3)
            return f"{jwt[:12]}…[REDACTED]"
        # session cookie
        return f"{m.group(4)}…[REDACTED]"

    return _TOKENISH.sub(_repl, value)


def mask_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers with sensitive values masked."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        if _SENSITIVE_HEADER_NAMES.search(k):
            out[k] = mask_secret(v)
        else:
            out[k] = mask_secret(v)
    return out


def make_anonymous(name: str = "anon") -> Identity:
    """Identity with no auth headers (for the public-object control)."""
    return {"name": name, "headers": {}, "anonymous": True}


def build_curl(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    masked: bool = True,
) -> str:
    """Build a one-line curl command (secrets masked by default)."""
    hdrs = mask_headers(headers) if masked else headers
    parts = [f"curl -sS -X POST {json.dumps(url)}"]
    for k, v in hdrs.items():
        parts.append(f"-H {json.dumps(f'{k}: {v}')}")
    if "Content-Type" not in {k.title() for k in hdrs}:
        parts.append('-H "Content-Type: application/json"')
    parts.append(f"-d {json.dumps(json.dumps(body, separators=(',', ':')))}")
    return " ".join(parts)


def build_raw_http(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    masked: bool = True,
) -> str:
    """Build a raw HTTP/1.1 request suitable for import into Burp Repeater."""
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host = parsed.netloc
    hdrs = mask_headers(headers) if masked else dict(headers)
    payload = json.dumps(body, indent=2)
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {host}",
        "Content-Type: application/json",
    ]
    for k, v in hdrs.items():
        if k.lower() in {"host", "content-type", "content-length"}:
            continue
        lines.append(f"{k}: {v}")
    lines.append(f"Content-Length: {len(payload.encode('utf-8'))}")
    lines.append("")
    lines.append(payload)
    return "\n".join(lines)


async def post_graphql(
    client: httpx.AsyncClient,
    url: str,
    query: str,
    *,
    variables: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    operation_name: str | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """
    POST a GraphQL document.

    Returns ``(status, parsed_json_or_None, raw_text)``.
    """
    body: dict[str, Any] = {"query": query}
    if variables is not None:
        body["variables"] = variables
    if operation_name:
        body["operationName"] = operation_name
    hdrs = dict(headers or {})
    if "Content-Type" not in {k.title() for k in hdrs}:
        hdrs["Content-Type"] = "application/json"
    try:
        r = await client.post(url, json=body, headers=hdrs)
    except httpx.HTTPError as e:
        logger.warning("HTTP error during GraphQL request: %s", e)
        return 0, None, str(e)
    text = r.text
    try:
        parsed = json.loads(text)
        data = parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        data = None
    return r.status_code, data, text


async def post_as_identity(
    client: httpx.AsyncClient,
    url: str,
    identity: Identity,
    query: str,
    *,
    variables: dict[str, Any] | None = None,
    common_headers: dict[str, str] | None = None,
    operation_name: str | None = None,
) -> tuple[int, dict[str, Any] | None, str, dict[str, str]]:
    """
    Send a GraphQL request under one identity.

    Returns ``(status, parsed, raw, request_headers_used)``.
    """
    headers = merge_identity_headers(identity, common_headers)
    status, data, text = await post_graphql(
        client,
        url,
        query,
        variables=variables,
        headers=headers,
        operation_name=operation_name,
    )
    return status, data, text, headers
