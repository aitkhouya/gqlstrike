"""GraphQL schema extraction: standard introspection and suggestion-based enumeration."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Final
from urllib.parse import urlparse

import httpx

from gqlstrike.types import IntrospectionResult

logger = logging.getLogger(__name__)

INTROSPECTION_QUERY: Final[str] = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      ...FullType
    }
    directives {
      name
      description
      locations
      args {
        ...InputValue
      }
    }
  }
}

fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args {
      ...InputValue
    }
    type {
      ...TypeRef
    }
    isDeprecated
    deprecationReason
  }
  inputFields {
    ...InputValue
  }
  interfaces {
    ...TypeRef
  }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes {
    ...TypeRef
  }
}

fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
      }
    }
  }
}
"""

# graphql-js / graphql-core quote suggestions with ' or ", and may list several.
_SUGGESTION_PATTERN = re.compile(
    r"Did you mean\s+(.+?)(?:\?|$)",
    re.IGNORECASE | re.DOTALL,
)
_NAME_IN_SUGGESTION = re.compile(
    r"""['"]([A-Za-z_][A-Za-z0-9_]*)['"]|\b([A-Za-z_][A-Za-z0-9_]*)\b"""
)


def _parse_suggestions_from_message(message: str) -> list[str]:
    """Extract field/type names from GraphQL 'Did you mean' error messages."""
    out: list[str] = []
    for m in _SUGGESTION_PATTERN.finditer(message):
        chunk = m.group(1)
        for nm in _NAME_IN_SUGGESTION.finditer(chunk):
            name = nm.group(1) or nm.group(2)
            if not name:
                continue
            # Skip filler words from "Did you mean X or Y?"
            if name.lower() in {"or", "did", "you", "mean"}:
                continue
            out.append(name)
    return list(dict.fromkeys(out))


def _graphql_payload(query: str, operation_name: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"query": query}
    if operation_name:
        body["operationName"] = operation_name
    return body


async def _post_graphql(
    client: httpx.AsyncClient,
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any] | list[Any] | None, str]:
    """POST JSON to GraphQL endpoint; handles HTTP 200 with GraphQL errors in body."""
    hdrs = dict(headers or {})
    if "Content-Type" not in {k.title() for k in hdrs}:
        hdrs["Content-Type"] = "application/json"
    try:
        r = await client.post(url, json=payload, headers=hdrs)
    except httpx.HTTPError as e:
        logger.warning("HTTP error during GraphQL request: %s", e)
        return 0, None, str(e)

    text = r.text
    data: dict[str, Any] | list[Any] | None
    try:
        parsed = json.loads(text)
        data = parsed if isinstance(parsed, (dict, list)) else None
    except json.JSONDecodeError:
        data = None

    return r.status_code, data, text


def _extract_schema_from_data(data: dict[str, Any] | list[Any] | None) -> dict[str, Any] | None:
    if data is None or isinstance(data, list):
        return None
    inner = data.get("data")
    if not isinstance(inner, dict):
        return None
    schema = inner.get("__schema")
    if isinstance(schema, dict):
        return schema
    return None


def _graphql_errors(data: dict[str, Any] | list[Any] | None) -> list[dict[str, Any]]:
    if data is None or isinstance(data, list):
        return []
    errs = data.get("errors")
    if isinstance(errs, list):
        return [e for e in errs if isinstance(e, dict)]
    return []


async def run_introspection(
    url: str,
    headers: dict[str, str] | None = None,
    *,
    timeout: float = 60.0,
    proxy: str | None = None,
) -> IntrospectionResult:
    """
    Run full GraphQL introspection. If disabled, fall back to harvesting
    type/field names from suggestion errors.
    """
    limits = httpx.Limits(max_keepalive_connections=20, max_connections=40)
    async with httpx.AsyncClient(timeout=timeout, proxy=proxy, limits=limits) as client:
        status, data, raw_text = await _post_graphql(
            client,
            url,
            _graphql_payload(INTROSPECTION_QUERY.strip()),
            headers,
        )
        errors = _graphql_errors(data if isinstance(data, dict) else None)
        schema = _extract_schema_from_data(data if isinstance(data, dict) else None)

        if schema is not None and not errors:
            return {
                "success": True,
                "schema": schema,
                "raw_response": data if isinstance(data, dict) else {},
                "method": "introspection",
                "discovered_types": [],
                "discovered_fields": [],
                "errors": [],
            }

        err_msgs = [str(e.get("message", "")) for e in errors]
        logger.info(
            "Introspection did not return full schema (status=%s, graphql_errors=%s)",
            status,
            len(errors),
        )

        if schema is not None:
            return {
                "success": True,
                "schema": schema,
                "raw_response": data if isinstance(data, dict) else {},
                "method": "partial",
                "discovered_types": _types_from_schema(schema),
                "discovered_fields": _fields_from_schema(schema),
                "errors": err_msgs,
            }

        discovered_types: set[str] = set()
        discovered_fields: set[str] = set()
        for root in ("Query", "Mutation", "Subscription"):
            discovered_types.add(root)
            sug = await _harvest_suggestions(client, url, headers, root)
            discovered_fields.update(sug)

        _, probe_data, _ = await _post_graphql(
            client,
            url,
            _graphql_payload("query { __gqlstrike_invalid_probe { id } }"),
            headers,
        )
        if isinstance(probe_data, dict):
            for e in _graphql_errors(probe_data):
                msg = str(e.get("message", ""))
                discovered_fields.update(_parse_suggestions_from_message(msg))

        _, tn_data, _ = await _post_graphql(
            client,
            url,
            _graphql_payload("query { __typename }"),
            headers,
        )
        if isinstance(tn_data, dict) and tn_data.get("data"):
            logger.debug("__typename probe returned data")

        partial_schema: dict[str, Any] = {
            "queryType": {"name": "Query"},
            "types": [{"name": n, "kind": "OBJECT"} for n in sorted(discovered_types)],
        }

        return {
            "success": len(discovered_fields) > 0 or len(discovered_types) > 0,
            "schema": partial_schema,
            "raw_response": data if isinstance(data, dict) else {"raw": raw_text[:2000]},
            "method": "suggestion_enumeration",
            "discovered_types": sorted(discovered_types),
            "discovered_fields": sorted(discovered_fields),
            "errors": err_msgs or ["Introspection failed; used suggestion enumeration"],
        }


# Typo-like probes: graphql-js only suggests names that are close in edit
# distance. A long random __invalidField_… never triggers "Did you mean".
_SUGGESTION_PROBES = (
    "queryz",
    "mee",
    "nodee",
    "userz",
    "invoicez",
    "mutationz",
    "q",
    "m",
    "u",
    "n",
)


async def _harvest_suggestions(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str] | None,
    root_name: str,
) -> list[str]:
    """Trigger 'Did you mean' errors with typo-like probes against a root type."""
    found: list[str] = []
    # Keep one obviously-invalid probe for completeness, then typo probes.
    probes = [f"__invalidField_{root_name}_gqlstrike__"] + list(_SUGGESTION_PROBES)
    for fake in probes:
        # Root field probe (Query/Mutation). Avoid nested selection so typos of
        # scalar-ish fields still parse far enough to emit suggestions.
        q = f"query {{ {fake} }}"
        if root_name == "Mutation":
            q = f"mutation {{ {fake} }}"
        elif root_name == "Subscription":
            q = f"subscription {{ {fake} }}"
        _, pdata, _ = await _post_graphql(client, url, _graphql_payload(q), headers)
        if not isinstance(pdata, dict):
            continue
        for e in _graphql_errors(pdata):
            msg = str(e.get("message", ""))
            found.extend(_parse_suggestions_from_message(msg))
        if found and fake in _SUGGESTION_PROBES:
            # Early exit once we know suggestions are on and have a few names.
            if len(found) >= 3:
                break
    return list(dict.fromkeys(found))


def _types_from_schema(schema: dict[str, Any]) -> list[str]:
    types = schema.get("types")
    if not isinstance(types, list):
        return []
    names: list[str] = []
    for t in types:
        if isinstance(t, dict) and t.get("name"):
            n = t["name"]
            if isinstance(n, str) and not n.startswith("__"):
                names.append(n)
    return names


def _fields_from_schema(schema: dict[str, Any]) -> list[str]:
    out: list[str] = []
    types = schema.get("types")
    if not isinstance(types, list):
        return out
    for t in types:
        if not isinstance(t, dict):
            continue
        fields = t.get("fields")
        if isinstance(fields, list):
            for f in fields:
                if isinstance(f, dict) and f.get("name"):
                    out.append(str(f["name"]))
    return out


def summarize_schema_for_fuzzer(schema: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact summary: operation types, type names, mutation names."""
    queries: list[str] = []
    mutations: list[str] = []
    subscriptions: list[str] = []
    type_names: list[str] = []
    mutation_fields: list[dict[str, Any]] = []

    qt = schema.get("queryType")
    if isinstance(qt, dict) and qt.get("name"):
        queries.append(str(qt["name"]))
    mt = schema.get("mutationType")
    if isinstance(mt, dict) and mt.get("name"):
        mutations.append(str(mt["name"]))
    st = schema.get("subscriptionType")
    if isinstance(st, dict) and st.get("name"):
        subscriptions.append(str(st["name"]))

    mut_type_name = "Mutation"
    mt = schema.get("mutationType")
    if isinstance(mt, dict) and isinstance(mt.get("name"), str):
        mut_type_name = str(mt["name"])

    types = schema.get("types")
    if isinstance(types, list):
        for t in types:
            if not isinstance(t, dict):
                continue
            name = t.get("name")
            if isinstance(name, str) and not name.startswith("__"):
                type_names.append(name)
            if name == mut_type_name:
                fields = t.get("fields")
                if isinstance(fields, list):
                    for f in fields:
                        if isinstance(f, dict):
                            mutation_fields.append(f)

    return {
        "query_type_names": queries,
        "mutation_type_names": mutations,
        "subscription_type_names": subscriptions,
        "type_names": type_names,
        "mutation_fields": mutation_fields,
    }


def robots_txt_allows_url(robots_body: str, path: str) -> bool:
    """
    Minimal robots.txt check: if any Disallow matches path prefix, return False.
    Only considers User-agent: * rules.
    """
    current_disallows: list[str] = []
    active_ua_star = False
    for line in robots_body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key_l = key.strip().lower()
        val_s = val.strip()
        if key_l == "user-agent":
            active_ua_star = val_s == "*"
            if not active_ua_star:
                current_disallows = []
        elif key_l == "disallow" and active_ua_star:
            current_disallows.append(val_s)
    for rule in current_disallows:
        if not rule:
            continue
        if path.startswith(rule) or rule == "/":
            return False
    return True


async def fetch_robots_respect(
    graphql_url: str,
    *,
    timeout: float = 15.0,
    proxy: str | None = None,
) -> tuple[bool, str]:
    """
    Fetch robots.txt for the origin. Returns (allowed, message).
    If fetch fails, allowed=True with a note (fail-open for scanning tools).
    """
    parsed = urlparse(graphql_url)
    if not parsed.scheme or not parsed.netloc:
        return True, "Invalid URL; skipping robots.txt"
    origin = f"{parsed.scheme}://{parsed.netloc}"
    robots_url = f"{origin}/robots.txt"
    try:
        async with httpx.AsyncClient(timeout=timeout, proxy=proxy) as client:
            r = await client.get(robots_url)
    except httpx.HTTPError as e:
        return True, f"robots.txt not fetched ({e}); proceeding"

    if r.status_code >= 400:
        return True, f"robots.txt HTTP {r.status_code}; proceeding"

    path = parsed.path or "/"
    ok = robots_txt_allows_url(r.text, path)
    if ok:
        return True, "robots.txt allows this path"
    return False, f"robots.txt disallows path {path} for User-agent: *"
