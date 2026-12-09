"""Mutation/query fuzzing: IDOR, mass assignment, auth bypass, batching."""

from __future__ import annotations

import asyncio
import json
import random
from pathlib import Path
from typing import Any, Callable, Coroutine

import httpx

from gqlstrike.core.analyzer import (
    analyze_graphql_errors,
    build_finding,
    compare_responses,
    has_data,
    operation_succeeded,
)
from gqlstrike.types import Finding

DEFAULT_IDOR_VALUES: list[Any] = [1, 2, 0, -1, None, "admin"]


def _load_json_file(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def load_idor_values(wordlist_path: Path | None, package_payloads: Path) -> list[Any]:
    """Load IDOR replacement values from custom wordlist or bundled idor.json."""
    p = wordlist_path or (package_payloads / "idor.json")
    data = _load_json_file(p)
    vals = data.get("values", DEFAULT_IDOR_VALUES)
    return list(vals)


def load_auth_bypass_config(package_payloads: Path) -> dict[str, Any]:
    return _load_json_file(package_payloads / "auth_bypass.json")


def load_injection_strings(package_payloads: Path) -> list[str]:
    data = _load_json_file(package_payloads / "injection.json")
    return list(data.get("strings", []))


def _guess_id_arguments(field: dict[str, Any]) -> list[str]:
    args = field.get("args")
    if not isinstance(args, list):
        return []
    names: list[str] = []
    for a in args:
        if not isinstance(a, dict):
            continue
        n = a.get("name")
        if isinstance(n, str) and "id" in n.lower():
            names.append(n)
    return names


def _field_type_name(field: dict[str, Any]) -> str | None:
    t = field.get("type")
    while isinstance(t, dict) and t.get("ofType"):
        t = t["ofType"]
    if isinstance(t, dict):
        n = t.get("name")
        if isinstance(n, str):
            return n
    return None


def build_idor_mutations(
    mutation_fields: list[dict[str, Any]],
    idor_values: list[Any],
) -> list[tuple[str, str, dict[str, Any]]]:
    """
    Build (name, graphql_document, meta) for IDOR probes.
    meta includes field name and payload used.
    """
    out: list[tuple[str, str, dict[str, Any]]] = []
    for field in mutation_fields:
        fname = str(field.get("name", "unknown"))
        id_args = _guess_id_arguments(field)
        if not id_args:
            continue
        for arg in id_args:
            for val in idor_values:
                val_json = json.dumps(val)
                q = f'mutation {{ {fname}({arg}: {val_json}) {{ __typename }} }}'
                out.append(
                    (
                        f"idor_{fname}_{arg}",
                        q,
                        {"field": fname, "arg": arg, "value": val},
                    )
                )
    return out


def _named_type(t: Any) -> tuple[str | None, str | None]:
    while isinstance(t, dict) and t.get("ofType"):
        t = t["ofType"]
    if isinstance(t, dict):
        return t.get("name"), t.get("kind")
    return None, None


def build_mass_assignment_probes(
    mutation_fields: list[dict[str, Any]],
    extra_field: str = "isAdmin",
) -> list[tuple[str, str, dict[str, Any]]]:
    """Add an undeclared property to every input-object argument of a mutation."""
    out: list[tuple[str, str, dict[str, Any]]] = []
    for field in mutation_fields:
        fname = str(field.get("name", "unknown"))
        args = field.get("args")
        if not isinstance(args, list):
            continue
        for arg in args:
            if not isinstance(arg, dict) or not isinstance(arg.get("name"), str):
                continue
            _, kind = _named_type(arg.get("type"))
            if kind != "INPUT_OBJECT":
                continue
            q = (
                f"mutation {{ {fname}({arg['name']}: {{ {extra_field}: true }}) "
                f"{{ __typename }} }}"
            )
            out.append(
                (
                    f"mass_assign_{fname}_{arg['name']}",
                    q,
                    {"field": fname, "arg": arg["name"], "injected": extra_field},
                )
            )
    return out


async def _post(
    client: httpx.AsyncClient,
    url: str,
    body: dict[str, Any],
    headers: dict[str, str] | None,
) -> tuple[int, str]:
    hdrs = dict(headers or {})
    if "Content-Type" not in {k.title() for k in hdrs}:
        hdrs["Content-Type"] = "application/json"
    r = await client.post(url, json=body, headers=hdrs)
    return r.status_code, r.text


async def run_fuzz_campaign(
    url: str,
    headers: dict[str, str] | None,
    mutation_fields: list[dict[str, Any]],
    *,
    idor_values: list[Any],
    delay_s: float,
    proxy: str | None,
    run_idor: bool = True,
    run_mass_assign: bool = True,
    run_auth_bypass: bool = True,
    run_batch: bool = True,
    run_injection: bool = True,
    baseline_body: str | None = None,
    progress_cb: Callable[[str], Coroutine[Any, Any, None]] | None = None,
) -> list[Finding]:
    """Execute fuzz cases with httpx.AsyncClient and return findings."""
    findings: list[Finding] = []
    limits = httpx.Limits(max_keepalive_connections=50, max_connections=100)
    timeout = httpx.Timeout(60.0)
    async with httpx.AsyncClient(timeout=timeout, proxy=proxy, limits=limits) as client:
        base_size = len(baseline_body or "")
        if baseline_body is None:
            _, baseline_body = await _post(
                client,
                url,
                {"query": "query { __typename }"},
                headers,
            )
            base_size = len(baseline_body)

        sem = asyncio.Semaphore(8)

        async def gated(coro: Coroutine[Any, Any, Any]) -> Any:
            async with sem:
                if delay_s > 0:
                    await asyncio.sleep(delay_s + random.random() * 0.05 * delay_s)
                return await coro

        tasks: list[Coroutine[Any, Any, list[Finding]]] = []

        if run_idor:
            idor_cases = build_idor_mutations(mutation_fields, idor_values)

            async def run_idor_batch() -> list[Finding]:
                hits: dict[tuple[str, str], list[dict[str, Any]]] = {}
                for name, doc, meta in idor_cases:
                    if progress_cb:
                        await progress_cb(f"IDOR: {name}")
                    status, text = await gated(_post(client, url, {"query": doc}, headers))
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        data = None
                    if not has_data(data):
                        continue
                    errs = []
                    if isinstance(data, dict) and isinstance(data.get("errors"), list):
                        errs = data["errors"]
                    hits.setdefault((meta["field"], meta["arg"]), []).append(
                        {
                            "value": meta["value"],
                            "status": status,
                            "clean": operation_succeeded(data),
                            "verbose_error": bool(analyze_graphql_errors(errs)),
                            "snippet": text[:300],
                        }
                    )
                local: list[Finding] = []
                for (fname, arg), items in hits.items():
                    local.append(
                        build_finding(
                            title=f"Potential IDOR/BOLA on mutation `{fname}`",
                            category="idor",
                            description=(
                                f"`{fname}` returned data without errors for client-chosen "
                                f"values of `{arg}`. Check that the caller is allowed to "
                                "act on each referenced object."
                            ),
                            evidence=json.dumps(
                                {"field": fname, "arg": arg, "accepted_values": items},
                                indent=2,
                            ),
                            remediation="Enforce per-object authorization in resolvers; "
                            "avoid relying on client-supplied IDs alone.",
                            modifiers={
                                "confirmed_data_leak": any(i["clean"] for i in items),
                                "verbose_error": any(i["verbose_error"] for i in items),
                            },
                            owasp="API1:2023 — Broken Object Level Authorization",
                        )
                    )
                return local

            tasks.append(run_idor_batch())

        if run_mass_assign:
            mass_cases = build_mass_assignment_probes(mutation_fields)

            async def run_mass() -> list[Finding]:
                local: list[Finding] = []
                for name, doc, meta in mass_cases:
                    if progress_cb:
                        await progress_cb(f"Mass assignment: {name}")
                    _, text = await gated(_post(client, url, {"query": doc}, headers))
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        data = None
                    if not operation_succeeded(data):
                        continue
                    local.append(
                        build_finding(
                            title=f"Undeclared input property accepted by `{meta['field']}`",
                            category="mass_assignment",
                            description=(
                                f"`{meta['field']}` accepted `{meta['injected']}` inside "
                                f"`{meta['arg']}` although the schema does not declare it. "
                                "Verify that unexpected properties cannot be set."
                            ),
                            evidence=json.dumps({"query": doc, "response": text[:1200]}),
                            remediation="Use explicit DTOs / allow-lists for mutation inputs.",
                            modifiers={"confirmed_data_leak": True},
                            owasp="API3:2023 — Broken Object Property Level Authorization",
                        )
                    )
                return local

            tasks.append(run_mass())

        if run_auth_bypass:
            auth_cfg = load_auth_bypass_config(
                Path(__file__).resolve().parent.parent / "payloads"
            )
            header_sets = auth_cfg.get("headers", [])
            keywords = [str(k).lower() for k in auth_cfg.get("mutations_keywords", [])]

            async def run_auth() -> list[Finding]:
                local: list[Finding] = []
                sensitive = [
                    f
                    for f in mutation_fields
                    if any(k in str(f.get("name", "")).lower() for k in keywords)
                ]
                found: set[str] = set()
                for field in sensitive[:15]:
                    fname = str(field.get("name"))
                    doc = f'mutation {{ {fname} {{ __typename }} }}'
                    for hdr_spec in header_sets[:5]:
                        if fname in found:
                            break
                        hname = str(hdr_spec.get("name", ""))
                        hval = str(hdr_spec.get("value", ""))
                        mod_headers = {k: v for k, v in (headers or {}).items()}
                        if hname.lower() == "authorization":
                            mod_headers["Authorization"] = hval
                        else:
                            mod_headers[hname] = hval
                        if progress_cb:
                            await progress_cb(f"Auth bypass: {fname} ({hname})")
                        _, text = await gated(_post(client, url, {"query": doc}, mod_headers))
                        try:
                            data = json.loads(text)
                        except json.JSONDecodeError:
                            data = None
                        if operation_succeeded(data):
                            found.add(fname)
                            local.append(
                                build_finding(
                                    title=f"Unauthenticated access to `{fname}`",
                                    category="auth_bypass",
                                    description="Mutation returned data with modified/absent auth headers.",
                                    evidence=json.dumps(
                                        {"headers": mod_headers, "response": text[:1000]}
                                    ),
                                    remediation="Require authentication/authorization in mutation resolvers.",
                                    modifiers={"auth_context_changed": True, "confirmed_data_leak": True},
                                    owasp="API2:2023 — Broken Authentication",
                                )
                            )
                return local

            tasks.append(run_auth())

        if run_batch:
            async def run_bat() -> list[Finding]:
                if progress_cb:
                    await progress_cb("Batching probe")
                batch_body: list[dict[str, Any]] = [
                    {"query": "query { __typename }"},
                    {"query": "query { __typename }"},
                    {"query": "query { __typename }"},
                ]
                _, text = await gated(_post(client, url, batch_body, headers))
                if text.strip().startswith("["):
                    return [
                        build_finding(
                            title="GraphQL batching/array endpoint accepted",
                            category="batching",
                            description="Server accepted a JSON array of operations; "
                            "may bypass rate limits or enable brute force.",
                            evidence=text[:1500],
                            remediation="Disable batching or enforce per-operation limits and auth.",
                            modifiers={},
                            owasp="API4:2023 — Unrestricted Resource Consumption",
                        )
                    ]
                return []

            tasks.append(run_bat())

        if run_injection:
            inj_strings = load_injection_strings(
                Path(__file__).resolve().parent.parent / "payloads"
            )

            async def run_inj() -> list[Finding]:
                local: list[Finding] = []
                for inj in inj_strings[:12]:
                    if progress_cb:
                        await progress_cb(f"Injection variable probe ({inj[:30]}...)")
                    body: dict[str, Any] = {
                        "query": "query ($q: String) { __typename }",
                        "variables": {"q": inj},
                    }
                    _, text = await gated(_post(client, url, body, headers))
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        data = None
                    errs: list[dict[str, Any]] = []
                    if isinstance(data, dict) and isinstance(data.get("errors"), list):
                        errs = [e for e in data["errors"] if isinstance(e, dict)]
                    verbose = analyze_graphql_errors(errs)
                    if verbose:
                        local.append(
                            build_finding(
                                title="Verbose GraphQL error (injection variable probe)",
                                category="injection",
                                description="Error messages may leak implementation details "
                                "when processing attacker-controlled input.",
                                evidence=json.dumps({"variable": inj, "errors": errs})[:4000],
                                remediation="Normalize errors client-side; avoid echoing inputs.",
                                modifiers={"verbose_error": True},
                                owasp="API8:2023 — Security Misconfiguration",
                            )
                        )
                return local

            tasks.append(run_inj())

        results = await asyncio.gather(*tasks)
        for part in results:
            findings.extend(part)

    return findings


def mutation_fields_from_summary(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract mutation field dicts from introspection summarize output."""
    m = summary.get("mutation_fields")
    if isinstance(m, list):
        return [x for x in m if isinstance(x, dict)]
    return []
