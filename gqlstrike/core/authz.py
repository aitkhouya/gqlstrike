"""Orchestrate multi-identity, multi-path GraphQL authorization tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Awaitable

import httpx

from gqlstrike.core.authz_classify import AliasVerdict, ProbeVerdict, classify_probe_response
from gqlstrike.core.id_harvest import ObjectRef, decode_global_id, harvest_ids, parse_seed_ids, refs_by_type
from gqlstrike.core.identity import (
    build_curl,
    build_raw_http,
    make_anonymous,
    mask_headers,
    merge_identity_headers,
    post_as_identity,
)
from gqlstrike.core.path_graph import AccessPath, cross_testable_paths, enumerate_paths, paths_for_type
from gqlstrike.core.probe_builder import Probe, build_multi_path_probe, flatten_fields, sensitive_field_names
from gqlstrike.core.schema_model import SchemaModel, load_schema_file, model_from_introspection_schema
from gqlstrike.types import AuthzFinding, AuthzPhaseEvidence, Identity

logger = logging.getLogger(__name__)

ProgressCb = Callable[[str], Awaitable[None] | None] | None


def _guess_type_for_id_field(field_name: str, model: SchemaModel) -> str | None:
    """Map orgId → Organization when that type exists."""
    if not field_name.lower().endswith("id") or field_name.lower() == "id":
        return None
    base = field_name[:-2]
    candidates = [
        base,
        base.capitalize(),
        base[0].upper() + base[1:] if base else "",
        base.upper(),
    ]
    if base.lower() == "org":
        candidates.extend(["Organization", "Organisation"])
    for c in candidates:
        if c and c in model.types:
            return c
    bl = base.lower()
    for tname in model.types:
        if tname.lower().startswith(bl) and model.types[tname].kind == "OBJECT":
            return tname
    return None


def _enrich_refs_with_schema(refs: list[ObjectRef], model: SchemaModel) -> list[ObjectRef]:
    out: list[ObjectRef] = []
    for r in refs:
        t = r.type_name
        if t and t not in model.types:
            guess = None
            for tname in model.types:
                if tname.lower() == t.lower():
                    guess = tname
                    break
            if guess:
                out.append(ObjectRef(type_name=guess, raw_id=r.raw_id, global_id=r.global_id, source_path=r.source_path))
                continue
        out.append(r)
    return out


def _root_id_type(path: AccessPath) -> str | None:
    """Type of the ID argument for a path (may differ from target_type for nested)."""
    if path.kind in {"direct", "node", "nodes"}:
        return path.target_type
    if path.kind == "nested" and path.steps:
        return path.steps[0].type_name
    return path.target_type


@dataclass
class CoverageGap:
    reason: str
    detail: str


@dataclass
class AuthzReport:
    findings: list[AuthzFinding]
    coverage: list[CoverageGap]
    paths: list[AccessPath]
    identities: list[str]
    metadata: dict[str, Any] = field(default_factory=dict)


def _truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n…[truncated {len(text) - limit} chars]"


def _phase(
    *,
    phase: str,
    identity: str,
    query: str,
    variables: dict[str, Any],
    status: int,
    headers: dict[str, str],
    response_body: str,
    url: str,
) -> AuthzPhaseEvidence:
    body = {"query": query, "variables": variables}
    return {
        "phase": phase,
        "identity": identity,
        "query": query,
        "variables": variables,
        "status": status,
        "request_headers": mask_headers(headers),
        "response_body": _truncate(response_body),
        "curl": build_curl(url, headers, body, masked=True),
        "raw_http": build_raw_http(url, headers, body, masked=True),
    }


def _finding_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def _severity_for(outcome: str, sensitive: bool) -> tuple[str, float]:
    if outcome == "LEAK_OBJECT":
        return ("HIGH", 7.5 if not sensitive else 8.1)
    if outcome == "LEAK_FIELD":
        return ("HIGH", 7.1)
    if outcome == "PUBLIC":
        return ("INFO", 0.0)
    if outcome == "INCONCLUSIVE":
        return ("INFO", 0.0)
    return ("INFO", 0.0)


async def _maybe_progress(cb: ProgressCb, msg: str) -> None:
    if cb is None:
        return
    res = cb(msg)
    if asyncio.iscoroutine(res):
        await res


def load_model(
    *,
    introspection_schema: dict[str, Any] | None = None,
    schema_path: Path | None = None,
) -> SchemaModel:
    if schema_path is not None:
        return load_schema_file(schema_path)
    if introspection_schema is not None:
        return model_from_introspection_schema(introspection_schema)
    raise ValueError("Provide introspection_schema or schema_path")


def _me_selection_with_parents(model: SchemaModel) -> str:
    """Build a ``me`` selection that also pulls parent object ids (e.g. organization)."""
    if "me" not in model.query_fields():
        return ""
    me_t = model.query_fields()["me"].type_name
    me_fields = model.type_fields(me_t)
    parts: list[str] = ["__typename", "id"]
    for n, f in me_fields.items():
        if n == "id":
            continue
        if f.kind in {"SCALAR", "ENUM"} and not f.is_list and not f.args:
            parts.append(n)
        elif f.kind in {"OBJECT", "INTERFACE"} and not f.args and not f.is_list:
            # Parent object: pull id + __typename so nested paths get a seed id
            child_leaves = ["__typename", "id"]
            child_fields = model.type_fields(f.type_name)
            for cn, cf in child_fields.items():
                if cn in {"id", "__typename"}:
                    continue
                if cf.kind in {"SCALAR", "ENUM"} and not cf.is_list and not cf.args:
                    child_leaves.append(cn)
                if len(child_leaves) >= 6:
                    break
            parts.append(f"{n} {{ {' '.join(child_leaves)} }}")
        if len(parts) >= 14:
            break
    return " ".join(parts)


async def harvest_identity_objects(
    client: httpx.AsyncClient,
    url: str,
    identity: Identity,
    model: SchemaModel,
    paths: list[AccessPath],
    *,
    common_headers: dict[str, str] | None = None,
) -> list[ObjectRef]:
    """Run me (+ nested parents) + list/direct harvest queries under one identity."""
    refs: list[ObjectRef] = []
    if "me" in model.query_fields():
        sel = _me_selection_with_parents(model)
        q = f"query {{ me {{ {sel} }} }}"
        status, data, text, _hdrs = await post_as_identity(
            client, url, identity, q, common_headers=common_headers
        )
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            refs.extend(harvest_ids(data["data"]))

    for p in paths:
        if p.kind != "list" or not p.root_field:
            continue
        sel = " ".join(p.selection_hint) or "__typename id"
        q = f"query {{ {p.root_field} {{ {sel} }} }}"
        status, data, text, _hdrs = await post_as_identity(
            client, url, identity, q, common_headers=common_headers
        )
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            refs.extend(harvest_ids(data["data"], preferred_type=p.target_type))

    seen: set[tuple[str | None, str]] = set()
    out: list[ObjectRef] = []
    for r in refs:
        key = (r.type_name, r.raw_id)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


async def run_authz(
    url: str,
    identities: list[Identity],
    *,
    common_headers: dict[str, str] | None = None,
    introspection_schema: dict[str, Any] | None = None,
    schema_path: Path | None = None,
    include_anonymous: bool = True,
    anonymous: Identity | None = None,
    max_depth: int = 3,
    sensitive_fields: list[str] | None = None,
    seed_ids: list[ObjectRef] | None = None,
    allow_writes: bool = False,
    allowed_mutations: list[str] | None = None,
    proxy: str | None = None,
    delay_s: float = 0.0,
    timeout: float = 60.0,
    progress_cb: ProgressCb = None,
    transport: Callable[..., Awaitable[tuple[int, dict[str, Any] | None, str, dict[str, str]]]] | None = None,
) -> AuthzReport:
    """
    Run the authz campaign.

    Phases per victim object type:
    1. Harvest objects per identity
    2. For each ordered pair (victim, attacker), build multi-path aliased probe
    3. Replay the same probe as anonymous (public control)
    4. Classify and emit findings with evidence
    """
    model = load_model(introspection_schema=introspection_schema, schema_path=schema_path)
    all_paths = enumerate_paths(model, max_depth=max_depth)
    testable = cross_testable_paths(all_paths)
    sens = sensitive_field_names(sensitive_fields)
    coverage: list[CoverageGap] = []
    findings: list[AuthzFinding] = []

    if not identities:
        raise ValueError("At least one identity is required")
    if len(identities) < 2 and not include_anonymous:
        coverage.append(CoverageGap("identities", "Need ≥2 identities for cross-account tests"))

    anon = anonymous or (make_anonymous() if include_anonymous else None)

    limits = httpx.Limits(max_keepalive_connections=20, max_connections=40)

    async def _send(
        client: httpx.AsyncClient | None,
        identity: Identity,
        query: str,
        variables: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any] | None, str, dict[str, str]]:
        if transport is not None:
            return await transport(identity=identity, query=query, variables=variables or {})
        assert client is not None
        if delay_s > 0:
            await asyncio.sleep(delay_s)
        return await post_as_identity(
            client,
            url,
            identity,
            query,
            variables=variables,
            common_headers=common_headers,
        )

    async with httpx.AsyncClient(timeout=timeout, proxy=proxy, limits=limits) as client:
        owned: dict[str, list[ObjectRef]] = {}
        await _maybe_progress(progress_cb, "Harvesting object IDs…")
        for ident in identities:
            if transport is not None:
                refs = await _harvest_via_transport(transport, ident, model, all_paths)
            else:
                refs = await harvest_identity_objects(
                    client, url, ident, model, all_paths, common_headers=common_headers
                )
            refs = _enrich_refs_with_schema(refs, model)
            if seed_ids:
                for seed in seed_ids:
                    refs.append(
                        ObjectRef(
                            type_name=seed.type_name,
                            raw_id=seed.raw_id,
                            global_id=seed.global_id,
                            source_path=f"seed:{seed.source_path or 'cli'}",
                        )
                    )
            promoted: list[ObjectRef] = []
            for r in refs:
                if r.source_path.endswith(".orgId") or r.source_path.endswith(".organizationId"):
                    promoted.append(
                        ObjectRef(
                            type_name="Organization" if "Organization" in model.types else r.type_name,
                            raw_id=r.raw_id,
                            global_id=r.global_id,
                            source_path=r.source_path,
                        )
                    )
            refs = refs + promoted
            owned[ident["name"]] = refs
            await _maybe_progress(progress_cb, f"  {ident['name']}: {len(refs)} object refs")

        def _me_user_id(refs: list[ObjectRef]) -> str | None:
            for r in refs:
                if r.type_name != "User":
                    continue
                sp = r.source_path or ""
                if sp.endswith(".me.id") or sp == "data.me.id" or ".me.id" in sp:
                    return r.raw_id
            return None

        me_ids = {name: _me_user_id(refs) for name, refs in owned.items()}

        type_names = sorted(
            {
                r.type_name
                for refs in owned.values()
                for r in refs
                if r.type_name and r.type_name not in {None, "_unknown"}
            }
        )

        if not type_names:
            coverage.append(CoverageGap("harvest", "No typed object IDs harvested from any identity"))

        for victim in identities:
            vname = victim["name"]
            vrefs = owned.get(vname, [])
            by_type = refs_by_type(vrefs)
            for attacker in identities:
                aname = attacker["name"]
                if aname == vname:
                    continue
                # Same human behind two tokens (e.g. alice + alice-ro): not cross-account
                if me_ids.get(aname) and me_ids.get(aname) == me_ids.get(vname):
                    continue
                arefs = owned.get(aname, [])
                a_by_type = refs_by_type(arefs)

                for tname, vlist in by_type.items():
                    if tname == "_unknown":
                        continue
                    type_paths = paths_for_type(testable, tname)
                    if not type_paths:
                        coverage.append(
                            CoverageGap(
                                "paths",
                                f"No cross-testable paths for type {tname}",
                            )
                        )
                        continue
                    victim_ref = vlist[0]
                    def _is_self_owned(r: ObjectRef) -> bool:
                        return ".me." in (r.source_path or "") or (r.source_path or "").endswith(".me.id")

                    if any(
                        r.type_name == victim_ref.type_name
                        and r.raw_id == victim_ref.raw_id
                        and _is_self_owned(r)
                        for r in arefs
                    ):
                        continue
                    control_ref = (a_by_type.get(tname) or [None])[0]
                    if control_ref is None:
                        coverage.append(
                            CoverageGap(
                                "control",
                                f"Attacker {aname} has no object of type {tname}; "
                                "tests for this pair marked carefully",
                            )
                        )

                    same_id_paths = []
                    for p in type_paths:
                        root_t = _root_id_type(p)
                        if root_t == tname or p.kind in {"direct", "node", "nodes"}:
                            same_id_paths.append(p)
                    try:
                        probe = build_multi_path_probe(
                            paths=same_id_paths or type_paths,
                            victim_ref=victim_ref,
                            control_ref=control_ref,
                        )
                    except ValueError as e:
                        coverage.append(CoverageGap("probe", str(e)))
                        continue

                    await _maybe_progress(
                        progress_cb,
                        f"Probe {aname}→{vname} type={tname} paths={len(probe.aliases)}",
                    )

                    st, body, raw, hdrs = await _send(client, attacker, probe.query, probe.variables)
                    evidence = [
                        _phase(
                            phase="attacker-cross",
                            identity=aname,
                            query=probe.query,
                            variables=probe.variables,
                            status=st,
                            headers=hdrs,
                            response_body=raw,
                            url=url,
                        )
                    ]

                    baseline_fields: dict[str, Any] | None = None
                    baseline_path = next(
                        (p for p in type_paths if p.kind in {"direct", "node"}),
                        type_paths[0],
                    )
                    try:
                        base_probe = build_multi_path_probe(
                            paths=[baseline_path],
                            victim_ref=victim_ref,
                            control_ref=None,
                        )
                        vst, vbody, vraw, vhdrs = await _send(
                            client, victim, base_probe.query, base_probe.variables
                        )
                        evidence.append(
                            _phase(
                                phase="victim-baseline",
                                identity=vname,
                                query=base_probe.query,
                                variables=base_probe.variables,
                                status=vst,
                                headers=vhdrs,
                                response_body=vraw,
                                url=url,
                            )
                        )
                        if isinstance(vbody, dict) and isinstance(vbody.get("data"), dict):
                            for _k, _v in vbody["data"].items():
                                if _v is not None:
                                    baseline_fields = flatten_fields(_v)
                                    break
                    except ValueError:
                        pass

                    anon_body = None
                    if anon is not None:
                        ast_, abody, araw, ahdrs = await _send(
                            client, anon, probe.query, probe.variables
                        )
                        anon_body = abody
                        evidence.append(
                            _phase(
                                phase="anonymous",
                                identity=anon["name"],
                                query=probe.query,
                                variables=probe.variables,
                                status=ast_,
                                headers=ahdrs,
                                response_body=araw,
                                url=url,
                            )
                        )

                    verdict = classify_probe_response(
                        probe,
                        body if isinstance(body, dict) else None,
                        anonymous_body=anon_body if isinstance(anon_body, dict) else None,
                        sensitive=sens,
                        victim_baseline_fields=baseline_fields,
                    )

                    findings.extend(
                        _verdicts_to_findings(
                            verdict,
                            attacker=aname,
                            victim=vname,
                            victim_ref=victim_ref,
                            evidence=evidence,
                        )
                    )


        await _maybe_progress(progress_cb, "Parent-nested field probes…")
        nested_parent_paths = [
            p for p in testable
            if p.kind == "nested" and p.steps and _root_id_type(p) and _root_id_type(p) != p.target_type
        ]
        for attacker in identities:
            aname = attacker["name"]
            for victim in identities:
                vname = victim["name"]
                if aname == vname:
                    continue
                if me_ids.get(aname) and me_ids.get(aname) == me_ids.get(vname):
                    continue
                for p in nested_parent_paths:
                    root_t = _root_id_type(p)
                    assert root_t
                    v_parent = next((r for r in owned.get(vname, []) if r.type_name == root_t), None)
                    a_parent = next((r for r in owned.get(aname, []) if r.type_name == root_t), None)
                    parent_ref = v_parent or a_parent
                    if parent_ref is None:
                        coverage.append(
                            CoverageGap(
                                "parent_id",
                                f"No {root_t} id to test nested path {p.path_id}",
                            )
                        )
                        continue
                    try:
                        probe = build_multi_path_probe(
                            paths=[p],
                            victim_ref=parent_ref,
                            control_ref=a_parent or parent_ref,
                        )
                    except ValueError as e:
                        coverage.append(CoverageGap("probe", str(e)))
                        continue
                    st, body, raw, hdrs = await _send(client, attacker, probe.query, probe.variables)
                    evidence = [
                        _phase(
                            phase="attacker-nested-parent",
                            identity=aname,
                            query=probe.query,
                            variables=probe.variables,
                            status=st,
                            headers=hdrs,
                            response_body=raw,
                            url=url,
                        )
                    ]
                    anon_body = None
                    if anon is not None:
                        ast_, abody, araw, ahdrs = await _send(
                            client, anon, probe.query, probe.variables
                        )
                        anon_body = abody
                        evidence.append(
                            _phase(
                                phase="anonymous",
                                identity=anon["name"],
                                query=probe.query,
                                variables=probe.variables,
                                status=ast_,
                                headers=ahdrs,
                                response_body=araw,
                                url=url,
                            )
                        )
                    data = (body or {}).get("data") if isinstance(body, dict) else None
                    if not isinstance(data, dict):
                        continue
                    path_alias = next((a.alias for a in probe.aliases if a.role == "path"), None)
                    if not path_alias:
                        continue
                    val = data.get(path_alias)
                    if val is None:
                        continue
                    if isinstance(anon_body, dict):
                        ad = anon_body.get("data") or {}
                        if isinstance(ad, dict) and ad.get(path_alias) is not None:
                            from gqlstrike.core.authz_classify import _roughly_same

                            if _roughly_same(val, ad.get(path_alias)):
                                continue

                    def _from_me(r: ObjectRef) -> bool:
                        return ".me." in (r.source_path or "") or (r.source_path or "").endswith(".me.id")

                    victim_objs = [
                        r
                        for r in owned.get(vname, [])
                        if r.type_name == p.target_type and _from_me(r)
                    ]
                    if not victim_objs:
                        victim_objs = [r for r in owned.get(vname, []) if r.type_name == p.target_type]
                    def _id_keys(refs: list) -> set[str]:
                        keys: set[str] = set()
                        for r in refs:
                            keys.add(str(r.raw_id))
                            if r.global_id:
                                keys.add(str(r.global_id))
                            if r.type_name:
                                from gqlstrike.core.id_harvest import encode_global_id as _eg

                                keys.add(_eg(r.type_name, r.raw_id))
                        return keys

                    victim_ids = _id_keys(victim_objs)
                    attacker_me = [
                        r
                        for r in owned.get(aname, [])
                        if r.type_name == p.target_type and _from_me(r)
                    ]
                    attacker_ids = _id_keys(attacker_me)
                    sens = sensitive_field_names(sensitive_fields)

                    def _norm_id(oid: object) -> set[str]:
                        if oid is None:
                            return set()
                        s_oid = str(oid)
                        keys = {s_oid}
                        decoded = decode_global_id(s_oid)
                        if decoded:
                            keys.add(decoded[1])
                            keys.add(s_oid)
                        return keys

                    def _walk_objects(node: object, acc: list) -> None:
                        if isinstance(node, dict):
                            acc.append(node)
                            for v in node.values():
                                _walk_objects(v, acc)
                        elif isinstance(node, list):
                            for item in node:
                                _walk_objects(item, acc)

                    objs: list = []
                    _walk_objects(val, objs)
                    leaked_sens: list[str] = []
                    hit_victim_sensitive = False
                    for obj in objs:
                        if not isinstance(obj, dict):
                            continue
                        oid_keys = _norm_id(obj.get("id"))
                        if not oid_keys or oid_keys.isdisjoint(victim_ids):
                            continue
                        if oid_keys & attacker_ids:
                            continue
                        for k, v in obj.items():
                            if k == "id" or v in (None, "", [], {}):
                                continue
                            if str(k).lower() in sens:
                                leaked_sens.append(str(k))
                                hit_victim_sensitive = True
                    if hit_victim_sensitive and leaked_sens:
                        from gqlstrike.core.probe_builder import flatten_fields as _flat

                        flat = _flat(val)
                        fid = _finding_id(aname, vname, p.path_id, parent_ref.raw_id, "LEAK_FIELD")
                        findings.append(
                            {
                                "id": fid,
                                "title": (
                                    f"BOPLA: {aname} reads sensitive fields of {vname}'s "
                                    f"{p.target_type} via nested path `{p.path_id}`"
                                ),
                                "severity": "HIGH",
                                "confidence": "high",
                                "cvss_score": 7.1,
                                "category": "bopla",
                                "owasp": "API3:2023 — Broken Object Property Level Authorization",
                                "outcome": "LEAK_FIELD",
                                "attacker": aname,
                                "victim": vname,
                                "id_type": p.target_type,
                                "object_id": next(iter(victim_ids), ""),
                                "path_id": p.path_id,
                                "path_kind": "nested",
                                "leaked_fields": sorted(flat.keys()),
                                "leaked_sensitive_fields": sorted(set(leaked_sens)),
                                "description": (
                                    f"Via parent {root_t} id={parent_ref.raw_id}, identity "
                                    f"`{aname}` obtained sensitive fields for `{vname}` "
                                    f"through `{p.path_id}`."
                                ),
                                "evidence": evidence,
                                "remediation": (
                                    "Authorize nested resolvers (e.g. members/email) against "
                                    "the viewer and parent object; do not inherit access from "
                                    "the parent alone."
                                ),
                            }
                        )

        if allow_writes:
            from gqlstrike.core.authz_writes import run_write_checks

            await _maybe_progress(progress_cb, "Opt-in write checks…")

            async def _send_for_writes(*, identity, query, variables):
                return await _send(client, identity, query, variables)

            wreport = await run_write_checks(
                url=url,
                identities=identities,
                model=model,
                allowed_mutations=list(allowed_mutations or []),
                owned=owned,
                send=_send_for_writes,
                sensitive_fields=sensitive_fields,
                progress_cb=progress_cb,
            )
            findings.extend(wreport.findings)
            coverage.extend(wreport.coverage)

    return AuthzReport(
        findings=findings,
        coverage=coverage,
        paths=all_paths,
        identities=[i["name"] for i in identities],
        metadata={
            "url": url,
            "path_count": len(all_paths),
            "testable_path_count": len(testable),
            "schema_source": model.source,
            "has_node": model.has_node,
            "max_depth": max_depth,
            "allow_writes": allow_writes,
            "allowed_mutations": list(allowed_mutations or []),
        },
    )


async def _harvest_via_transport(
    transport: Callable[..., Awaitable[tuple[int, dict[str, Any] | None, str, dict[str, str]]]],
    identity: Identity,
    model: SchemaModel,
    paths: list[AccessPath],
) -> list[ObjectRef]:
    refs: list[ObjectRef] = []
    if "me" in model.query_fields():
        sel = _me_selection_with_parents(model)
        q = f"query {{ me {{ {sel} }} }}"
        _s, data, _t, _h = await transport(identity=identity, query=q, variables={})
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            refs.extend(harvest_ids(data["data"]))
    for p in paths:
        if p.kind != "list" or not p.root_field:
            continue
        sel = " ".join(p.selection_hint) or "__typename id"
        q = f"query {{ {p.root_field} {{ {sel} }} }}"
        _s, data, _t, _h = await transport(identity=identity, query=q, variables={})
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            refs.extend(harvest_ids(data["data"], preferred_type=p.target_type))
    seen: set[tuple[str | None, str]] = set()
    out: list[ObjectRef] = []
    for r in refs:
        key = (r.type_name, r.raw_id)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _verdicts_to_findings(
    verdict: ProbeVerdict,
    *,
    attacker: str,
    victim: str,
    victim_ref: ObjectRef,
    evidence: list[AuthzPhaseEvidence],
) -> list[AuthzFinding]:
    out: list[AuthzFinding] = []
    for av in verdict.aliases:
        if av.alias == "control":
            continue
        if av.outcome in {"DENIED", "PUBLIC", "ALLOWED_OWN"}:
            continue
        if av.outcome == "INCONCLUSIVE":
            continue
        if av.outcome not in {"LEAK_OBJECT", "LEAK_FIELD"}:
            continue
        sev, cvss = _severity_for(av.outcome, bool(av.leaked_sensitive_fields))
        category = "bopla" if av.outcome == "LEAK_FIELD" else "bola"
        title = (
            f"{'BOPLA' if category == 'bopla' else 'BOLA'}: "
            f"{attacker} reads {victim}'s {victim_ref.type_name or 'object'} "
            f"via {av.path_kind} path `{av.path_id}`"
        )
        desc = (
            f"Identity `{attacker}` obtained data belonging to `{victim}` "
            f"(id={victim_ref.raw_id}, type={victim_ref.type_name}) through path "
            f"`{av.path_id}`. Outcome={av.outcome}."
        )
        if av.leaked_sensitive_fields:
            desc += f" Sensitive fields: {', '.join(av.leaked_sensitive_fields)}."
        if av.notes:
            desc += f" Notes: {av.notes}."
        fid = _finding_id(attacker, victim, av.path_id, victim_ref.raw_id, av.outcome)
        out.append(
            {
                "id": fid,
                "title": title,
                "severity": sev,  # type: ignore[typeddict-item]
                "confidence": "high" if verdict.control_ok else "low",
                "cvss_score": cvss,
                "category": category,
                "owasp": "API1:2023 — Broken Object Level Authorization"
                if category == "bola"
                else "API3:2023 — Broken Object Property Level Authorization",
                "outcome": av.outcome,
                "attacker": attacker,
                "victim": victim,
                "id_type": victim_ref.type_name or "",
                "object_id": victim_ref.raw_id,
                "path_id": av.path_id,
                "path_kind": av.path_kind,
                "leaked_fields": av.leaked_fields,
                "leaked_sensitive_fields": av.leaked_sensitive_fields,
                "description": desc,
                "evidence": evidence,
                "remediation": (
                    "Enforce authorization in the business logic layer for every resolver "
                    "that returns this type, including Relay node/nodes and nested fields. "
                    "Do not rely on a single named query path."
                ),
            }
        )
    return out
