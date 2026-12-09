"""Opt-in write / mutation authorization checks (mass assignment + BFLA).

These checks are OFF by default. Callers must pass ``allow_writes=True`` and an
explicit allowlist of mutation field names. Proof is always a victim/owner
read-back, never the mutation response echo alone.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from gqlstrike.core.authz import CoverageGap, _phase
from gqlstrike.core.id_harvest import ObjectRef, encode_global_id, harvest_ids, refs_by_type
from gqlstrike.core.identity import mask_headers
from gqlstrike.core.probe_builder import sensitive_field_names
from gqlstrike.core.schema_model import FieldInfo, SchemaModel
from gqlstrike.types import AuthzFinding, AuthzPhaseEvidence, Identity

logger = logging.getLogger(__name__)

ProgressCb = Callable[[str], Awaitable[None] | None] | None

PRIVILEGED_INPUT_NAMES = frozenset(
    {
        "role",
        "roles",
        "isadmin",
        "admin",
        "is_admin",
        "permission",
        "permissions",
        "scope",
        "scopes",
        "privilege",
        "privileges",
        "accesslevel",
        "access_level",
        "isstaff",
        "is_staff",
        "isverified",
        "verified",
    }
)

PRIVILEGED_VALUES = {
    "role": "admin",
    "roles": ["admin"],
    "isadmin": True,
    "admin": True,
    "is_admin": True,
    "permission": "admin",
    "permissions": ["admin"],
    "scope": "admin",
    "scopes": ["admin"],
    "privilege": "admin",
    "privileges": ["admin"],
    "accesslevel": "admin",
    "access_level": "admin",
    "isstaff": True,
    "is_staff": True,
    "isverified": True,
    "verified": True,
}


def _fid(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def _truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n…[truncated {len(text) - limit} chars]"


@dataclass
class WriteCheckReport:
    findings: list[AuthzFinding] = field(default_factory=list)
    coverage: list[CoverageGap] = field(default_factory=list)


def _mutation_fields(model: SchemaModel) -> dict[str, FieldInfo]:
    if not model.mutation_type or model.mutation_type not in model.types:
        return {}
    return model.types[model.mutation_type].fields


def _input_object_fields(model: SchemaModel, type_name: str) -> dict[str, FieldInfo]:
    t = model.types.get(type_name)
    if not t or t.kind != "INPUT_OBJECT":
        return {}
    return t.fields


def privileged_input_fields(model: SchemaModel, mut: FieldInfo) -> list[tuple[str, str, FieldInfo]]:
    """
    Return (arg_name, input_type, field_info) for declared privileged input fields.

    Only fields that exist on the INPUT_OBJECT are returned — never invented.
    """
    out: list[tuple[str, str, FieldInfo]] = []
    for arg in mut.args:
        if arg.of_id or arg.type_name in {"ID", "String", "Int", "Boolean", "Float"}:
            # Scalar args are handled by BFLA id-based checks, not mass assignment.
            continue
        fields = _input_object_fields(model, arg.type_name)
        for fname, finfo in fields.items():
            if fname.lower() in PRIVILEGED_INPUT_NAMES:
                out.append((arg.name, arg.type_name, finfo))
    return out


def _is_readonly(ident: Identity) -> bool:
    if ident.get("readonly"):
        return True
    # Backward-compatible hint from name
    name = (ident.get("name") or "").lower()
    return name.endswith("-ro") or name.endswith("_ro") or name.endswith(".ro") or "readonly" in name


def _leaf_value(data: Any, path: list[str]) -> Any:
    cur = data
    for p in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


async def run_write_checks(
    *,
    url: str,
    identities: list[Identity],
    model: SchemaModel,
    allowed_mutations: list[str],
    owned: dict[str, list[ObjectRef]],
    send: Callable[..., Awaitable[tuple[int, dict[str, Any] | None, str, dict[str, str]]]],
    sensitive_fields: list[str] | None = None,
    progress_cb: ProgressCb = None,
) -> WriteCheckReport:
    """
    Run opt-in write checks.

    ``send(identity=, query=, variables=)`` must return (status, body, raw, headers).
    """
    report = WriteCheckReport()
    if not allowed_mutations:
        report.coverage.append(
            CoverageGap("writes", "allow_writes set but mutation allowlist is empty")
        )
        return report

    muts = _mutation_fields(model)
    allow = {m.strip() for m in allowed_mutations if m and m.strip()}
    unknown = sorted(allow - set(muts))
    for u in unknown:
        report.coverage.append(CoverageGap("writes", f"Mutation `{u}` not in schema — skipped"))

    selected = {n: muts[n] for n in sorted(allow & set(muts))}
    if not selected:
        report.coverage.append(CoverageGap("writes", "No allowlisted mutations found in schema"))
        return report

    sens = sensitive_field_names(sensitive_fields)
    writers = [i for i in identities if not _is_readonly(i)]
    readers_ro = [i for i in identities if _is_readonly(i)]

    async def _progress(msg: str) -> None:
        if progress_cb is None:
            return
        res = progress_cb(msg)
        import asyncio

        if asyncio.iscoroutine(res):
            await res

    # ---- Mass assignment (declared privileged input fields only) -------------
    for mname, minfo in selected.items():
        priv = privileged_input_fields(model, minfo)
        if not priv:
            continue
        for ident in writers:
            iname = ident["name"]
            for arg_name, input_type, finfo in priv:
                fname = finfo.name
                want = PRIVILEGED_VALUES.get(fname.lower(), "admin")
                await _progress(f"Write check mass-assignment {mname}.{fname} as {iname}")

                # Phase 1: owner/self baseline read-back (me { field })
                read_q = f"query {{ me {{ id {fname} }} }}"
                st1, body1, raw1, hdr1 = await send(identity=ident, query=read_q, variables={})
                evidence: list[AuthzPhaseEvidence] = [
                    _phase(
                        phase="owner-baseline",
                        identity=iname,
                        query=read_q,
                        variables={},
                        status=st1,
                        headers=hdr1,
                        response_body=raw1,
                        url=url,
                    )
                ]
                before = None
                if isinstance(body1, dict):
                    before = _leaf_value(body1.get("data"), ["me", fname])

                # Phase 2: mutation with privileged field set
                if isinstance(want, bool):
                    lit = "true" if want else "false"
                elif isinstance(want, list):
                    lit = json.dumps(want)
                elif isinstance(want, (int, float)):
                    lit = str(want)
                else:
                    lit = json.dumps(str(want))
                mut_q = (
                    f"mutation ($input: {input_type}!) {{ "
                    f"{mname}(input: $input) {{ id {fname} }} }}"
                )
                variables = {"input": {fname: want if not isinstance(want, str) else str(want)}}
                # For string values graphql variables are fine as strings
                if isinstance(want, str):
                    variables = {"input": {fname: want}}
                elif isinstance(want, bool):
                    variables = {"input": {fname: want}}
                elif isinstance(want, list):
                    variables = {"input": {fname: want}}
                st2, body2, raw2, hdr2 = await send(
                    identity=ident, query=mut_q, variables=variables
                )
                evidence.append(
                    _phase(
                        phase="attacker-mutation",
                        identity=iname,
                        query=mut_q,
                        variables=variables,
                        status=st2,
                        headers=hdr2,
                        response_body=raw2,
                        url=url,
                    )
                )
                echo = None
                if isinstance(body2, dict):
                    echo = _leaf_value(body2.get("data"), [mname, fname])

                # Phase 3: read-back (never trust the echo)
                st3, body3, raw3, hdr3 = await send(identity=ident, query=read_q, variables={})
                evidence.append(
                    _phase(
                        phase="owner-readback",
                        identity=iname,
                        query=read_q,
                        variables={},
                        status=st3,
                        headers=hdr3,
                        response_body=raw3,
                        url=url,
                    )
                )
                after = None
                if isinstance(body3, dict):
                    after = _leaf_value(body3.get("data"), ["me", fname])

                # Twin pattern: echo may show the privileged value, read-back unchanged → silent
                if after is None or after == before:
                    continue
                if str(after).lower() != str(want).lower() and after != want:
                    # Persisted something unexpected — still a change, report carefully
                    if before == after:
                        continue

                report.findings.append(
                    {
                        "id": _fid("mass", mname, fname, iname, str(after)),
                        "title": (
                            f"Mass assignment: `{mname}` persists `{fname}` "
                            f"for identity `{iname}`"
                        ),
                        "severity": "HIGH",
                        "confidence": "high",
                        "cvss_score": 7.1,
                        "category": "mass_assignment",
                        "owasp": "API3:2023 — Broken Object Property Level Authorization",
                        "outcome": "LEAK_FIELD",
                        "attacker": iname,
                        "victim": iname,
                        "id_type": "User",
                        "object_id": "",
                        "path_id": f"mutation:{mname}:{fname}",
                        "path_kind": "mutation",
                        "leaked_fields": [fname],
                        "leaked_sensitive_fields": [fname] if fname.lower() in sens else [],
                        "description": (
                            f"After `{mname}` with `{fname}` set to {want!r}, a fresh "
                            f"`me {{ {fname} }}` read-back returned {after!r} "
                            f"(was {before!r}). Mutation echo was {echo!r} and is not "
                            f"used as proof."
                        ),
                        "evidence": evidence,
                        "remediation": (
                            "Do not bind privileged input fields (role, isAdmin, …) from "
                            "client input. Allowlist mutable fields server-side and prove "
                            "authorization in the business layer."
                        ),
                    }
                )

    # ---- BFLA / write-scope: read-only identity calling write mutations -------
    id_mutations = {
        n: fi
        for n, fi in selected.items()
        if any(a.of_id or a.name.lower() in {"id", "ids"} for a in fi.args)
        and not privileged_input_fields(model, fi)
    }
    if readers_ro and id_mutations:
        consumed_ids: set[tuple[str, str]] = set()  # (victim, raw_id) already mutated
        # Pair each readonly attacker with each writer victim that owns objects
        for attacker in readers_ro:
            aname = attacker["name"]
            for victim in writers:
                vname = victim["name"]
                if aname == vname:
                    continue
                vrefs = owned.get(vname, [])
                by_type = refs_by_type(vrefs)
                for mname, minfo in id_mutations.items():
                    # Guess target type from return type
                    target = minfo.type_name
                    if target in {"Boolean", "String", "Int", "Float", "ID"}:
                        # delete-style: try Invoice then any harvested type
                        candidates = ["Invoice", "User", "Organization"]
                    else:
                        candidates = [target]
                    obj = None
                    for tname in candidates:
                        lst = by_type.get(tname) or []
                        for cand in lst:
                            if "me" in (cand.source_path or "") and cand.source_path.endswith(".id"):
                                # still usable
                                pass
                            key = (vname, cand.raw_id)
                            if key in consumed_ids:
                                continue
                            obj = cand
                            target = tname
                            break
                        if obj is not None:
                            break
                    if obj is None:
                        report.coverage.append(
                            CoverageGap(
                                "writes",
                                f"No object id for `{mname}` victim={vname}",
                            )
                        )
                        continue

                    id_arg = next(
                        (a.name for a in minfo.args if a.of_id or a.name.lower() in {"id", "ids"}),
                        "id",
                    )
                    # Prefer raw id for this lab; also try global
                    raw_id = obj.raw_id
                    gid = obj.global_id or (
                        encode_global_id(target, raw_id) if target else None
                    )
                    consumed_ids.add((vname, raw_id))

                    await _progress(
                        f"Write check BFLA {mname} as readonly `{aname}` on {vname}'s {target}:{raw_id}"
                    )

                    # Phase 1: victim baseline
                    if target == "Invoice" or "invoice" in mname.lower():
                        base_q = (
                            f"query ($id: ID!) {{ invoice(id: $id) {{ id number status memo }} }}"
                        )
                    else:
                        base_q = f"query ($id: ID!) {{ node(id: $id) {{ ... on {target} {{ id __typename }} }} }}"
                    base_vars = {"id": raw_id}
                    st1, body1, raw1, hdr1 = await send(
                        identity=victim, query=base_q, variables=base_vars
                    )
                    evidence = [
                        _phase(
                            phase="owner-baseline",
                            identity=vname,
                            query=base_q,
                            variables=base_vars,
                            status=st1,
                            headers=hdr1,
                            response_body=raw1,
                            url=url,
                        )
                    ]
                    before_status = None
                    before_exists = False
                    if isinstance(body1, dict) and isinstance(body1.get("data"), dict):
                        inv = body1["data"].get("invoice")
                        if inv is not None:
                            before_exists = True
                            before_status = inv.get("status") if isinstance(inv, dict) else None
                        elif body1["data"].get("node") is not None:
                            before_exists = True

                    # Phase 2: readonly attacker mutation
                    if minfo.type_name in {"Boolean", "String", "Int", "Float", "ID"}:
                        mut_q = f"mutation ($id: ID!) {{ {mname}({id_arg}: $id) }}"
                    else:
                        # Request non-sensitive leaf so a Forbidden on status doesn't hide success
                        mut_q = (
                            f"mutation ($id: ID!) {{ {mname}({id_arg}: $id) {{ id number }} }}"
                        )
                    mut_vars = {"id": raw_id}
                    st2, body2, raw2, hdr2 = await send(
                        identity=attacker, query=mut_q, variables=mut_vars
                    )
                    evidence.append(
                        _phase(
                            phase="attacker-mutation",
                            identity=aname,
                            query=mut_q,
                            variables=mut_vars,
                            status=st2,
                            headers=hdr2,
                            response_body=raw2,
                            url=url,
                        )
                    )

                    # Phase 3: victim read-back
                    st3, body3, raw3, hdr3 = await send(
                        identity=victim, query=base_q, variables=base_vars
                    )
                    evidence.append(
                        _phase(
                            phase="owner-readback",
                            identity=vname,
                            query=base_q,
                            variables=base_vars,
                            status=st3,
                            headers=hdr3,
                            response_body=raw3,
                            url=url,
                        )
                    )
                    after_status = None
                    after_exists = False
                    if isinstance(body3, dict) and isinstance(body3.get("data"), dict):
                        inv = body3["data"].get("invoice")
                        if inv is not None:
                            after_exists = True
                            after_status = inv.get("status") if isinstance(inv, dict) else None
                        elif body3["data"].get("node") is not None:
                            after_exists = True

                    changed = False
                    detail = ""
                    if before_exists and not after_exists:
                        changed = True
                        detail = f"object {target}:{raw_id} deleted (read-back null)"
                    elif before_status != after_status and after_status is not None:
                        changed = True
                        detail = f"status {before_status!r} → {after_status!r}"

                    if not changed:
                        continue

                    report.findings.append(
                        {
                            "id": _fid("bfla", mname, aname, vname, raw_id, detail),
                            "title": (
                                f"BFLA: readonly `{aname}` changed {vname}'s "
                                f"{target} via `{mname}`"
                            ),
                            "severity": "HIGH",
                            "confidence": "high",
                            "cvss_score": 8.1,
                            "category": "bfla",
                            "owasp": "API5:2023 — Broken Function Level Authorization",
                            "outcome": "LEAK_OBJECT",
                            "attacker": aname,
                            "victim": vname,
                            "id_type": target,
                            "object_id": raw_id,
                            "path_id": f"mutation:{mname}",
                            "path_kind": "mutation",
                            "leaked_fields": [],
                            "leaked_sensitive_fields": [],
                            "description": (
                                f"Read-only identity `{aname}` called `{mname}` on "
                                f"{vname}'s {target} id={raw_id}. Owner read-back proves "
                                f"the change: {detail}."
                            ),
                            "evidence": evidence,
                            "remediation": (
                                "Enforce both authentication scope (read vs write) and "
                                "object ownership on every mutating resolver. Do not rely "
                                "on the mutation selection set — authorize before side effects."
                            ),
                        }
                    )
    elif not readers_ro and id_mutations:
        report.coverage.append(
            CoverageGap(
                "writes",
                "ID-based write mutations allowlisted but no readonly identity "
                "provided (use --readonly-identity)",
            )
        )

    return report
