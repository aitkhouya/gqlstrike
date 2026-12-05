"""Classify multi-path authz probe results into outcomes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from gqlstrike.core.probe_builder import AliasSpec, Probe, flatten_fields, sensitive_field_names

Outcome = Literal[
    "ALLOWED_OWN",
    "DENIED",
    "LEAK_OBJECT",
    "LEAK_FIELD",
    "PUBLIC",
    "INCONCLUSIVE",
]


@dataclass
class AliasVerdict:
    alias: str
    path_id: str
    path_kind: str
    outcome: Outcome
    value: Any
    error_message: str | None = None
    leaked_fields: list[str] = field(default_factory=list)
    leaked_sensitive_fields: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ProbeVerdict:
    control_ok: bool
    control_outcome: Outcome | None
    aliases: list[AliasVerdict]
    public_aliases: set[str] = field(default_factory=set)


def _errors_by_alias(body: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not body:
        return out
    errs = body.get("errors")
    if not isinstance(errs, list):
        return out
    for e in errs:
        if not isinstance(e, dict):
            continue
        path = e.get("path")
        msg = str(e.get("message") or "")
        if isinstance(path, list) and path:
            alias = str(path[0])
            out.setdefault(alias, msg)
        else:
            # unscoped error — attach to "*"
            out.setdefault("*", msg)
    return out


def _is_denied(value: Any, err: str | None) -> bool:
    if value is None:
        return True
    if isinstance(value, list) and len(value) == 0 and err:
        return True
    if err and value is None:
        return True
    return False


def _nonempty_object(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, list):
        return any(_nonempty_object(x) for x in value)
    if isinstance(value, dict):
        # ignore typename-only
        keys = [k for k in value.keys() if k != "__typename"]
        return len(keys) > 0
    return True


def _field_map(value: Any) -> dict[str, Any]:
    if isinstance(value, list):
        # merge list items
        merged: dict[str, Any] = {}
        for i, item in enumerate(value):
            flat = flatten_fields(item)
            for k, v in flat.items():
                merged[f"[{i}].{k}"] = v
        return merged
    return flatten_fields(value)


def classify_probe_response(
    probe: Probe,
    body: dict[str, Any] | None,
    *,
    anonymous_body: dict[str, Any] | None = None,
    sensitive: set[str] | None = None,
    victim_baseline_fields: dict[str, Any] | None = None,
) -> ProbeVerdict:
    """
    Classify each alias in a probe response.

    Rules (Must):
    - control alias missing/denied → INCONCLUSIVE for the whole cross-test
      (individual path aliases still get a verdict, but findings should be
      marked inconclusive).
    - path alias denied → DENIED
    - path alias returns data AND anonymous returns the same → PUBLIC
    - path alias returns data matching victim baseline → LEAK_OBJECT
    - path alias returns sensitive fields not present / null on a denied
      direct path sibling → LEAK_FIELD (BOPLA)
    - path alias returns data → LEAK_OBJECT (default when control ok)
    """
    sens = sensitive or sensitive_field_names()
    err_map = _errors_by_alias(body)
    data = (body or {}).get("data") if isinstance(body, dict) else None
    data = data if isinstance(data, dict) else {}

    anon_data: dict[str, Any] = {}
    if isinstance(anonymous_body, dict):
        ad = anonymous_body.get("data")
        if isinstance(ad, dict):
            anon_data = ad

    # Control
    control_ok = True
    control_outcome: Outcome | None = None
    control_spec = next((a for a in probe.aliases if a.role == "control"), None)
    if control_spec is not None:
        cval = data.get(control_spec.alias)
        cerr = err_map.get(control_spec.alias) or err_map.get("*")
        if _is_denied(cval, cerr) or not _nonempty_object(cval):
            control_ok = False
            control_outcome = "INCONCLUSIVE"
        else:
            control_outcome = "ALLOWED_OWN"

    alias_verdicts: list[AliasVerdict] = []
    public_aliases: set[str] = set()

    # Index path aliases
    path_aliases = [a for a in probe.aliases if a.role == "path"]

    # Prefer a direct-path denial as BOPLA signal when nested returns sensitive fields
    denied_direct = False
    for a in path_aliases:
        val = data.get(a.alias)
        err = err_map.get(a.alias)
        if a.path.kind == "direct" and _is_denied(val, err):
            denied_direct = True

    for a in path_aliases:
        val = data.get(a.alias)
        err = err_map.get(a.alias)
        # nodes() returns a list — unwrap first element when present
        view = val
        if isinstance(val, list):
            view = val[0] if val else None

        if _is_denied(view, err) or not _nonempty_object(view):
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="INCONCLUSIVE" if not control_ok else "DENIED",
                    value=val,
                    error_message=err,
                    notes="control failed" if not control_ok else "access denied",
                )
            )
            continue

        # Public control (unwrap list responses the same way as view)
        aval = anon_data.get(a.alias)
        aval_view = aval[0] if isinstance(aval, list) and aval else aval
        if _nonempty_object(aval_view) and _roughly_same(view, aval_view):
            public_aliases.add(a.alias)
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="PUBLIC",
                    value=val,
                    notes="anonymous identity received equivalent data",
                )
            )
            continue

        flat = _field_map(view)
        leaked = sorted(flat.keys())
        sens_hits = sorted(
            {
                k
                for k in leaked
                if any(part.lower() in sens for part in k.replace("[", ".").replace("]", "").split("."))
            }
        )

        if not control_ok:
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="INCONCLUSIVE",
                    value=val,
                    leaked_fields=leaked,
                    leaked_sensitive_fields=sens_hits,
                    notes="control alias failed; do not treat as confirmed leak",
                )
            )
            continue

        # BOPLA: nested/node returns sensitive fields while direct was denied
        if sens_hits and denied_direct and a.path.kind in {"nested", "node", "nodes"}:
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="LEAK_FIELD",
                    value=val,
                    leaked_fields=leaked,
                    leaked_sensitive_fields=sens_hits,
                    notes="sensitive fields via alternate path while direct denied",
                )
            )
            continue

        # Compare to victim baseline if provided
        if victim_baseline_fields:
            # if any overlapping field matches baseline → object leak
            overlap = {
                k: flat[k]
                for k in flat
                if k in victim_baseline_fields and flat[k] == victim_baseline_fields[k]
            }
            if overlap or flat:
                outcome: Outcome = "LEAK_FIELD" if sens_hits and a.path.kind == "nested" else "LEAK_OBJECT"
                alias_verdicts.append(
                    AliasVerdict(
                        alias=a.alias,
                        path_id=a.path.path_id,
                        path_kind=a.path.kind,
                        outcome=outcome,
                        value=val,
                        leaked_fields=leaked,
                        leaked_sensitive_fields=sens_hits,
                    )
                )
                continue

        outcome = "LEAK_FIELD" if (sens_hits and a.path.kind == "nested" and denied_direct) else "LEAK_OBJECT"
        if sens_hits and a.path.kind == "nested":
            outcome = "LEAK_FIELD"
        alias_verdicts.append(
            AliasVerdict(
                alias=a.alias,
                path_id=a.path.path_id,
                path_kind=a.path.kind,
                outcome=outcome,
                value=val,
                leaked_fields=leaked,
                leaked_sensitive_fields=sens_hits,
            )
        )

    # Also record control as an AliasVerdict for evidence completeness
    if control_spec is not None:
        cval = data.get(control_spec.alias)
        cerr = err_map.get(control_spec.alias)
        alias_verdicts.insert(
            0,
            AliasVerdict(
                alias="control",
                path_id=control_spec.path.path_id,
                path_kind=control_spec.path.kind,
                outcome=control_outcome or "INCONCLUSIVE",
                value=cval,
                error_message=cerr,
            ),
        )

    return ProbeVerdict(
        control_ok=control_ok if control_spec is not None else True,
        control_outcome=control_outcome,
        aliases=alias_verdicts,
        public_aliases=public_aliases,
    )


def _roughly_same(a: Any, b: Any) -> bool:
    """Structural equality ignoring __typename-only differences."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        ka = {k: v for k, v in a.items() if k != "__typename"}
        kb = {k: v for k, v in b.items() if k != "__typename"}
        if ka.keys() != kb.keys():
            return False
        return all(_roughly_same(ka[k], kb[k]) for k in ka)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_roughly_same(x, y) for x, y in zip(a, b))
    return a == b
