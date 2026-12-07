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

_AUTHZ_DENY_MARKERS = (
    "forbidden",
    "unauthorized",
    "access denied",
    "not authorized",
    "permission",
    "not allowed",
)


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
            out.setdefault("*", msg)
    return out


def _field_error_paths(body: dict[str, Any] | None) -> dict[str, set[str]]:
    """Map alias → set of dotted field paths under that alias that carried an error."""
    out: dict[str, set[str]] = {}
    if not body:
        return out
    errs = body.get("errors")
    if not isinstance(errs, list):
        return out
    for e in errs:
        if not isinstance(e, dict):
            continue
        path = e.get("path")
        if not isinstance(path, list) or not path:
            continue
        alias = str(path[0])
        rest = path[1:]
        if not rest:
            out.setdefault(alias, set()).add("")
            continue
        parts: list[str] = []
        for p in rest:
            if isinstance(p, int):
                if parts:
                    parts[-1] = f"{parts[-1]}[{p}]"
                else:
                    parts.append(f"[{p}]")
            else:
                parts.append(str(p))
        out.setdefault(alias, set()).add(".".join(parts))
    return out


def _is_authz_message(msg: str | None) -> bool:
    if not msg:
        return False
    low = msg.lower()
    return any(m in low for m in _AUTHZ_DENY_MARKERS)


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
        keys = [k for k in value.keys() if k != "__typename"]
        return len(keys) > 0
    return True


def _field_map(value: Any) -> dict[str, Any]:
    if isinstance(value, list):
        merged: dict[str, Any] = {}
        for i, item in enumerate(value):
            flat = flatten_fields(item)
            for k, v in flat.items():
                merged[f"[{i}].{k}"] = v
        return merged
    return flatten_fields(value)


def _leaf_name(path: str) -> str:
    """Last segment of a dotted path, ignoring list indices."""
    cleaned = path.replace("[", ".").replace("]", "")
    parts = [p for p in cleaned.split(".") if p and not p.isdigit()]
    return parts[-1].lower() if parts else path.lower()


def _is_sensitive_key(key: str, sens: set[str]) -> bool:
    cleaned = key.replace("[", ".").replace("]", "")
    return any(part.lower() in sens for part in cleaned.split(".") if part)


def _visible_sensitive(
    flat: dict[str, Any],
    sens: set[str],
    *,
    denied_fields: set[str],
) -> dict[str, Any]:
    """Non-null sensitive fields that were NOT denied by a field-level authz error."""
    out: dict[str, Any] = {}
    for k, v in flat.items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        if not _is_sensitive_key(k, sens):
            continue
        # If this exact path (or its leaf) has a Forbidden error, skip.
        if k in denied_fields or _leaf_name(k) in {_leaf_name(d) for d in denied_fields}:
            continue
        out[k] = v
    return out


def _denied_sensitive_only(
    flat: dict[str, Any],
    sens: set[str],
    *,
    denied_fields: set[str],
    alias_err: str | None,
) -> bool:
    """
    True when the response shape looks like the common trap:
    object present (id/number/…) but every sensitive field is null with a
    Forbidden/authorization error at that field path — i.e. access denied,
    not a leak.
    """
    sens_keys = [k for k in flat if _is_sensitive_key(k, sens)]
    if not sens_keys:
        # No sensitive fields selected at all → do not call this a value leak
        # based on shape alone. Treat as denied if the alias itself errored,
        # otherwise leave to other rules.
        return bool(alias_err and _is_authz_message(alias_err))

    visible = _visible_sensitive(flat, sens, denied_fields=denied_fields)
    if visible:
        return False

    # Every sensitive field is null/empty. Confirm they were denied, not merely absent.
    denied_leaves = {_leaf_name(d) for d in denied_fields}
    for k in sens_keys:
        v = flat[k]
        if v is not None and v != "" and v != [] and v != {}:
            return False
        leaf = _leaf_name(k)
        if leaf in denied_leaves or k in denied_fields:
            continue
        # null without an authz error on that field → not the trap pattern
        if alias_err and _is_authz_message(alias_err):
            continue
        return False
    return True


def _matching_owner_values(
    attacker_flat: dict[str, Any],
    owner_flat: dict[str, Any] | None,
    sens: set[str],
) -> dict[str, Any]:
    """Sensitive attacker values that equal the owner's baseline values."""
    if not owner_flat:
        return {}
    out: dict[str, Any] = {}
    for k, v in attacker_flat.items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        if not _is_sensitive_key(k, sens):
            continue
        if k in owner_flat and owner_flat[k] == v and owner_flat[k] is not None:
            out[k] = v
            continue
        # Also match by leaf name when paths differ slightly (list index, etc.)
        leaf = _leaf_name(k)
        for ok, ov in owner_flat.items():
            if ov is None:
                continue
            if _leaf_name(ok) == leaf and ov == v and _is_sensitive_key(ok, sens):
                out[k] = v
                break
    return out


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

    Rules (value-based, not shape-based):
    - control alias missing/denied → INCONCLUSIVE for the whole cross-test
    - path alias fully denied → DENIED
    - sensitive fields null + Forbidden at errors[].path → DENIED (trap / twin)
    - path alias returns data AND anonymous returns the same → PUBLIC
    - path alias returns sensitive values matching the owner's baseline → LEAK
    - path alias returns sensitive values while a sibling direct path is denied → LEAK_FIELD
    - non-sensitive shape alone (id/number present, secrets null) is NOT a leak
    """
    sens = sensitive or sensitive_field_names()
    err_map = _errors_by_alias(body)
    field_errs = _field_error_paths(body)
    data = (body or {}).get("data") if isinstance(body, dict) else None
    data = data if isinstance(data, dict) else {}

    anon_data: dict[str, Any] = {}
    if isinstance(anonymous_body, dict):
        ad = anonymous_body.get("data")
        if isinstance(ad, dict):
            anon_data = ad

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
            # Control can also be the trap shape on the attacker's own object if
            # they somehow lack rights — treat that as control failure.
            cflat = _field_map(cval)
            cdenied = field_errs.get(control_spec.alias, set())
            if _denied_sensitive_only(cflat, sens, denied_fields=cdenied, alias_err=cerr):
                # Own object with only public leaves is still a valid control
                # when the attacker is reading their own record and sensitive
                # fields are intentionally empty — only fail if EVERYTHING is denied.
                if cval is None:
                    control_ok = False
                    control_outcome = "INCONCLUSIVE"
                else:
                    control_outcome = "ALLOWED_OWN"
            else:
                control_outcome = "ALLOWED_OWN"

    alias_verdicts: list[AliasVerdict] = []
    public_aliases: set[str] = set()

    path_aliases = [a for a in probe.aliases if a.role == "path"]

    denied_direct = False
    for a in path_aliases:
        val = data.get(a.alias)
        err = err_map.get(a.alias)
        flat = _field_map(val) if val is not None else {}
        denied_f = field_errs.get(a.alias, set())
        if a.path.kind == "direct" and (
            _is_denied(val, err)
            or not _nonempty_object(val)
            or _denied_sensitive_only(flat, sens, denied_fields=denied_f, alias_err=err)
        ):
            denied_direct = True

    for a in path_aliases:
        val = data.get(a.alias)
        err = err_map.get(a.alias) or err_map.get("*")
        view = val
        if isinstance(val, list):
            view = val[0] if val else None

        flat = _field_map(view) if view is not None else {}
        denied_f = field_errs.get(a.alias, set())

        # Whole-alias deny or empty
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

        # Trap / twin: shape present, sensitive fields null + Forbidden → DENIED
        if _denied_sensitive_only(flat, sens, denied_fields=denied_f, alias_err=err):
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="INCONCLUSIVE" if not control_ok else "DENIED",
                    value=val,
                    error_message=err,
                    notes="sensitive fields null with authorization error (denied, not a leak)",
                )
            )
            continue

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

        visible_sens = _visible_sensitive(flat, sens, denied_fields=denied_f)
        owner_match = _matching_owner_values(flat, victim_baseline_fields, sens)
        leaked = sorted(flat.keys())
        sens_hits = sorted(set(list(visible_sens.keys()) + list(owner_match.keys())))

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

        # Value-based leak: attacker sees the same sensitive values the owner sees
        if owner_match:
            if a.path.kind == "nested":
                outcome = "LEAK_FIELD"
            else:
                # node / direct / nodes: full-object secret values → LEAK_OBJECT
                outcome = "LEAK_OBJECT"
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome=outcome,
                    value=val,
                    leaked_fields=leaked,
                    leaked_sensitive_fields=sorted(owner_match.keys()),
                    notes="attacker-visible sensitive values match owner baseline",
                )
            )
            continue

        # Sensitive values present but no owner baseline to compare — still a
        # leak if they are non-null and a sibling direct path is denied.
        if visible_sens and denied_direct and a.path.kind in {"nested", "node", "nodes"}:
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome="LEAK_FIELD",
                    value=val,
                    leaked_fields=leaked,
                    leaked_sensitive_fields=sorted(visible_sens.keys()),
                    notes="sensitive fields via alternate path while direct denied",
                )
            )
            continue

        if visible_sens:
            outcome = "LEAK_FIELD" if a.path.kind == "nested" else "LEAK_OBJECT"
            alias_verdicts.append(
                AliasVerdict(
                    alias=a.alias,
                    path_id=a.path.path_id,
                    path_kind=a.path.kind,
                    outcome=outcome,
                    value=val,
                    leaked_fields=leaked,
                    leaked_sensitive_fields=sorted(visible_sens.keys()),
                    notes="non-null sensitive fields returned to attacker",
                )
            )
            continue

        # Non-sensitive shape only (id / number / …) — not a confirmed leak
        alias_verdicts.append(
            AliasVerdict(
                alias=a.alias,
                path_id=a.path.path_id,
                path_kind=a.path.kind,
                outcome="DENIED",
                value=val,
                leaked_fields=leaked,
                notes="object shape without attacker-visible sensitive values",
            )
        )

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
