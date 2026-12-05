"""Build aliased multi-path GraphQL probes with a control alias."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from gqlstrike.core.id_harvest import ObjectRef, encode_global_id
from gqlstrike.core.path_graph import AccessPath
from gqlstrike.core.schema_model import SchemaModel


DEFAULT_SENSITIVE = frozenset(
    {
        "email",
        "phone",
        "mobile",
        "ssn",
        "password",
        "passwordhash",
        "token",
        "apitoken",
        "apitokens",
        "secret",
        "iban",
        "accountnumber",
        "role",
        "roles",
        "permissions",
        "salary",
        "dob",
        "dateofbirth",
        "address",
        "ssnlast4",
        "privatekey",
        "refreshToken",
        "refreshtoken",
        "accessToken",
        "accesstoken",
    }
)


@dataclass
class AliasSpec:
    alias: str
    path: AccessPath
    object_ref: ObjectRef
    role: str  # "control" | "path"


@dataclass
class Probe:
    """One aliased query covering control + N paths toward the same victim object."""

    query: str
    variables: dict[str, Any]
    aliases: list[AliasSpec]
    victim_ref: ObjectRef
    attacker_control_ref: ObjectRef | None


def _selection(fields: tuple[str, ...] | list[str], concrete: str | None) -> str:
    body = " ".join(fields) if fields else "__typename"
    if concrete:
        return f"... on {concrete} {{ {body} }}"
    return body


def _sanitize_alias(s: str) -> str:
    out = []
    for ch in s:
        if ch.isalnum() or ch == "_":
            out.append(ch)
        else:
            out.append("_")
    a = "".join(out)
    if not a or a[0].isdigit():
        a = "p_" + a
    return a[:60]


def resolve_id_for_path(path: AccessPath, ref: ObjectRef) -> str:
    """Pick the ID string a path expects (raw or Relay global)."""
    if path.wants_global_id:
        if ref.global_id:
            return ref.global_id
        if ref.type_name:
            return encode_global_id(ref.type_name, ref.raw_id)
        # last resort: encode with target type
        return encode_global_id(path.target_type, ref.raw_id)
    # Prefer raw id; if we only have a global, decode already stored raw_id
    return ref.raw_id


def build_field_call(
    path: AccessPath,
    *,
    alias: str,
    var_name: str,
) -> str:
    """Render one aliased field selection for a path (variables used for IDs)."""
    if path.kind == "node":
        sel = _selection(path.selection_hint, path.concrete_type or path.target_type)
        return f"{alias}: node(id: ${var_name}) {{ {sel} }}"
    if path.kind == "nodes":
        sel = _selection(path.selection_hint, path.concrete_type or path.target_type)
        return f"{alias}: nodes(ids: [${var_name}]) {{ {sel} }}"
    if path.kind == "direct":
        assert path.root_field and path.id_arg
        sel = _selection(path.selection_hint, path.concrete_type)
        # If return is a list, still select fields on items
        return f"{alias}: {path.root_field}({path.id_arg}: ${var_name}) {{ {sel} }}"
    if path.kind == "nested":
        # steps[0] is the root hop
        if not path.steps:
            raise ValueError(f"nested path without steps: {path.path_id}")
        root = path.steps[0]
        rest = path.steps[1:]
        # Build innermost selection first
        inner = _selection(path.selection_hint, path.concrete_type or path.target_type)
        for step in reversed(rest):
            # Nested hops: we do not pass IDs on intermediate hops in Must
            # (only root id_arg). Intermediate id args would need extra vars.
            if step.is_list:
                inner = f"{step.field} {{ {inner} }}"
            else:
                inner = f"{step.field} {{ {inner} }}"
        if path.id_arg or root.arg_name:
            arg = path.id_arg or root.arg_name
            return f"{alias}: {root.field}({arg}: ${var_name}) {{ {inner} }}"
        return f"{alias}: {root.field} {{ {inner} }}"
    if path.kind == "list":
        # List paths are for harvesting, not cross-ID probes
        sel = _selection(path.selection_hint, path.concrete_type)
        assert path.root_field
        return f"{alias}: {path.root_field} {{ {sel} }}"
    raise ValueError(f"unknown path kind: {path.kind}")


def build_multi_path_probe(
    *,
    paths: list[AccessPath],
    victim_ref: ObjectRef,
    control_ref: ObjectRef | None,
    control_path: AccessPath | None = None,
) -> Probe:
    """
    Build a single query with:
    - ``control`` alias: attacker reads their own object (if control_ref given)
    - one alias per path targeting ``victim_ref``
    """
    aliases: list[AliasSpec] = []
    var_defs: list[str] = []
    variables: dict[str, Any] = {}
    selections: list[str] = []

    # Control alias — prefer a direct or node path matching control type
    if control_ref is not None:
        cpath = control_path
        if cpath is None:
            # Prefer direct path for same type, else node, else first path of same type
            same = [p for p in paths if p.target_type == (control_ref.type_name or p.target_type)]
            cpath = next((p for p in same if p.kind == "direct"), None)
            if cpath is None:
                cpath = next((p for p in same if p.kind == "node"), None)
            if cpath is None and same:
                cpath = same[0]
            if cpath is None and paths:
                cpath = paths[0]
        if cpath is not None and cpath.kind != "list":
            vid = "id_control"
            var_defs.append(f"${vid}: ID!")
            variables[vid] = resolve_id_for_path(cpath, control_ref)
            selections.append(build_field_call(cpath, alias="control", var_name=vid))
            aliases.append(AliasSpec(alias="control", path=cpath, object_ref=control_ref, role="control"))

    for i, path in enumerate(paths):
        if path.kind == "list":
            continue
        # Nested without any id arg cannot target a specific foreign object
        if path.kind == "nested" and not (path.id_arg or (path.steps and path.steps[0].arg_name)):
            continue
        alias = _sanitize_alias(f"p{i}_{path.kind}_{path.target_type}")
        vid = f"id_{i}"
        var_defs.append(f"${vid}: ID!")
        variables[vid] = resolve_id_for_path(path, victim_ref)
        selections.append(build_field_call(path, alias=alias, var_name=vid))
        aliases.append(AliasSpec(alias=alias, path=path, object_ref=victim_ref, role="path"))

    if not selections:
        raise ValueError("no selections to build probe")

    var_block = "(" + ", ".join(var_defs) + ")" if var_defs else ""
    query = f"query AuthzProbe{var_block} {{\n  " + "\n  ".join(selections) + "\n}"
    return Probe(
        query=query,
        variables=variables,
        aliases=aliases,
        victim_ref=victim_ref,
        attacker_control_ref=control_ref,
    )


def sensitive_field_names(extra: list[str] | None = None) -> set[str]:
    s = {x.lower() for x in DEFAULT_SENSITIVE}
    if extra:
        s.update(x.lower() for x in extra)
    return s


def flatten_fields(value: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten a JSON value into dotted paths → scalar/list-of-scalar."""
    out: dict[str, Any] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            if k == "__typename":
                continue
            p = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (dict, list)):
                out.update(flatten_fields(v, p))
            else:
                out[p] = v
    elif isinstance(value, list):
        if not value:
            out[prefix + "[]"] = []
            return out
        if all(not isinstance(x, (dict, list)) for x in value):
            out[prefix] = value
            return out
        for i, item in enumerate(value):
            out.update(flatten_fields(item, f"{prefix}[{i}]"))
    else:
        out[prefix] = value
    return out
