"""Enumerate GraphQL access paths to object types (direct, node, nested, list)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from gqlstrike.core.schema_model import FieldInfo, SchemaModel

PathKind = Literal["direct", "node", "nodes", "list", "nested"]


@dataclass(frozen=True)
class PathStep:
    """One field hop in a nested path."""

    field: str
    type_name: str
    is_list: bool
    arg_name: str | None = None  # when this hop needs an ID argument


@dataclass(frozen=True)
class AccessPath:
    """A way to reach an object of ``target_type`` from the Query root."""

    path_id: str
    kind: PathKind
    target_type: str
    # For direct/list: root field name
    root_field: str | None = None
    id_arg: str | None = None  # argument that takes the object id
    # For nested: steps from Query root down to the target
    steps: tuple[PathStep, ...] = ()
    # Concrete type for interface/union selections
    concrete_type: str | None = None
    # Whether this path expects a Relay global ID
    wants_global_id: bool = False
    # Extra scalar fields to request on the target (filled later by probe builder)
    selection_hint: tuple[str, ...] = ()


def _id_args(field: FieldInfo) -> list[str]:
    return [a.name for a in field.args if a.of_id]


def _is_objectish(kind: str) -> bool:
    return kind in {"OBJECT", "INTERFACE", "UNION"}


def _scalarish_fields(model: SchemaModel, type_name: str, *, limit: int = 12) -> list[str]:
    """Pick a small selection of leaf fields (plus id / __typename)."""
    t = model.types.get(type_name)
    if not t:
        return ["__typename"]
    leaves: list[str] = []
    if "id" in t.fields:
        leaves.append("id")
    leaves.append("__typename")
    for name, f in t.fields.items():
        if name in leaves:
            continue
        if f.kind in {"SCALAR", "ENUM"} and not f.is_list and not f.args:
            leaves.append(name)
        if len(leaves) >= limit:
            break
    return leaves


def enumerate_paths(
    model: SchemaModel,
    *,
    max_depth: int = 3,
    target_types: set[str] | None = None,
) -> list[AccessPath]:
    """
    Build access paths for object types reachable from Query.

    - ``direct``: ``rootField(id: …)`` returning the type (or list of it)
    - ``node`` / ``nodes``: Relay global ID entry points when present
    - ``list``: root fields returning a list of the type with no ID arg (harvest only;
      cross-tests use IDs from these lists via other paths)
    - ``nested``: Query → … → field returning the target type, with at most one ID arg
      on the root hop
    """
    if not model.query_type:
        return []
    qfields = model.query_fields()
    paths: list[AccessPath] = []
    seen: set[str] = set()

    def _add(p: AccessPath) -> None:
        if p.path_id in seen:
            return
        if target_types and p.target_type not in target_types:
            # still allow if concrete matches
            if not p.concrete_type or p.concrete_type not in target_types:
                return
        seen.add(p.path_id)
        paths.append(p)

    # Relay node / nodes
    if model.has_node and "node" in qfields:
        nf = qfields["node"]
        # node returns Node interface — expand possible types
        concretes = nf.possible_types or [
            n for n, t in model.types.items() if "Node" in t.interfaces or n == "Node"
        ]
        # Prefer types that implement Node
        node_impls = [
            n for n, t in model.types.items() if "Node" in (t.interfaces or []) and t.kind == "OBJECT"
        ]
        use = node_impls or concretes
        for ct in use:
            if target_types and ct not in target_types:
                continue
            sel = tuple(_scalarish_fields(model, ct))
            _add(
                AccessPath(
                    path_id=f"node:{ct}",
                    kind="node",
                    target_type=ct,
                    root_field="node",
                    id_arg="id",
                    concrete_type=ct,
                    wants_global_id=True,
                    selection_hint=sel,
                )
            )
    if model.has_nodes and "nodes" in qfields:
        for ct in [
            n for n, t in model.types.items() if "Node" in (t.interfaces or []) and t.kind == "OBJECT"
        ]:
            if target_types and ct not in target_types:
                continue
            sel = tuple(_scalarish_fields(model, ct))
            _add(
                AccessPath(
                    path_id=f"nodes:{ct}",
                    kind="nodes",
                    target_type=ct,
                    root_field="nodes",
                    id_arg="ids",
                    concrete_type=ct,
                    wants_global_id=True,
                    selection_hint=sel,
                )
            )

    # Direct root fields with ID args
    for fname, f in qfields.items():
        if fname in {"node", "nodes"}:
            continue
        if not _is_objectish(f.kind):
            continue
        id_args = _id_args(f)
        target = f.type_name
        concretes = f.possible_types or ([target] if f.kind == "OBJECT" else [])
        if id_args:
            for ct in concretes:
                if target_types and ct not in target_types and ct != target:
                    if target_types and target not in target_types:
                        continue
                use_type = ct if ct in model.types else target
                if target_types and use_type not in target_types:
                    continue
                sel = tuple(_scalarish_fields(model, use_type))
                kind: PathKind = "list" if f.is_list else "direct"
                # Prefer calling ID-arg list roots "direct" when they take an id filter
                if f.is_list and id_args:
                    kind = "direct"
                _add(
                    AccessPath(
                        path_id=f"{kind}:{fname}:{use_type}",
                        kind="direct",
                        target_type=use_type,
                        root_field=fname,
                        id_arg=id_args[0],
                        concrete_type=use_type if use_type != target else None,
                        wants_global_id=False,
                        selection_hint=sel,
                    )
                )
        elif f.is_list and f.kind == "OBJECT":
            if target_types and target not in target_types:
                continue
            sel = tuple(_scalarish_fields(model, target))
            _add(
                AccessPath(
                    path_id=f"list:{fname}:{target}",
                    kind="list",
                    target_type=target,
                    root_field=fname,
                    id_arg=None,
                    selection_hint=sel,
                )
            )

    # Nested paths: root field (optionally with ID) → object fields → target
    def _walk(
        current_type: str,
        steps: list[PathStep],
        root_field: str,
        root_id_arg: str | None,
        depth: int,
        stack: set[str],
    ) -> None:
        if depth > max_depth:
            return
        t = model.types.get(current_type)
        if not t:
            return
        for fname, f in t.fields.items():
            if not _is_objectish(f.kind):
                continue
            # Skip fields that need non-id required args we cannot fill
            hard_args = [a for a in f.args if a.required and not a.of_id]
            if hard_args:
                continue
            id_arg = next((a.name for a in f.args if a.of_id), None)
            next_type = f.type_name
            if next_type in stack:
                continue
            step = PathStep(field=fname, type_name=next_type, is_list=f.is_list, arg_name=id_arg)
            new_steps = steps + [step]
            concretes = f.possible_types or ([next_type] if f.kind == "OBJECT" else [])
            for ct in concretes:
                if target_types and ct not in target_types:
                    pass
                else:
                    sel = tuple(_scalarish_fields(model, ct))
                    pid = "nested:" + "/".join([s.field for s in new_steps] + [ct])
                    _add(
                        AccessPath(
                            path_id=pid,
                            kind="nested",
                            target_type=ct,
                            root_field=root_field,
                            id_arg=root_id_arg,
                            steps=tuple(new_steps),
                            concrete_type=ct,
                            wants_global_id=False,
                            selection_hint=sel,
                        )
                    )
            # Continue walking into this type
            if depth < max_depth:
                _walk(
                    next_type,
                    new_steps,
                    root_field,
                    root_id_arg,
                    depth + 1,
                    stack | {next_type},
                )

    for fname, f in qfields.items():
        if fname in {"node", "nodes"}:
            continue
        if not _is_objectish(f.kind):
            continue
        hard_args = [a for a in f.args if a.required and not a.of_id]
        if hard_args:
            continue
        id_args = _id_args(f)
        root_id = id_args[0] if id_args else None
        # For nested discovery, start from the root field's return type
        start = PathStep(field=fname, type_name=f.type_name, is_list=f.is_list, arg_name=root_id)
        _walk(
            f.type_name,
            [start],
            fname,
            root_id,
            1,
            {f.type_name},
        )

    return paths


def paths_for_type(paths: list[AccessPath], type_name: str) -> list[AccessPath]:
    return [p for p in paths if p.target_type == type_name or p.concrete_type == type_name]


def cross_testable_paths(paths: list[AccessPath]) -> list[AccessPath]:
    """Paths that can target a specific foreign ID (exclude unfiltered lists)."""
    return [p for p in paths if p.kind in {"direct", "node", "nodes", "nested"} and (p.id_arg or p.kind == "nested")]
