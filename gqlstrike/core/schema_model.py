"""Build a walkable schema model from introspection JSON or SDL."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from graphql import (
    GraphQLSchema,
    build_client_schema,
    build_schema,
    get_introspection_query,
    graphql_sync,
    print_schema,
)

logger = logging.getLogger(__name__)


@dataclass
class ArgInfo:
    name: str
    type_name: str
    required: bool
    is_list: bool
    of_id: bool


@dataclass
class FieldInfo:
    name: str
    type_name: str
    kind: str
    is_list: bool
    args: list[ArgInfo] = field(default_factory=list)
    possible_types: list[str] = field(default_factory=list)


@dataclass
class TypeInfo:
    name: str
    kind: str
    fields: dict[str, FieldInfo] = field(default_factory=dict)
    interfaces: list[str] = field(default_factory=list)
    possible_types: list[str] = field(default_factory=list)


@dataclass
class SchemaModel:
    """Compact, authz-oriented view of a GraphQL schema."""

    query_type: str | None
    mutation_type: str | None
    types: dict[str, TypeInfo]
    has_node: bool = False
    has_nodes: bool = False
    source: str = "introspection"

    def query_fields(self) -> dict[str, FieldInfo]:
        if not self.query_type or self.query_type not in self.types:
            return {}
        return self.types[self.query_type].fields

    def type_fields(self, type_name: str) -> dict[str, FieldInfo]:
        t = self.types.get(type_name)
        return t.fields if t else {}


def _unwrap_type_ref(tref: dict[str, Any]) -> tuple[str | None, str | None, bool, bool]:
    """
    Walk NON_NULL / LIST wrappers.

    Returns ``(leaf_name, leaf_kind, is_list, required)``.
    """
    is_list = False
    required = False
    cur: dict[str, Any] | None = tref
    while cur and isinstance(cur, dict):
        kind = cur.get("kind")
        if kind == "NON_NULL":
            required = True
            cur = cur.get("ofType")
            continue
        if kind == "LIST":
            is_list = True
            cur = cur.get("ofType")
            continue
        return (
            cur.get("name") if isinstance(cur.get("name"), str) else None,
            kind if isinstance(kind, str) else None,
            is_list,
            required,
        )
    return None, None, is_list, required


def _arg_info(arg: dict[str, Any]) -> ArgInfo | None:
    name = arg.get("name")
    if not isinstance(name, str):
        return None
    tref = arg.get("type")
    if not isinstance(tref, dict):
        return None
    leaf, kind, is_list, required = _unwrap_type_ref(tref)
    of_id = (leaf == "ID") or (name.lower() in {"id", "ids"} and kind in {"SCALAR", None})
    return ArgInfo(
        name=name,
        type_name=leaf or "Unknown",
        required=required,
        is_list=is_list,
        of_id=of_id or (leaf == "ID"),
    )


def _field_info(field: dict[str, Any], types_index: dict[str, dict[str, Any]]) -> FieldInfo | None:
    name = field.get("name")
    if not isinstance(name, str) or name.startswith("__"):
        return None
    tref = field.get("type")
    if not isinstance(tref, dict):
        return None
    leaf, kind, is_list, _req = _unwrap_type_ref(tref)
    args: list[ArgInfo] = []
    raw_args = field.get("args")
    if isinstance(raw_args, list):
        for a in raw_args:
            if isinstance(a, dict):
                ai = _arg_info(a)
                if ai:
                    args.append(ai)
    possible: list[str] = []
    if leaf and leaf in types_index:
        tt = types_index[leaf]
        tkind = tt.get("kind")
        if tkind in {"INTERFACE", "UNION"}:
            pts = tt.get("possibleTypes") or []
            for p in pts:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    possible.append(str(p["name"]))
        kind = tkind if isinstance(tkind, str) else (kind or "OBJECT")
    return FieldInfo(
        name=name,
        type_name=leaf or "Unknown",
        kind=kind or "OBJECT",
        is_list=is_list,
        args=args,
        possible_types=possible,
    )


def model_from_introspection_schema(schema: dict[str, Any], *, source: str = "introspection") -> SchemaModel:
    """Build a SchemaModel from an introspection ``__schema`` object."""
    types_list = schema.get("types") if isinstance(schema.get("types"), list) else []
    types_index: dict[str, dict[str, Any]] = {}
    for t in types_list:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            types_index[str(t["name"])] = t

    model_types: dict[str, TypeInfo] = {}
    for name, t in types_index.items():
        if name.startswith("__"):
            continue
        kind = str(t.get("kind") or "OBJECT")
        info = TypeInfo(name=name, kind=kind)
        ifaces = t.get("interfaces") or []
        if isinstance(ifaces, list):
            for i in ifaces:
                if isinstance(i, dict) and isinstance(i.get("name"), str):
                    info.interfaces.append(str(i["name"]))
        pts = t.get("possibleTypes") or []
        if isinstance(pts, list):
            for p in pts:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    info.possible_types.append(str(p["name"]))
        fields = t.get("fields")
        if isinstance(fields, list):
            for f in fields:
                if isinstance(f, dict):
                    fi = _field_info(f, types_index)
                    if fi:
                        info.fields[fi.name] = fi
        # INPUT_OBJECT uses inputFields instead of fields
        input_fields = t.get("inputFields")
        if isinstance(input_fields, list):
            for f in input_fields:
                if isinstance(f, dict):
                    fi = _field_info(f, types_index)
                    if fi:
                        info.fields[fi.name] = fi
        model_types[name] = info

    qt = schema.get("queryType")
    query_name = str(qt["name"]) if isinstance(qt, dict) and qt.get("name") else None
    mt = schema.get("mutationType")
    mutation_name = str(mt["name"]) if isinstance(mt, dict) and mt.get("name") else None

    has_node = False
    has_nodes = False
    if query_name and query_name in model_types:
        qf = model_types[query_name].fields
        if "node" in qf:
            has_node = True
        if "nodes" in qf:
            has_nodes = True

    return SchemaModel(
        query_type=query_name,
        mutation_type=mutation_name,
        types=model_types,
        has_node=has_node,
        has_nodes=has_nodes,
        source=source,
    )


def load_schema_file(path: Path) -> SchemaModel:
    """Load a schema from an SDL (``.graphql``/``.gql``) or introspection JSON file."""
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict):
            if "__schema" in data:
                return model_from_introspection_schema(data["__schema"], source="json")
            if "data" in data and isinstance(data["data"], dict) and "__schema" in data["data"]:
                return model_from_introspection_schema(data["data"]["__schema"], source="json")
            if "queryType" in data or "types" in data:
                return model_from_introspection_schema(data, source="json")
        raise ValueError(f"Unrecognized introspection JSON shape in {path}")
    gql_schema = build_schema(text)
    intro = graphql_sync(gql_schema, get_introspection_query(descriptions=False))
    if intro.errors or not intro.data:
        raise ValueError(f"Failed to introspect SDL from {path}: {intro.errors}")
    schema_obj = intro.data["__schema"]
    return model_from_introspection_schema(schema_obj, source="sdl")


def schema_to_sdl(schema: dict[str, Any]) -> str:
    """Best-effort: turn an introspection schema into SDL (for debugging)."""
    try:
        client = build_client_schema({"__schema": schema})
        return print_schema(client)
    except Exception as e:  # noqa: BLE001
        logger.debug("schema_to_sdl failed: %s", e)
        return ""


def graphql_schema_from_model_source(schema: dict[str, Any]) -> GraphQLSchema | None:
    """Build a GraphQLSchema from introspection for query validation."""
    try:
        return build_client_schema({"__schema": schema})
    except Exception as e:  # noqa: BLE001
        logger.debug("build_client_schema failed: %s", e)
        return None
