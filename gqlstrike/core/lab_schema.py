"""In-process GraphQL lab schema with configurable authorization policies.

Used only by pytest. Policies:
- protected: every path checks ownership
- open_node: named queries check ownership, node(id:) does not
- open_nested: direct user(id) denied for foreign ids, but organization.members leaks
- public: everything readable
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from graphql import (
    GraphQLArgument,
    GraphQLField,
    GraphQLID,
    GraphQLInterfaceType,
    GraphQLList,
    GraphQLNonNull,
    GraphQLObjectType,
    GraphQLSchema,
    GraphQLString,
    GraphQLFieldMap,
)

from gqlstrike.core.id_harvest import encode_global_id


Policy = str  # protected | open_node | open_nested | public


@dataclass
class LabUser:
    id: str
    email: str
    role: str
    org_id: str


@dataclass
class LabOrg:
    id: str
    name: str
    member_ids: list[str] = field(default_factory=list)


@dataclass
class LabState:
    users: dict[str, LabUser]
    orgs: dict[str, LabOrg]
    # token -> user id
    tokens: dict[str, str]
    policy: Policy = "protected"


def default_lab_state(policy: Policy = "protected") -> LabState:
    alice = LabUser(id="1", email="alice@example.com", role="user", org_id="10")
    bob = LabUser(id="2", email="bob@example.com", role="user", org_id="10")
    admin = LabUser(id="3", email="admin@example.com", role="admin", org_id="10")
    org = LabOrg(id="10", name="Acme", member_ids=["1", "2", "3"])
    return LabState(
        users={"1": alice, "2": bob, "3": admin},
        orgs={"10": org},
        tokens={
            "token-alice": "1",
            "token-bob": "2",
            "token-admin": "3",
        },
        policy=policy,
    )


def _viewer(state: LabState, info: Any) -> LabUser | None:
    ctx = info.context or {}
    auth = ctx.get("authorization") or ctx.get("Authorization") or ""
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        tok = auth.split(" ", 1)[1].strip()
        uid = state.tokens.get(tok)
        if uid:
            return state.users.get(uid)
    return None


def _forbid(msg: str = "Forbidden") -> None:
    raise Exception(msg)  # GraphQL will put this in errors


def build_lab_schema(state: LabState) -> GraphQLSchema:
    """Build a GraphQLSchema bound to ``state`` (policy read at resolve time)."""

    def resolve_user_fields(user: LabUser) -> dict[str, Any]:
        return {
            "id": user.id,
            "email": user.email,
            "role": user.role,
            "orgId": user.org_id,
            "__typename": "User",
        }

    # Forward declare
    node_interface = GraphQLInterfaceType(
        "Node",
        fields=lambda: {
            "id": GraphQLField(GraphQLNonNull(GraphQLID)),
        },
        resolve_type=lambda obj, *_a: obj.get("__typename") if isinstance(obj, dict) else None,
    )

    def user_fields() -> GraphQLFieldMap:
        return {
            "id": GraphQLField(GraphQLNonNull(GraphQLID), resolve=lambda u, _i: u["id"] if isinstance(u, dict) else u.id),
            "email": GraphQLField(GraphQLString, resolve=lambda u, _i: u["email"] if isinstance(u, dict) else u.email),
            "role": GraphQLField(GraphQLString, resolve=lambda u, _i: u["role"] if isinstance(u, dict) else u.role),
            "orgId": GraphQLField(GraphQLID, resolve=lambda u, _i: u["orgId"] if isinstance(u, dict) else u.org_id),
        }

    user_type = GraphQLObjectType(
        "User",
        interfaces=[node_interface],
        fields=user_fields,
        is_type_of=lambda obj, *_a: (isinstance(obj, dict) and obj.get("__typename") == "User") or isinstance(obj, LabUser),
    )

    def org_fields() -> GraphQLFieldMap:
        return {
            "id": GraphQLField(GraphQLNonNull(GraphQLID), resolve=lambda o, _i: o["id"] if isinstance(o, dict) else o.id),
            "name": GraphQLField(GraphQLString, resolve=lambda o, _i: o["name"] if isinstance(o, dict) else o.name),
            "members": GraphQLField(
                GraphQLList(user_type),
                resolve=_resolve_members,
            ),
        }

    def _resolve_members(org: Any, info: Any) -> list[dict[str, Any]]:
        org_id = org["id"] if isinstance(org, dict) else org.id
        o = state.orgs[org_id]
        viewer = _viewer(state, info)
        out: list[dict[str, Any]] = []
        for mid in o.member_ids:
            u = state.users[mid]
            # open_nested: leak emails of all members even if viewer is not owner of those users
            if state.policy == "public" or state.policy == "open_nested":
                out.append(resolve_user_fields(u))
                continue
            if state.policy in {"protected", "open_node"}:
                if viewer and (viewer.id == u.id or viewer.role == "admin"):
                    out.append(resolve_user_fields(u))
                else:
                    # return id only (no email) — or skip
                    out.append({"id": u.id, "email": None, "role": None, "orgId": u.org_id, "__typename": "User"})
        return out

    org_type = GraphQLObjectType(
        "Organization",
        interfaces=[node_interface],
        fields=org_fields,
        is_type_of=lambda obj, *_a: (isinstance(obj, dict) and obj.get("__typename") == "Organization")
        or isinstance(obj, LabOrg),
    )

    def _can_read_user(viewer: LabUser | None, target: LabUser, via: str) -> bool:
        if state.policy == "public":
            return True
        if viewer is None:
            return False
        if viewer.id == target.id or viewer.role == "admin":
            return True
        if state.policy == "open_node" and via == "node":
            return True
        if state.policy == "open_nested" and via == "nested":
            return True
        return False

    def resolve_user_by_id(id_val: str, info: Any, via: str) -> dict[str, Any] | None:
        # Accept raw or global
        raw = id_val
        from gqlstrike.core.id_harvest import decode_global_id

        decoded = decode_global_id(id_val)
        if decoded and decoded[0] == "User":
            raw = decoded[1]
        u = state.users.get(raw)
        if not u:
            return None
        viewer = _viewer(state, info)
        if not _can_read_user(viewer, u, via):
            _forbid("Forbidden")
        return resolve_user_fields(u)

    def resolve_org_by_id(id_val: str, info: Any) -> dict[str, Any] | None:
        raw = id_val
        from gqlstrike.core.id_harvest import decode_global_id

        decoded = decode_global_id(id_val)
        if decoded and decoded[0] == "Organization":
            raw = decoded[1]
        o = state.orgs.get(raw)
        if not o:
            return None
        viewer = _viewer(state, info)
        if state.policy != "public" and viewer is None:
            _forbid("Forbidden")
        # orgs are readable to any authenticated member in all non-public policies
        if state.policy != "public" and viewer and viewer.org_id != o.id and viewer.role != "admin":
            _forbid("Forbidden")
        return {"id": o.id, "name": o.name, "__typename": "Organization"}

    def q_user(_root: Any, info: Any, id: str) -> Any:  # noqa: A002
        return resolve_user_by_id(id, info, via="direct")

    def q_org(_root: Any, info: Any, id: str) -> Any:  # noqa: A002
        return resolve_org_by_id(id, info)

    def q_me(_root: Any, info: Any) -> Any:
        viewer = _viewer(state, info)
        if not viewer:
            _forbid("Unauthorized")
        return resolve_user_fields(viewer)

    def q_node(_root: Any, info: Any, id: str) -> Any:  # noqa: A002
        from gqlstrike.core.id_harvest import decode_global_id

        decoded = decode_global_id(id)
        if not decoded:
            # try raw as user
            return resolve_user_by_id(id, info, via="node")
        type_name, raw = decoded
        if type_name == "User":
            return resolve_user_by_id(raw, info, via="node")
        if type_name == "Organization":
            return resolve_org_by_id(raw, info)
        return None

    def q_nodes(_root: Any, info: Any, ids: list[str]) -> list[Any]:
        return [q_node(_root, info, i) for i in ids]

    query = GraphQLObjectType(
        "Query",
        fields={
            "me": GraphQLField(user_type, resolve=q_me),
            "user": GraphQLField(
                user_type,
                args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID))},
                resolve=q_user,
            ),
            "organization": GraphQLField(
                org_type,
                args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID))},
                resolve=q_org,
            ),
            "node": GraphQLField(
                node_interface,
                args={"id": GraphQLArgument(GraphQLNonNull(GraphQLID))},
                resolve=q_node,
            ),
            "nodes": GraphQLField(
                GraphQLList(node_interface),
                args={"ids": GraphQLArgument(GraphQLNonNull(GraphQLList(GraphQLNonNull(GraphQLID))))},
                resolve=q_nodes,
            ),
            "users": GraphQLField(
                GraphQLList(user_type),
                resolve=lambda _r, info: [
                    resolve_user_fields(u)
                    for u in state.users.values()
                    if state.policy == "public"
                    or (_viewer(state, info) and (_viewer(state, info).id == u.id or _viewer(state, info).role == "admin" or state.policy == "open_nested"))
                ],
            ),
        },
    )

    return GraphQLSchema(query=query, types=[user_type, org_type, node_interface])


def execute_lab(
    state: LabState,
    query: str,
    *,
    variables: dict[str, Any] | None = None,
    authorization: str | None = None,
) -> dict[str, Any]:
    """Execute a query against the lab schema; return a JSON-shaped dict."""
    from graphql import graphql_sync

    schema = build_lab_schema(state)
    result = graphql_sync(
        schema,
        query,
        variable_values=variables,
        context_value={"authorization": authorization or ""},
    )
    out: dict[str, Any] = {}
    if result.data is not None:
        out["data"] = result.data
    if result.errors:
        out["errors"] = [
            {
                "message": str(e.message),
                "path": list(e.path) if e.path else None,
            }
            for e in result.errors
        ]
    return out


def lab_introspection(state: LabState) -> dict[str, Any]:
    """Return introspection ``__schema`` for the lab."""
    from graphql import get_introspection_query, graphql_sync

    schema = build_lab_schema(state)
    result = graphql_sync(schema, get_introspection_query(descriptions=False))
    assert result.data is not None
    return result.data["__schema"]


def global_id_for(type_name: str, raw_id: str) -> str:
    return encode_global_id(type_name, raw_id)
