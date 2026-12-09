from gqlstrike.core.authz_classify import classify_probe_response
from gqlstrike.core.id_harvest import ObjectRef, encode_global_id
from gqlstrike.core.lab_schema import default_lab_state, lab_introspection
from gqlstrike.core.path_graph import cross_testable_paths, enumerate_paths, paths_for_type
from gqlstrike.core.probe_builder import build_multi_path_probe
from gqlstrike.core.schema_model import model_from_introspection_schema


def _paths():
    model = model_from_introspection_schema(lab_introspection(default_lab_state()))
    return model, cross_testable_paths(enumerate_paths(model))


def test_build_probe_has_control_and_paths():
    model, paths = _paths()
    user_paths = paths_for_type(paths, "User")
    victim = ObjectRef(type_name="User", raw_id="1", global_id=encode_global_id("User", "1"))
    control = ObjectRef(type_name="User", raw_id="2", global_id=encode_global_id("User", "2"))
    probe = build_multi_path_probe(paths=user_paths, victim_ref=victim, control_ref=control)
    assert "control" in probe.query
    assert "$id_control" in probe.query or "id_control" in probe.variables
    assert any(a.role == "path" for a in probe.aliases)
    assert "AuthzProbe" in probe.query


def test_classify_denied_and_leak():
    model, paths = _paths()
    user_paths = [p for p in paths_for_type(paths, "User") if p.kind in {"direct", "node"}]
    victim = ObjectRef(type_name="User", raw_id="1", global_id=encode_global_id("User", "1"))
    control = ObjectRef(type_name="User", raw_id="2", global_id=encode_global_id("User", "2"))
    probe = build_multi_path_probe(paths=user_paths, victim_ref=victim, control_ref=control)

    data = {"control": {"id": "2", "email": "bob@example.com", "__typename": "User"}}
    errors = []
    for a in probe.aliases:
        if a.role == "control":
            continue
        if a.path.kind == "direct":
            data[a.alias] = None
            errors.append({"message": "Forbidden", "path": [a.alias]})
        elif a.path.kind == "node":
            data[a.alias] = {"id": "1", "email": "alice@example.com", "__typename": "User"}
    body = {"data": data, "errors": errors}
    verdict = classify_probe_response(probe, body, anonymous_body={"data": {}})
    assert verdict.control_ok is True
    outcomes = {v.alias: v.outcome for v in verdict.aliases if v.alias != "control"}
    assert "DENIED" in outcomes.values()
    assert "LEAK_OBJECT" in outcomes.values() or "LEAK_FIELD" in outcomes.values()


def test_classify_public():
    model, paths = _paths()
    user_paths = [p for p in paths_for_type(paths, "User") if p.kind == "direct"][:1]
    victim = ObjectRef(type_name="User", raw_id="1")
    control = ObjectRef(type_name="User", raw_id="2")
    probe = build_multi_path_probe(paths=user_paths, victim_ref=victim, control_ref=control)
    path_alias = next(a.alias for a in probe.aliases if a.role == "path")
    payload = {
        "control": {"id": "2", "email": "bob@example.com"},
        path_alias: {"id": "1", "email": "alice@example.com"},
    }
    body = {"data": payload}
    anon = {"data": {path_alias: {"id": "1", "email": "alice@example.com"}}}
    verdict = classify_probe_response(probe, body, anonymous_body=anon)
    assert any(v.outcome == "PUBLIC" for v in verdict.aliases if v.alias == path_alias)


def test_classify_inconclusive_when_control_fails():
    model, paths = _paths()
    user_paths = [p for p in paths_for_type(paths, "User") if p.kind == "direct"][:1]
    victim = ObjectRef(type_name="User", raw_id="1")
    control = ObjectRef(type_name="User", raw_id="2")
    probe = build_multi_path_probe(paths=user_paths, victim_ref=victim, control_ref=control)
    path_alias = next(a.alias for a in probe.aliases if a.role == "path")
    body = {
        "data": {"control": None, path_alias: {"id": "1", "email": "alice@example.com"}},
        "errors": [{"message": "Forbidden", "path": ["control"]}],
    }
    verdict = classify_probe_response(probe, body)
    assert verdict.control_ok is False
    assert any(v.outcome == "INCONCLUSIVE" for v in verdict.aliases if v.alias == path_alias)


def test_classify_null_forbidden_sensitive_is_denied_not_leak():
    """Invoice trap: object shape present, sensitive fields null + Forbidden → DENIED."""
    model, paths = _paths()
    inv_paths = [p for p in paths_for_type(paths, "User") if p.kind in {"direct", "node"}]
    # Re-use User paths shape but craft Invoice-like body manually via Invoice paths if any.
    # Build a minimal probe with User paths then override body to mimic the invoice trap.
    victim = ObjectRef(type_name="User", raw_id="1", global_id=encode_global_id("User", "1"))
    control = ObjectRef(type_name="User", raw_id="2", global_id=encode_global_id("User", "2"))
    probe = build_multi_path_probe(paths=inv_paths, victim_ref=victim, control_ref=control)
    path_aliases = [a for a in probe.aliases if a.role == "path"]
    data = {"control": {"id": "2", "email": "bob@example.com", "__typename": "User"}}
    errors = []
    for a in path_aliases:
        # Trap shape: id present, sensitive null + Forbidden at field path
        data[a.alias] = {"id": "1", "email": None, "__typename": "User"}
        errors.append({"message": "Forbidden", "path": [a.alias, "email"]})
    body = {"data": data, "errors": errors}
    owner = {"id": "1", "email": "alice@example.com"}
    verdict = classify_probe_response(
        probe, body, anonymous_body={"data": {}}, victim_baseline_fields=owner
    )
    assert verdict.control_ok is True
    outcomes = {v.alias: v.outcome for v in verdict.aliases if v.alias != "control"}
    assert set(outcomes.values()) == {"DENIED"}
    assert all(v.outcome != "LEAK_OBJECT" for v in verdict.aliases)


def test_classify_owner_matching_sensitive_is_leak():
    model, paths = _paths()
    user_paths = [p for p in paths_for_type(paths, "User") if p.kind in {"direct", "node"}]
    victim = ObjectRef(type_name="User", raw_id="1", global_id=encode_global_id("User", "1"))
    control = ObjectRef(type_name="User", raw_id="2", global_id=encode_global_id("User", "2"))
    probe = build_multi_path_probe(paths=user_paths, victim_ref=victim, control_ref=control)
    data = {"control": {"id": "2", "email": "bob@example.com", "__typename": "User"}}
    errors = []
    for a in probe.aliases:
        if a.role == "control":
            continue
        if a.path.kind == "direct":
            data[a.alias] = {"id": "1", "email": None, "__typename": "User"}
            errors.append({"message": "Forbidden", "path": [a.alias, "email"]})
        elif a.path.kind == "node":
            data[a.alias] = {"id": "1", "email": "alice@example.com", "__typename": "User"}
    body = {"data": data, "errors": errors}
    owner = {"id": "1", "email": "alice@example.com"}
    verdict = classify_probe_response(
        probe, body, anonymous_body={"data": {}}, victim_baseline_fields=owner,
        sensitive={"email"},
    )
    assert verdict.control_ok is True
    by_kind = {v.path_kind: v.outcome for v in verdict.aliases if v.alias != "control"}
    assert by_kind.get("direct") == "DENIED"
    assert by_kind.get("node") in {"LEAK_OBJECT", "LEAK_FIELD"}


def test_sensitive_field_names_include_memo_amount():
    from gqlstrike.core.probe_builder import sensitive_field_names

    s = sensitive_field_names()
    assert "memo" in s and "amount" in s
    s2 = sensitive_field_names(["customSecret"])
    assert "customsecret" in s2
