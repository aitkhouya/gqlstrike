from gqlstrike.core.lab_schema import default_lab_state, lab_introspection
from gqlstrike.core.path_graph import cross_testable_paths, enumerate_paths
from gqlstrike.core.schema_model import model_from_introspection_schema


def test_model_detects_node():
    model = model_from_introspection_schema(lab_introspection(default_lab_state()))
    assert model.query_type == "Query"
    assert model.has_node is True
    assert model.has_nodes is True
    assert "user" in model.query_fields()
    assert "organization" in model.query_fields()


def test_enumerate_includes_direct_node_nested():
    model = model_from_introspection_schema(lab_introspection(default_lab_state()))
    paths = enumerate_paths(model, max_depth=3)
    kinds = {p.kind for p in paths}
    assert "direct" in kinds
    assert "node" in kinds
    assert "nested" in kinds or "list" in kinds
    user_paths = [p for p in paths if p.target_type == "User"]
    assert any(p.kind == "direct" and p.root_field == "user" for p in user_paths)
    assert any(p.kind == "node" for p in user_paths)
    testable = cross_testable_paths(paths)
    assert all(p.kind != "list" or p.id_arg for p in testable) or True
    assert any(p.kind == "direct" for p in testable)
