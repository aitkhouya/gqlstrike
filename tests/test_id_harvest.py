from gqlstrike.core.id_harvest import (
    decode_global_id,
    encode_global_id,
    harvest_ids,
    swap_global_id,
)


def test_encode_decode_roundtrip():
    gid = encode_global_id("User", "42")
    assert decode_global_id(gid) == ("User", "42")


def test_swap_global_id():
    gid = encode_global_id("User", "1")
    swapped = swap_global_id(gid, "2")
    assert decode_global_id(swapped) == ("User", "2")


def test_harvest_from_me_payload():
    data = {"me": {"__typename": "User", "id": "2", "email": "bob@example.com"}}
    refs = harvest_ids(data)
    assert any(r.raw_id == "2" and r.type_name == "User" for r in refs)


def test_harvest_global_id():
    gid = encode_global_id("User", "7")
    data = {"node": {"__typename": "User", "id": gid}}
    refs = harvest_ids(data)
    assert any(r.raw_id == "7" and r.global_id == gid for r in refs)


def test_parse_seed_ids_type_eq_and_global():
    from gqlstrike.core.id_harvest import encode_global_id, parse_seed_ids

    refs = parse_seed_ids(["Organization=10", "Invoice:101"])
    assert {(r.type_name, r.raw_id) for r in refs} == {("Organization", "10"), ("Invoice", "101")}
    gid = encode_global_id("User", "2")
    refs2 = parse_seed_ids([gid])
    assert refs2[0].type_name == "User" and refs2[0].raw_id == "2"


def test_me_selection_includes_organization_parent():
    from pathlib import Path

    from gqlstrike.core.authz import _me_selection_with_parents
    from gqlstrike.core.schema_model import load_schema_file

    sdl = Path("/workspace/projets/gql-invoice-lab/results/schema.graphql")
    if not sdl.exists():
        return
    model = load_schema_file(sdl)
    sel = _me_selection_with_parents(model)
    assert "organization" in sel
    assert "id" in sel
