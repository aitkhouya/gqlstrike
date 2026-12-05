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
