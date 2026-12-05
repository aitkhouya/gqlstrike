from gqlstrike.core.identity import (
    build_curl,
    build_raw_http,
    make_anonymous,
    mask_headers,
    mask_secret,
    merge_identity_headers,
    parse_identity_option,
)


def test_parse_identity_option():
    ident = parse_identity_option('alice=Authorization: Bearer abc.def.ghi')
    assert ident["name"] == "alice"
    assert ident["headers"]["Authorization"] == "Bearer abc.def.ghi"
    assert ident["anonymous"] is False


def test_parse_identity_with_equals_in_value():
    ident = parse_identity_option('bob=Cookie: session=abc=def')
    assert ident["headers"]["Cookie"] == "session=abc=def"


def test_mask_bearer_and_jwt():
    assert "REDACTED" in mask_secret("Bearer supersecrettokenvalue")
    assert "REDACTED" in mask_secret(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
    )


def test_mask_headers():
    masked = mask_headers({"Authorization": "Bearer tokentokentoken", "X-Trace": "1"})
    assert "REDACTED" in masked["Authorization"]
    assert masked["X-Trace"] == "1"


def test_merge_identity_wins():
    ident = {"name": "a", "headers": {"Authorization": "Bearer A"}, "anonymous": False}
    merged = merge_identity_headers(ident, {"Authorization": "Bearer COMMON", "Accept": "application/json"})
    assert merged["Authorization"] == "Bearer A"
    assert merged["Accept"] == "application/json"


def test_anonymous():
    a = make_anonymous()
    assert a["anonymous"] is True
    assert a["headers"] == {}


def test_curl_and_raw_http_mask_secrets():
    headers = {"Authorization": "Bearer tokentokentoken"}
    body = {"query": "{ __typename }"}
    curl = build_curl("http://127.0.0.1:8000/graphql", headers, body)
    assert "REDACTED" in curl
    assert "tokentokentoken" not in curl
    raw = build_raw_http("http://127.0.0.1:8000/graphql", headers, body)
    assert "REDACTED" in raw
    assert "Host: 127.0.0.1:8000" in raw
