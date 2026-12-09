from __future__ import annotations

import json

import httpx
import pytest
import respx

from gqlstrike.core.analyzer import has_data, operation_succeeded
from gqlstrike.core.fuzzer import build_mass_assignment_probes, run_fuzz_campaign

URL = "http://127.0.0.1:9/graphql"


def _str_arg(name: str) -> dict:
    return {"name": name, "type": {"kind": "SCALAR", "name": "String", "ofType": None}}


def _input_arg(name: str) -> dict:
    return {
        "name": name,
        "type": {
            "kind": "NON_NULL",
            "name": None,
            "ofType": {"kind": "INPUT_OBJECT", "name": "PasteInput", "ofType": None},
        },
    }


def test_has_data_ignores_null_results():
    assert not has_data({"data": {"createPaste": None}})
    assert not has_data({"errors": [{"message": "x"}]})
    assert has_data({"data": {"x": {"__typename": "X"}}})


def test_operation_succeeded_requires_no_errors():
    ok = {"data": {"x": {"a": 1}}}
    assert operation_succeeded(ok)
    assert not operation_succeeded({**ok, "errors": [{"message": "partial"}]})
    assert not operation_succeeded({"data": {"x": None}})


def test_mass_assignment_only_targets_input_objects():
    fields = [
        {"name": "login", "args": [_str_arg("password")]},
        {"name": "createPaste", "args": [_input_arg("input")]},
    ]
    probes = build_mass_assignment_probes(fields)
    assert [p[2]["field"] for p in probes] == ["createPaste"]
    assert "input: { isAdmin: true }" in probes[0][1]


async def _campaign(handler, fields, **kw):
    with respx.mock(assert_all_called=False) as router:
        router.post(URL).mock(side_effect=handler)
        return await run_fuzz_campaign(
            URL,
            {},
            fields,
            idor_values=[1, 0],
            delay_s=0,
            proxy=None,
            run_batch=False,
            run_injection=False,
            **kw,
        )


async def test_validation_errors_do_not_become_findings():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"errors": [{"message": "missing argument"}], "data": {"deleteUser": None}},
        )

    fields = [
        {"name": "deleteUser", "args": [_str_arg("id")]},
        {"name": "login", "args": [_input_arg("input")]},
    ]
    assert await _campaign(handler, fields) == []


async def test_idor_findings_are_grouped_per_field_and_argument():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"deletePaste": {"__typename": "DeletePaste"}}})

    fields = [{"name": "deletePaste", "args": [_str_arg("id")]}]
    findings = await _campaign(handler, fields, run_auth_bypass=False, run_mass_assign=False)
    assert len(findings) == 1
    evidence = json.loads(findings[0]["evidence"])
    assert [i["value"] for i in evidence["accepted_values"]] == [1, 0]


async def test_auth_bypass_reported_once_per_mutation():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"resetPassword": {"__typename": "R"}}})

    fields = [{"name": "resetPassword", "args": []}]
    findings = await _campaign(handler, fields, run_idor=False, run_mass_assign=False)
    assert [f["category"] for f in findings] == ["auth_bypass"]


def test_analyze_suggestions_enabled_low_finding():
    from gqlstrike.core.analyzer import analyze_suggestions_enabled

    assert analyze_suggestions_enabled(
        introspection_enabled=True, method="introspection", suggested_fields=["me"]
    ) == []
    assert analyze_suggestions_enabled(
        introspection_enabled=False, method="suggestion_enumeration", suggested_fields=[]
    ) == []
    hits = analyze_suggestions_enabled(
        introspection_enabled=False,
        method="suggestion_enumeration",
        suggested_fields=["me", "invoice"],
    )
    assert len(hits) == 1
    assert hits[0]["severity"] == "LOW"
    assert "suggestions" in hits[0]["title"].lower()
