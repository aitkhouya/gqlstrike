"""Tests for opt-in write checks (mass assignment + BFLA)."""

from __future__ import annotations

from pathlib import Path

import pytest

from gqlstrike.core.authz_writes import privileged_input_fields
from gqlstrike.core.schema_model import load_schema_file


def test_privileged_input_only_declared_fields():
    sdl = Path("/workspace/projets/gql-invoice-lab/results/schema.graphql")
    model = load_schema_file(sdl)
    muts = model.types["Mutation"].fields
    priv = privileged_input_fields(model, muts["updateProfile"])
    assert [(a, f.name) for a, _, f in priv] == [("input", "role")]
    # approveInvoice has no input object → no mass-assignment fields
    assert privileged_input_fields(model, muts["approveInvoice"]) == []


@pytest.mark.asyncio
async def test_write_checks_against_invoice_lab_http():
    """Live check against gql-invoice-lab if it is up on :4010."""
    import json

    import httpx

    base = "http://127.0.0.1:4010"
    try:
        async with httpx.AsyncClient(timeout=2.0) as c:
            r = await c.post(f"{base}/__reset")
            r.raise_for_status()
    except Exception:
        pytest.skip("invoice lab not running")

    from gqlstrike.core.authz import run_authz
    from gqlstrike.types import Identity

    idents: list[Identity] = [
        {"name": "alice", "headers": {"Authorization": "Bearer token-alice"}},
        {"name": "bob", "headers": {"Authorization": "Bearer token-bob"}},
        {
            "name": "alice-ro",
            "headers": {"Authorization": "Bearer token-alice-ro"},
            "readonly": True,
        },
    ]
    schema = Path("/workspace/projets/gql-invoice-lab/results/schema.graphql")

    # vuln: should find mass assignment + BFLA
    report = await run_authz(
        f"{base}/vuln/graphql",
        idents,
        schema_path=schema,
        allow_writes=True,
        allowed_mutations=["updateProfile", "approveInvoice", "deleteInvoice"],
        include_anonymous=False,
    )
    cats = {f["category"] for f in report.findings}
    paths = {f["path_id"] for f in report.findings}
    assert "mass_assignment" in cats, report.findings
    assert any(p.startswith("mutation:updateProfile") for p in paths)
    assert "bfla" in cats, [f for f in report.findings if f["category"] != "mass_assignment"]

    # reset and twin: write checks must stay silent
    async with httpx.AsyncClient(timeout=5.0) as c:
        await c.post(f"{base}/__reset")
    report_t = await run_authz(
        f"{base}/twin/graphql",
        idents,
        schema_path=schema,
        allow_writes=True,
        allowed_mutations=["updateProfile", "approveInvoice", "deleteInvoice"],
        include_anonymous=False,
    )
    write_findings = [
        f
        for f in report_t.findings
        if f.get("category") in {"mass_assignment", "bfla"} or f.get("path_kind") == "mutation"
    ]
    assert write_findings == [], write_findings
