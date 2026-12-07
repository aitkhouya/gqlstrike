from __future__ import annotations

import importlib.util
import json
import threading
from http.server import HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from gqlstrike.cli import main

LAB_SERVER = Path(__file__).resolve().parent.parent / "examples" / "lab_server.py"


def _load_lab_server():
    spec = importlib.util.spec_from_file_location("lab_server", LAB_SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lab_url():
    module = _load_lab_server()
    servers: list[HTTPServer] = []

    def start(policy: str) -> str:
        server = HTTPServer(("127.0.0.1", 0), module.make_handler(policy))
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_address[1]}/graphql"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _run_authz(url: str, tmp_path: Path):
    return CliRunner().invoke(
        main,
        [
            "authz",
            "--url", url,
            "--identity", "alice=Authorization: Bearer token-alice",
            "--identity", "bob=Authorization: Bearer token-bob",
            "--output", str(tmp_path / "report.md"),
            "--json-out", str(tmp_path / "findings.json"),
            "--sarif-out", str(tmp_path / "authz.sarif"),
        ],
    )


def test_cli_authz_reports_node_leak_over_http(lab_url, tmp_path):
    result = _run_authz(lab_url("open_node"), tmp_path)
    assert result.exit_code == 0, result.output
    report = json.loads((tmp_path / "findings.json").read_text())
    findings = report["findings"]
    assert {f["path_kind"] for f in findings} == {"node", "nodes"}
    assert {f["outcome"] for f in findings} <= {"LEAK_FIELD", "LEAK_OBJECT"}
    assert findings
    assert {(f["attacker"], f["victim"]) for f in findings} == {("bob", "alice"), ("alice", "bob")}
    sarif = json.loads((tmp_path / "authz.sarif").read_text())
    assert sarif["version"] == "2.1.0"


def test_cli_authz_protected_lab_has_no_findings(lab_url, tmp_path):
    result = _run_authz(lab_url("protected"), tmp_path)
    assert result.exit_code == 0, result.output
    assert json.loads((tmp_path / "findings.json").read_text())["findings"] == []
