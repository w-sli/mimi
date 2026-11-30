"""Explicit console origin allowance: strict by default, opt-in for opaque origins."""

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.cli import _console_origins
from mimi.tools.approvals import ApprovalStore

PASSWORD = "origin test password"


def console_app(tmp_path, allowed_origins=()):
    auth = ConsoleAuth(tmp_path / "console.sqlite3")
    app = create_admin_app(
        repository=AssistantRepository(tmp_path / "registry.sqlite3"),
        audit=AuditTrail(tmp_path),
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
        auth=auth,
        data_dir=str(tmp_path),
        allowed_origins=allowed_origins,
    )
    return TestClient(app)


def configured(client):
    assert client.post("/api/setup", json={"password": PASSWORD}).status_code == 201


def test_opaque_origin_is_rejected_by_default(tmp_path):
    client = console_app(tmp_path)
    configured(client)
    assert client.get("/api/status", headers={"Origin": "null"}).status_code == 403
    denied = client.post("/api/login", headers={"Origin": "null"}, json={"password": PASSWORD})
    assert denied.status_code == 403
    assert denied.json() == {"detail": "untrusted console origin"}
    client.close()


def test_explicit_null_origin_only_allows_that_origin(tmp_path):
    client = console_app(tmp_path, allowed_origins=("null",))
    configured(client)
    assert client.get("/api/status", headers={"Origin": "null"}).status_code == 200
    assert client.post("/api/login", headers={"Origin": "null"},
                       json={"password": PASSWORD}).status_code == 200
    # The allowance is exact: a real page origin is still governed by the loopback check.
    assert client.get("/api/status",
                      headers={"Origin": "https://evil.example"}).status_code == 403
    client.close()


def test_explicit_remote_origin_matches_exactly(tmp_path):
    origin = "http://127.0.0.1:18080"
    client = console_app(tmp_path, allowed_origins=(origin,))
    configured(client)
    allowed = client.get("/api/status", headers={"Origin": origin})
    assert allowed.status_code == 200
    assert client.get("/api/status", headers={"Origin": "http://127.0.0.1:18081"}).status_code == 403
    client.close()


def test_origin_allow_list_validation():
    assert _console_origins(None) == ()
    assert _console_origins([]) == ()
    assert _console_origins(["null"]) == ("null",)
    assert _console_origins(["http://127.0.0.1:8080", "http://127.0.0.1:8080"]) == (
        "http://127.0.0.1:8080",)
    assert _console_origins(["https://console.example.test"]) == ("https://console.example.test",)
    for invalid in ("", "*", "null ", "null\n", "http://127.0.0.1:8080/",
                    "http://127.0.0.1:8080/?query=1", "http://user:pass@127.0.0.1:8080",
                    "file:///tmp/console", "http://127.0.0.1:0", "http://127.0.0.1:70000",
                    "http://127.0.0.1:8080#fragment", "127.0.0.1:8080"):
        with pytest.raises(ValueError):
            _console_origins([invalid])


def test_cli_rejects_bad_origin_before_starting(tmp_path):
    from mimi.cli import main

    exit_code = main(["--data-dir", str(tmp_path), "serve-admin", "--port", "8080",
                      "--allow-console-origin", "*"])
    assert exit_code == 2
