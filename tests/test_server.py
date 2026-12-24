import importlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import FakeWindows, guid_for
from tracer.ledger import Ledger, Settings

ROOT = Path(__file__).resolve().parent.parent
J = {"Content-Type": "application/json"}


@pytest.fixture()
def machine():
    return FakeWindows()


@pytest.fixture()
def client(tmp_path, machine, monkeypatch):
    from server import app as app_module
    live = Ledger(Settings(data_dir=tmp_path, run_enabled=True), launcher=machine.launcher,
                  reader=machine.reader, windows=True, elevated=False, settle=0)
    monkeypatch.setattr(app_module, "ledger", live)
    for limiter in (app_module._api_limiter, app_module._token_limiter,
                    app_module._run_limiter, app_module._write_limiter):
        limiter._hits.clear()
    with TestClient(app_module.app) as c:
        c.ledger = live
        yield c


def test_health_is_open_and_the_page_is_served_with_a_strict_policy(client):
    assert client.get("/api/health").json()["status"] == "ok"
    page = client.get("/")
    assert page.status_code == 200 and "Tracer" in page.text
    policy = page.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy
    assert client.get("/api/ledger").headers["cache-control"] == "no-store"
    assert client.get("/api/nope").status_code == 404


def test_as_started_by_default_the_server_will_not_run_anything():
    from server import app as app_module
    assert not app_module.ledger.settings.run_enabled
    with TestClient(app_module.app) as c:
        guid = guid_for(app_module.ledger, "T1033")
        assert c.get("/api/ledger").json()["run_enabled"] is False
        refused = c.post(f"/api/tests/{guid}/run", json={"confirm": True})
        assert refused.status_code == 403 and "TRACER_RUN" in refused.json()["detail"]


def test_running_needs_an_explicit_confirmation(client, machine):
    guid = guid_for(client.ledger, "T1033")
    assert client.post(f"/api/tests/{guid}/run", json={}).status_code == 400
    assert client.post(f"/api/tests/{guid}/run", json={"confirm": False}).status_code == 400
    assert machine.started == []
    assert client.post("/api/tests/nope/run", json={"confirm": True}).status_code == 404


def test_run_then_draft_check_and_save_over_the_api(client, machine):
    machine.logs = {"ps_classic": {"status": "ok", "events": [
        machine.ps_start("powershell.exe -NoProfile -NonInteractive -Command net.exe user")]}}
    guid = guid_for(client.ledger, "T1087.001")
    run = client.post(f"/api/tests/{guid}/run", json={"confirm": True}).json()
    assert run["verdict"] == "missed"
    assert client.get(f"/api/runs/{run['id']}").json()["test_name"] == "List local accounts"
    assert client.get("/api/techniques/T1087.001/runs").json()["runs"][0]["id"] == run["id"]

    drafted = client.post(f"/api/runs/{run['id']}/draft", json={}).json()
    assert drafted["check"]["state"] == "fired"
    assert client.post(f"/api/runs/{run['id']}/check", json={"rule": drafted["rule"]}).json()["matched"] == 1
    assert client.post("/api/rules", json={"rule": drafted["rule"]}).status_code == 200
    rows = {r["technique"]: r for r in client.get("/api/ledger").json()["techniques"]}
    assert rows["T1087.001"]["status"] == "detected" and rows["T1087.001"]["rule_count"] == 1


def test_bad_rules_and_unknown_runs_are_refused_with_a_reason(client):
    assert client.post("/api/rules", json={"rule": "title: x\ndetection: 5\n"}).status_code == 422
    assert client.post("/api/rules", json={"rule": ""}).status_code == 422
    assert client.post("/api/runs/abc/check", json={"rule": "title: x\ndetection:\n  s:\n    a: b\n  condition: s\n"}).status_code == 404
    assert client.get("/api/runs/abc").status_code == 404
    assert client.get("/api/runs/..%2f..%2fetc").status_code == 404
    assert client.get("/api/techniques/nope/runs").status_code == 404
    assert client.post("/api/runs/abc/draft", json={}).status_code == 422


def test_a_plan_is_loaded_from_a_navigator_layer(client):
    layer = {"techniques": [{"techniqueID": "T1033"}, {"techniqueID": "T1486"}]}
    assert client.post("/api/plan", json={"layer": layer, "source": "st.json"}).json() == {"planned": 2}
    assert client.post("/api/plan", json={"layer": {"nope": 1}}).status_code == 422
    assert client.post("/api/plan", json={"layer": "text"}).status_code == 422


def test_a_page_on_another_site_cannot_start_a_test(client, machine):
    guid = guid_for(client.ledger, "T1033")
    foreign = client.post(f"/api/tests/{guid}/run", json={"confirm": True},
                          headers={"Origin": "https://evil.example"})
    assert foreign.status_code == 403
    rebound = client.get("/api/ledger", headers={"Host": "evil.example"})
    assert rebound.status_code == 421
    form = client.post(f"/api/tests/{guid}/run", content="confirm=true",
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert form.status_code == 415
    assert machine.started == []


def test_test_runs_are_rate_limited_on_their_own(client):
    guid = guid_for(client.ledger, "T1016")
    codes = [client.post(f"/api/tests/{guid}/run", json={"confirm": True}).status_code for _ in range(14)]
    assert codes[:12] == [200] * 12 and codes[12:] == [429, 429]


def test_an_access_token_gates_the_api_when_one_is_set(monkeypatch):
    from server import app as app_module
    monkeypatch.setenv("TRACER_ACCESS_TOKEN", "t" * 32)
    module = importlib.reload(app_module)
    try:
        with TestClient(module.app) as c:
            assert c.get("/api/health").status_code == 200
            assert c.get("/api/ledger").status_code == 401
            assert c.get("/api/ledger", headers={"Authorization": "Bearer wrong"}).status_code == 401
            assert c.get("/api/ledger", headers={"Authorization": "Bearer " + "t" * 32}).status_code == 200
    finally:
        monkeypatch.delenv("TRACER_ACCESS_TOKEN")
        importlib.reload(app_module)


def test_tests_cannot_be_switched_on_for_a_network_bind(monkeypatch):
    from server import app as app_module
    monkeypatch.setenv("TRACER_RUN", "1")
    monkeypatch.setenv("TRACER_HOST", "192.168.1.20")
    module = importlib.reload(app_module)
    try:
        assert not module.ledger.settings.run_enabled
        monkeypatch.setenv("TRACER_HOST", "127.0.0.1")
        assert importlib.reload(app_module).ledger.settings.run_enabled
    finally:
        monkeypatch.delenv("TRACER_RUN")
        monkeypatch.delenv("TRACER_HOST")
        importlib.reload(app_module)


def test_a_network_bind_needs_a_token_and_tls():
    from server.__main__ import check_bind, is_loopback
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("example.com")
    assert check_bind("127.0.0.1", False, {}) is None
    assert "access token" in check_bind("0.0.0.0", True, {})
    token = {"TRACER_ACCESS_TOKEN": "t" * 24}
    assert "plaintext" in check_bind("0.0.0.0", False, token)
    assert check_bind("0.0.0.0", True, token) is None
    assert check_bind("0.0.0.0", False, {**token, "TRACER_BEHIND_TLS": "1"}) is None


def test_the_page_never_builds_markup_from_text():
    script = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in script
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"https?://", page) and "<style" not in page and "onclick=" not in page


def test_examples_are_served_apart_from_the_ledger(client):
    runs = client.get("/api/examples").json()["runs"]
    assert [r["verdict"] for r in runs] == ["detected", "missed", "blind"]
    assert all(r["example"] is True for r in runs)
    # They are not runs: the run endpoints do not know them, and the ledger is untouched.
    assert client.get("/api/runs/example-detected").status_code == 404
    assert client.post("/api/runs/example-missed/draft", json={"confirm": True}, headers=J).status_code in (400, 404)
    assert all(row["last_run"] is None for row in client.get("/api/ledger").json()["techniques"])
