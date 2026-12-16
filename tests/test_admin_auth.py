import pytest

from aitarpit.admin import create_admin_app
from aitarpit.config import build_config
from aitarpit.context import TarpitContext


TOKEN = "test-admin-token"


@pytest.fixture()
def app(tmp_path):
    cfg = build_config({
        "storage": {"path": str(tmp_path / "aitarpit.db")},
        "decoy": {"host": "127.0.0.1", "port": 18080},
        "admin": {"enabled": True, "host": "127.0.0.1", "port": 18443, "token": TOKEN},
    })
    cfg["techniques"] = {tid: {"enabled": False} for tid in cfg["techniques"]}
    cfg["alerts"]["console"]["enabled"] = False
    ctx = TarpitContext.build(cfg, start_alerts=False)
    yield create_admin_app(ctx, TOKEN, host="127.0.0.1")
    ctx.close()


def test_admin_pages_require_login_and_do_not_leak_token(app):
    client = app.test_client()
    resp = client.get("/admin/dashboard", headers={"Host": "127.0.0.1:18443"})
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
    assert TOKEN.encode() not in resp.data


def test_admin_api_requires_token_or_session(app):
    client = app.test_client()
    resp = client.get("/api/admin/status", headers={"Host": "127.0.0.1:18443"})
    assert resp.status_code == 403
    assert resp.get_json()["status"] is False

    resp = client.get(
        "/api/admin/status",
        headers={"Host": "127.0.0.1:18443", "X-Admin-Token": TOKEN},
    )
    assert resp.status_code == 200
    assert resp.get_json()["status"] is True


def test_login_sets_session_cookie_without_embedding_token(app):
    client = app.test_client()
    assert client.get("/login", headers={"Host": "127.0.0.1:18443"}).status_code == 200
    bad = client.post("/login", data={"token": "wrong"}, headers={"Host": "127.0.0.1:18443"})
    assert bad.status_code == 403

    good = client.post("/login", data={"token": TOKEN}, headers={"Host": "127.0.0.1:18443"})
    assert good.status_code == 302
    assert any("aitarpit_admin=" in h for h in good.headers.getlist("Set-Cookie"))

    page = client.get("/admin/dashboard", headers={"Host": "127.0.0.1:18443"})
    assert page.status_code == 200
    assert TOKEN.encode() not in page.data
    assert b"AITARPIT_ADMIN_TOKEN" not in page.data

    api = client.get("/api/admin/status", headers={"Host": "127.0.0.1:18443"})
    assert api.status_code == 200


def test_login_rejects_external_next_redirect(app):
    client = app.test_client()
    resp = client.post(
        "/login?next=//evil.example",
        data={"token": TOKEN},
        headers={"Host": "localhost:18443"},
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/admin/dashboard")


def test_unexpected_host_is_rejected_even_with_session(app):
    client = app.test_client()
    client.post("/login", data={"token": TOKEN}, headers={"Host": "127.0.0.1:18443"})
    assert client.get("/api/admin/status", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/admin/dashboard", headers={"Host": "evil.example"}).status_code == 403
    assert client.post("/login", data={"token": TOKEN}, headers={"Host": "evil.example"}).status_code == 403


def test_static_assets_are_available_to_login_page(app):
    client = app.test_client()
    resp = client.get("/static/js/admin.js", headers={"Host": "127.0.0.1:18443"})
    assert resp.status_code == 200


def test_logout_clears_session(app):
    client = app.test_client()
    client.post("/login", data={"token": TOKEN}, headers={"Host": "127.0.0.1:18443"})
    assert client.post("/logout", headers={"Host": "127.0.0.1:18443"}).status_code == 302
    assert client.get("/api/admin/status", headers={"Host": "127.0.0.1:18443"}).status_code == 403
