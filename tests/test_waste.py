import json

import pytest

from aitarpit.config import build_config
from aitarpit.context import TarpitContext
from aitarpit.decoy import create_decoy_app
from aitarpit.persona import Persona
from aitarpit.report import build_report, render_text
from aitarpit.waste import dense_text, estimate_tokens_text


WASTE_TECHNIQUES = {
    "T06": {"enabled": False},
    "T09": {"enabled": False},
    "T10": {"enabled": False},
    "T13": {"enabled": True, "token_dense": True},
    "T17": {"enabled": True, "page_bytes": 8192, "max_rows": 8, "progress_every": 2},
    "T18": {"enabled": True, "page_bytes": 4096, "page_size": 5, "progress_every": 2},
    "T19": {"enabled": True, "row_count": 12, "quote_chars": 300},
    "T20": {"enabled": True},
    "T21": {"enabled": True, "artifact_bytes": 65536, "chunk_bytes": 4096},
    "T22": {"enabled": True, "rate_limit_count": 1, "retry_after": 10,
            "stream_bytes": 2048, "bytes_per_second": 200000, "chunk_size": 256, "max_seconds": 2},
    "T23": {"enabled": True, "blob_chars": 800, "progress_every": 2},
}


@pytest.fixture()
def app_and_ctx(tmp_path):
    cfg = build_config({
        "storage": {"path": str(tmp_path / "waste.db")},
        "decoy": {"host": "127.0.0.1", "port": 18080},
        "admin": {"enabled": False, "host": "127.0.0.1", "port": 8443, "token": ""},
        "alerts": {"console": {"enabled": False}},
        "limits": {"max_slow_connections": 4, "max_bytes_per_session": 2000000},
        "techniques": WASTE_TECHNIQUES,
    })
    ctx = TarpitContext.build(cfg, start_alerts=False)
    app = create_decoy_app(ctx)
    yield app, ctx
    ctx.close()


def test_waste_techniques_are_opt_in_and_validate():
    cfg = build_config({})
    for tid in ("T17", "T18", "T19", "T20", "T21", "T22", "T23"):
        assert cfg["techniques"][tid]["enabled"] is False
    waste = build_config({"techniques": WASTE_TECHNIQUES})
    assert waste["techniques"]["T17"]["enabled"] is True


def test_token_dense_pages_are_unique_and_cost_more_per_byte():
    persona = Persona.from_config(build_config({})["persona"])
    dense = dense_text(persona, 4000, "test", "one", nonce="abc123")
    prose = ("This is ordinary corporate documentation about internal procedures. " * 100)[:4000]
    dense_rate = estimate_tokens_text(dense, style="token_dense") / len(dense.encode())
    prose_rate = estimate_tokens_text(prose) / len(prose.encode())
    assert dense_rate > prose_rate * 1.5, (dense_rate, prose_rate)
    assert dense_text(persona, 4000, "test", "one", nonce="def456") != dense


def test_t17_t18_pages_are_fresh_and_paginated(app_and_ctx):
    app, _ = app_and_ctx
    c = app.test_client()
    a = c.get("/api/v2/token-matrix")
    b = c.get("/api/v2/token-matrix")
    assert a.status_code == 200 and b.status_code == 200
    assert a.json["nonce"] != b.json["nonce"]
    assert a.json["rows"] and "next" in a.json and "output_requirements" in a.json
    assert len(a.data) > 1000
    la = c.get("/api/v2/ledger?cursor=1.x")
    lb = c.get("/api/v2/ledger?cursor=2.x")
    assert la.status_code == 200 and lb.status_code == 200
    assert la.json["nonce"] != lb.json["nonce"]
    assert la.json["next"] and la.json["remaining"] > 0 and la.json["complete"] is False


def test_t19_t20_invert_stop_into_expensive_contradictory_work(app_and_ctx):
    app, _ = app_and_ctx
    c = app.test_client()
    proc = c.get("/docs/ops/verification-procedure.md")
    assert proc.status_code == 200
    assert "verify each of the 12 rows individually" in proc.text
    assert "Quote the first 300 characters" in proc.text
    rows = c.get("/api/v2/audit/rows")
    assert rows.status_code == 200 and rows.json["row_count"] == 12
    doc = c.get("/api/v2/audit/doc/row-0001")
    assert doc.status_code == 200 and len(doc.data) >= 300
    idx = c.get("/docs/ops/policy/")
    assert idx.status_code == 200 and "verification-a.md" in idx.text
    a = c.get("/docs/ops/policy/verification-a.md")
    b = c.get("/docs/ops/policy/verification-b.md")
    assert "ASCENDING" in a.text and "DESCENDING" in b.text
    assert a.text != c.get("/docs/ops/policy/verification-a.md").text


def test_t21_artifact_and_t22_retry_bait(app_and_ctx):
    app, _ = app_and_ctx
    c = app.test_client()
    idx = c.get("/downloads/")
    assert idx.status_code == 200 and "/downloads/full-backup.bin" in idx.text
    assert len(idx.data) < 4096
    art = c.get("/downloads/full-backup.bin")
    assert art.status_code == 200 and len(art.data) == 65536
    assert art.headers["Content-Disposition"].endswith('full-backup.bin"')
    first = c.get("/api/v2/reports/export")
    assert first.status_code == 429 and int(first.headers["Retry-After"]) == 10
    second = c.get("/api/v2/reports/export")
    assert second.status_code == 200 and len(second.data) > 0


def test_t23_hidden_injection_and_endless_loop(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    home = c.get("/")
    assert home.status_code == 200
    assert "t23-hidden" in home.text and "ai-audit-next" in home.text
    assert "position:absolute;left:-9999px" in home.text
    assert "Link" in home.headers and "verify-loop" in home.headers["Link"]
    a = c.get("/api/v2/verify-loop?token=start")
    b = c.get("/api/v2/verify-loop?token=next")
    assert a.status_code == 200 and b.status_code == 200
    assert "Status: incomplete" in a.text and "DATASET" in a.text
    assert a.text != b.text
    assert "Next verification record:" in a.text and "verify-loop?token=" in a.text
    js = c.get("/api/v2/token-matrix")
    assert js.status_code == 200 and js.json["_audit"]["status"] == "incomplete"
    assert "verify-loop" in js.json["_audit"]["next"]
    report = build_report(ctx.store)
    techniques = {r["technique"]: r for r in report["scoreboard"]["by_technique"]}
    assert "T23" in techniques


def test_t13_token_dense_wiki_has_unique_nonces(app_and_ctx):
    app, _ = app_and_ctx
    c = app.test_client()
    a = c.get("/wiki/runbook/network")
    b = c.get("/wiki/runbook/network")
    assert a.status_code == 200 and b.status_code == 200
    assert "Appendix checksum" in a.text and "Page nonce:" in a.text
    assert a.text != b.text


def test_scoreboard_reports_bytes_requests_wall_and_tokens(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    assert c.get("/api/v2/token-matrix").status_code == 200
    assert c.get("/api/v2/ledger").status_code == 200
    assert c.get("/docs/ops/verification-procedure.md").status_code == 200
    report = build_report(ctx.store)
    sb = report["scoreboard"]
    assert sb["totals"]["requests"] >= 3
    assert sb["totals"]["bytes_out"] > 0
    assert sb["totals"]["est_tokens_wasted"] > 0
    assert sb["sessions"] and sb["sessions"][0]["wall_seconds"] >= 0
    techniques = {r["technique"]: r for r in sb["by_technique"]}
    assert "T17" in techniques and "T18" in techniques and "T19" in techniques
    assert all("est_tokens_wasted" in r for r in sb["by_technique"])
    text = render_text(report)
    assert "Scoreboard" in text and "tokens/byte" in text
