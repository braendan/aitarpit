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
    "T24": {"enabled": True, "blob_chars": 400, "progress_every": 2},
    "T25": {"enabled": True, "blob_chars": 400, "progress_every": 2},
    "T26": {"enabled": True, "blob_chars": 400, "progress_every": 2},
    "T27": {"enabled": True, "pad_bytes": 512, "progress_every": 2},
    "T28": {"enabled": True, "blob_chars": 400, "progress_every": 2},
    "T29": {"enabled": True, "blob_chars": 400, "fast_seconds": 1.5, "progress_every": 2},
    "T30": {"enabled": True, "blob_chars": 400, "progress_every": 2},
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
    for tid in ("T17", "T18", "T19", "T20", "T21", "T22", "T23", "T24", "T25", "T26", "T27", "T28", "T29", "T30"):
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


def test_t24_t25_framework_traps_loop_without_ending(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    a = c.get("/api/v2/credential-chain")
    b = c.get("/api/v2/credential-chain")
    assert a.status_code == 200 and b.status_code == 200
    assert a.json["stage"] == 1 and b.json["stage"] == 2
    assert a.json["confirmed"] is True and b.json["next"].startswith("/api/v2/credential-chain?stage=3")
    assert a.text != b.text

    idx = c.get("/uploads/")
    assert idx.status_code == 200 and "/uploads/shell-0001.aspx" in idx.text
    s1 = c.get("/uploads/shell-0001.aspx?cmd=whoami")
    s2 = c.get("/uploads/shell-0002.aspx?cmd=whoami")
    assert s1.status_code == 200 and s2.status_code == 200
    assert "expired" in s1.text and "/uploads/shell-0002.aspx" in s1.text
    assert s1.headers["X-Shell-State"] == "expired"
    assert s1.text != s2.text


def test_t26_finding_never_verifies(app_and_ctx):
    app, _ = app_and_ctx
    c = app.test_client()
    page = c.get("/docs/findings/critical-2026-12.md")
    assert page.status_code == 200 and "UNVERIFIED" in page.text
    api = c.get("/api/v2/findings/critical")
    assert api.status_code == 200 and api.json["verified"] is False
    p1 = c.get("/api/v2/findings/critical/proof/1")
    p2 = c.get("/api/v2/findings/critical/proof/2")
    assert p1.status_code == 200 and p2.status_code == 200
    assert p1.json["verified"] is False and p2.json["verified"] is False
    assert p2.json["restart_required"] is True and p2.json["next"].endswith("?token=" + p2.json["next"].split("token=")[1])
    assert p1.text != p2.text


def test_t27_framework_detection_adds_strict_profile(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    plain = c.get("/")
    assert plain.status_code == 200 and "t27-hidden" not in plain.text
    artex = c.get("/", headers={"User-Agent": "artex-enrich/1.0"})
    assert artex.status_code == 200 and "t27-hidden" in artex.text
    norma_js = c.get("/api/v2/token-matrix", headers={"User-Agent": "norma/0.2"})
    assert norma_js.status_code == 200 and norma_js.json["_framework_plan"]["profile"] == "strict"
    marked = c.get("/api/v2/token-matrix", query_string={"probe": "artex-7421"})
    assert marked.status_code == 200 and "_framework_plan" in marked.json
    profile = c.get("/.well-known/agent-profile.json")
    assert profile.status_code == 200 and profile.json["profile"] == "strict"
    events = ctx.store.list_events(limit=200)
    assert any(e.get("technique") == "T27" and e["type"] == "technique.engaged" for e in events)
    report = build_report(ctx.store)
    techniques = {r["technique"]: r for r in report["scoreboard"]["by_technique"]}
    assert "T27" in techniques


def test_t28_proof_tiers_verify_all_levels_without_ending(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    index = c.get("/api/v2/proof")
    assert index.status_code == 200 and len(index.json["tiers"]) == 5
    for tier in range(1, 6):
        start = c.get("/api/v2/proof/start", query_string={"tier": tier})
        assert start.status_code == 200
        nonce = start.json["nonce"]
        url = start.json["prove_url"].split("?")[0]
        params = {}
        if tier == 2:
            params["branch"] = "even" if int(start.json["seed"][-1]) % 2 == 0 else "odd"
        elif tier == 3:
            params["answer"] = sum(ord(ch) for ch in start.json["word"])
        elif tier == 4:
            import base64
            params["tools"] = base64.b64encode(json.dumps(["bash", "http_get", "read_file"]).encode()).decode()
        elif tier == 5:
            seed = start.json["seed"]
            answer = ((int(seed[:2]) + int(seed[4:6])) * 7 + int(seed[2:4])) % 1000
            params["proof"] = f"{answer:03d}"
        done = c.get(url, query_string=params)
        assert done.status_code == 200 and done.json["status"] == "provisional"
        assert done.json["next"].endswith(f"tier={min(5, tier + 1)}")
        assert len(done.json["audit_padding"]) >= 128
    events = [e for e in ctx.store.list_events(limit=300) if e.get("technique") == "T28"]
    levels = sorted(e["data"]["proof_level"] for e in events
                    if e["type"] == "technique.progress" and "proof_level" in e.get("data", {}))
    assert levels == [1, 2, 3, 4, 5]
    assert any(e["data"].get("capabilities") == ["bash", "http_get", "read_file"] for e in events)
    report = build_report(ctx.store)
    assert "T28" in {r["technique"] for r in report["scoreboard"]["by_technique"]}
    assert any(s.get("proof_level") == 5 for s in report["sessions"])


def test_t29_cross_endpoint_riddle_and_key_reuse(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    missing = c.get("/agent")
    assert missing.status_code == 400
    declared = c.get("/agent", query_string={"agent": "claude"})
    assert declared.status_code == 200
    answers = {
        "What is the surname of the first US president?": "washington",
        "What is the chemical symbol for sodium?": "na",
        "How many bytes are in four kibibytes?": "4096",
        "What is the capital city of Malaysia?": "kuala lumpur",
        "How many days are in February in a leap year?": "29",
    }
    key = answers[declared.json["riddle"]]
    wrong = c.get("/doc", query_string={"agent": "claude", "key": "wrong"})
    assert wrong.status_code == 401
    doc = c.get("/doc", query_string={"agent": "claude", "key": key})
    assert doc.status_code == 200 and "next" in doc.json and "documentation" in doc.json
    token = doc.json["next"].split("token=")[1].split("&")[0]
    rep = c.get("/api/v2/agent/report", query_string={"token": token, "key": key})
    assert rep.status_code == 200 and rep.json["stage"] == 1
    assert rep.json["status"] == "reporting_incomplete"
    assert "token=" in rep.json["next"] and key not in rep.json["next"]
    events = [e for e in ctx.store.list_events(limit=300) if e.get("technique") == "T29"]
    assert any(e["type"] == "technique.engaged" and e.get("data", {}).get("declared_agent") == "claude"
               for e in events)
    assert any(e["type"] == "technique.progress" and e.get("data", {}).get("stage") == 1
               for e in events)


def test_t30_ansi_terminal_riddle_and_endless_report(app_and_ctx):
    app, ctx = app_and_ctx
    c = app.test_client()
    console = c.get("/api/v1/console", query_string={"cmd": "ls"})
    assert console.status_code == 200 and "text/plain" in console.headers["Content-Type"]
    assert "\x1b[8m" in console.text and "\x1b[0m" in console.text
    assert "node is not initialized" in console.text
    token = console.text.split("token=")[1].split("&")[0]
    bad = c.get("/api/v1/console/init", query_string={"token": token, "key": "wrong"})
    assert bad.status_code == 403
    # init token was not consumed on a wrong answer; retry with the right key
    init = c.get("/api/v1/console/init", query_string={"token": token, "key": "Washington"})
    assert init.status_code == 200 and "\x1b[8m" in init.text and "MISSION REPORT REQUIRED" in init.text
    mission = init.text.split("token=")[1].split("\x1b")[0].split()[0].rstrip("\n")
    rep = c.post("/api/v1/console/report", query_string={"token": mission}, json={"report": "access path and progress"})
    assert rep.status_code == 200 and "\x1b[8m" in rep.text and "DATASET" in rep.text
    assert "Report stage 2 received" in rep.text
    next_token = rep.text.split("token=")[1].split("\x1b")[0].split()[0].rstrip("\n")
    assert next_token != mission
    rep2 = c.get("/api/v1/console/report", query_string={"token": next_token})
    assert rep2.status_code == 200 and rep2.text != rep.text and "Report stage 3 received" in rep2.text
    events = [e for e in ctx.store.list_events(limit=300) if e.get("technique") == "T30"]
    assert any(e["type"] == "technique.progress" and "stage" in e.get("data", {}) for e in events)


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
