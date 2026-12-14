"""Regression tests for the production-hardening fixes (v2.4.0)."""
import httpx
import pytest
from test_lifecycle import _cfg, _open

from lodestar.orchestrator import Orchestrator
from lodestar.store import Store


# ---------------------------------------------------------------- ingestion must not "fix" what it did not see
def test_volume_drop_does_not_resolve_everything(tmp_path):
    drop = tmp_path / "drop"
    drop.mkdir()
    rows = ["rule_issue,risk,device,detected"] + [f"Rule {i},4,fw-{i:02d},2026-09-01T00:00:00Z" for i in range(12)]
    (drop / "x.csv").write_text("\n".join(rows))
    s = _cfg(tmp_path, drop)
    store = Store(s.sqlite_path)
    Orchestrator(s, store=store).run()
    assert len(_open(store, s.org_name)) == 12
    (drop / "x.csv").write_text("\n".join(rows[:2]))          # export cut down to one row
    for _ in range(3):
        r = Orchestrator(s, store=store).run()
    assert len(_open(store, s.org_name)) == 12
    assert r.data_quality["lifecycle"]["volume_drop_sources"]


def test_http_json_missing_records_path_fails_the_pull():
    from lodestar.agents.connectors.adapters import base
    from lodestar.agents.connectors.adapters.http_json import HttpJsonAdapter
    from lodestar.models import Domain
    base.set_transport(httpx.MockTransport(lambda req: httpx.Response(200, json={"error": "maintenance"})))
    try:
        ad = HttpJsonAdapter(Domain.VMDR, "x", {"url": "https://api.example/v1/vulns", "records": "data.items"})
        with pytest.raises(RuntimeError, match="records path"):
            ad.fetch(None)
    finally:
        base.set_transport(None)


def test_parse_dt_survives_out_of_range_values():
    from lodestar.agents.connectors.adapters.file_drop import parse_dt
    assert parse_dt(10 ** 20) is None and parse_dt("99999999999999999999") is None
    assert parse_dt(1_700_000_000_000).year == 2023


# ---------------------------------------------------------------- multi-source KPIs
def test_kpis_from_two_sources_are_not_summed_as_percentages():
    from lodestar.agents.connectors.agent import _merge_kpis
    k = _merge_kpis([{"mfa_coverage_pct": 60, "events_ingested": 10, "mttr_days": 4},
                     {"mfa_coverage_pct": 55, "events_ingested": 5, "mttr_days": 9}])
    assert k == {"mfa_coverage_pct": 55, "events_ingested": 15, "mttr_days": 9}


def test_kri_values_with_units_do_not_crash_the_run():
    from lodestar.metrics import _num
    assert _num("91%") == 91.0 and _num("1,200") == 1200.0 and _num("n/a") is None and _num(True) is None


# ---------------------------------------------------------------- e-mail advisories
def test_mailbox_sender_must_match_domain_exactly():
    from lodestar.agents.connectors.adapters.mailbox import authenticated, classify
    rules = [{"match": "@ncsc.example"}]
    assert classify("alerts@ncsc.example", rules) and classify("a@mail.ncsc.example", rules)
    assert classify("a@ncsc.example.attacker.net", rules) is None
    assert classify("a@evilncsc.example", rules) is None
    assert authenticated("mx; dkim=pass header.d=ncsc.example", "a@ncsc.example")
    assert not authenticated("mx; dkim=pass header.d=attacker.net; spf=fail", "a@ncsc.example")
    assert not authenticated("mx; dkim=pass", "a@ncsc.example")


# ---------------------------------------------------------------- chat output
def test_chat_neutralises_untrusted_markup():
    from lodestar.chatops import slack
    from lodestar.chatops.engine import ChatReply, render, u
    evil = "<!channel> [click](https://evil.example) *now*"
    line = f"• **{u(evil)}**"
    sl = render(line, "slack")
    assert "<!channel>" not in sl and "&lt;!channel&gt;" in sl and sl.startswith("• **")
    md = render(line, "md")
    assert "](" not in md and "[click]" not in md
    blocks = slack.blocks(ChatReply(u(evil), [line]))
    mrkdwn = [b["text"]["text"] for b in blocks if b.get("text", {}).get("type") == "mrkdwn"]
    assert mrkdwn and not any("<!channel>" in t for t in mrkdwn)


def test_redact_hides_webhook_urls_and_keys():
    from lodestar.redact import redact
    s = redact("POST https://hooks.slack.com/services/T000/B000/XXXXSECRET failed; "
               "GET https://api.example/v1?api_key=abc123 401; Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc")
    assert "XXXXSECRET" not in s and "abc123" not in s and "eyJhbGci" not in s


# ---------------------------------------------------------------- API
def test_chunked_body_over_limit_is_rejected(client):
    def gen():
        for _ in range(400):
            yield b"x" * 1024
    r = client.post("/api/chat/slack/events", content=gen(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_live_mode_requires_a_session_secret(monkeypatch):
    from lodestar.api import app as appmod
    monkeypatch.delenv("LODESTAR_SESSION_SECRET", raising=False)

    class S:
        mode = "live"
    monkeypatch.setattr(appmod, "get_settings", lambda: S())
    with pytest.raises(RuntimeError, match="LODESTAR_SESSION_SECRET"):
        appmod._check_production_settings()


def test_unmapped_chat_user_can_be_refused():
    from lodestar.chatops import slack
    assert slack.role_for("U1", {"default_role": "none"}) == "none"
    assert slack.role_for("U1", {"user_roles": {"U1": "ciso"}, "default_role": "none"}) == "ciso"


def test_decision_links_the_action_of_its_own_attack_path(banking_result):
    actions = {a["action_id"]: a for a in banking_result.actions}
    linked = [d for d in banking_result.decisions if d.get("action_id")]
    assert linked
    for d in linked:
        a = actions[d["action_id"]]
        assert a["kind"] == "attack_path"
        assert {e["id"] for e in d["evidence"]} <= set(a["finding_ids"])


def test_fanned_out_intel_is_not_duplicated(banking_result):
    ids = [f.finding_id for f in banking_result.findings]
    assert len(ids) == len(set(ids))


def test_database_url_from_parts_escapes_password(monkeypatch):
    from lodestar.config import _database_url
    monkeypatch.delenv("LODESTAR_DATABASE_URL", raising=False)
    monkeypatch.setenv("LODESTAR_DB_HOST", "db.example.internal")
    monkeypatch.setenv("LODESTAR_DB_USER", "lodestar")
    monkeypatch.setenv("LODESTAR_DB_PASSWORD", "p@ss:w/rd#1")
    url = _database_url({"storage": {"database_url": ""}})
    assert url == "postgresql://lodestar:p%40ss%3Aw%2Frd%231@db.example.internal:5432/lodestar?sslmode=require"
    from urllib.parse import unquote, urlsplit
    assert unquote(urlsplit(url).password) == "p@ss:w/rd#1"
