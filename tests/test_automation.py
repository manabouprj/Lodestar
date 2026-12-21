"""Workflow automation: events, workflows, the durable queue, retries, guardrails and the end-to-end flow."""
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

import pytest

from lodestar import automation
from lodestar.automation import AutomationEngine, Event


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    from lodestar.demo.generator import generate
    return generate("banking", tmp_path_factory.mktemp("auto-demo"), datetime(2026, 10, 1, 2, 0, tzinfo=timezone.utc),
                    history_days=10)


def _settings(dataset, tmp_path, chat=True, **automation_cfg):
    from lodestar.config import load_settings
    over = {"mode": "demo", "demo": {"dataset": str(dataset)}, "reporting": {"output_dir": str(tmp_path / "reports")},
            "automation": {"retry_base_seconds": 60, **automation_cfg}}
    if chat:
        over["chatops"] = {"dashboard_url": "https://lodestar.example", "slack": {"enabled": True, "channel": "#sec"}}
    return load_settings(overrides=over)


@pytest.fixture
def world(dataset, tmp_path, monkeypatch):
    """A stored demo run, chat captured instead of sent, and a clock the test can move."""
    from lodestar.chatops import notifier, slack
    from lodestar.orchestrator import Orchestrator
    from lodestar.store import Store
    sent = []
    monkeypatch.setattr(notifier, "send", lambda reply, cfg, only=None: sent.append(reply) or [{"channel": "slack", "ok": True}])
    monkeypatch.setattr(slack, "post", lambda reply, cfg, channel=None: sent.append(reply) or {"ok": True})

    def make(chat=True, **cfg):
        s = _settings(dataset, tmp_path, chat=chat, **cfg)
        store = Store(tmp_path / "a.db")
        res = Orchestrator(s, store=store).run()
        clock = {"skew": timedelta(0)}                                     # real time, moved forward by tests
        engine = AutomationEngine(store, [s], clock=lambda: datetime.now(timezone.utc) + clock["skew"])
        return s, store, res, engine, clock, sent
    return make


def _jobs(store, **kw):
    return store.list_jobs(None, **kw)


def _of(results, workflow):
    return [r for r in results if r["workflow"] == workflow]


# ------------------------------------------------------------------ building blocks
def test_conditions_and_templates():
    d = {"urgency": "now", "score": 82.5, "domain": "edr", "regulatory": False}
    assert automation.matches({"urgency": "now", "score_gte": 80}, d)
    assert not automation.matches({"score_lte": 80}, d)
    assert automation.matches({"domain": ["edr", "soc"], "regulatory": False}, d)
    assert automation.matches({"domain_in": ["edr"], "urgency_not": ["today", "this_week"]}, d)
    assert not automation.matches({"missing_gte": 1}, d)                  # a missing field never matches
    assert automation.render("{title} for {deciders}", {"title": "Patch", "deciders": ["CISO", "IT"]}) == "Patch for CISO, IT"
    assert automation.render("{x.__class__} {y}", {"x": 1}) == "{x.__class__} "   # no attribute access, missing = ""


def test_workflow_config_validate_disable_replace(dataset, tmp_path):
    s = _settings(dataset, tmp_path, disable=["verdict-notice"], workflows=[
        {"name": "daily-brief", "on": "schedule.daily", "steps": [{"notify": {"text": "custom"}}]},
        {"name": "page", "on": ["attack_path.new"], "when": {"score_gte": 80},
         "steps": [{"do": "webhook", "with": {"url": "https://oncall.example/events"}}]}])
    names = {w.name: w for w in automation.workflows_for(s)}
    assert "verdict-notice" not in names and names["daily-brief"].steps[0]["with"]["text"] == "custom"
    assert not names["daily-brief"].builtin and names["page"].steps[0]["do"] == "webhook"
    assert automation.validate(s) == []
    bad = _settings(dataset, tmp_path, disable=["nope"], workflows=[
        {"name": "x", "on": "decision.maybe", "steps": ["isolate_host"]},
        {"name": "y", "on": "run.completed", "steps": [{"webhook": {"url": "http://oncall.example/e"}}]}])
    problems = " | ".join(automation.validate(bad))
    assert "unknown built-in workflow 'nope'" in problems and "unknown event 'decision.maybe'" in problems
    assert "unknown step 'isolate_host'" in problems and "must be https" in problems


def test_no_containment_steps_exist():
    # agents prepare, humans decide: nothing in the allow-list changes a control, an account or a host
    assert set(automation.STEPS) == {"notify", "webhook", "ticket", "alert_decision", "brief", "escalate",
                                     "ingestion_alerts", "reports", "run_pipeline", "audit"}


# ------------------------------------------------------------------ trigger -> event -> queue
def test_stored_run_queues_workflows_once(world):
    from lodestar.orchestrator import Orchestrator
    s, store, res, engine, clock, sent = world()
    jobs = _jobs(store)
    assert {(j["workflow"], j["event"]["type"]) for j in jobs} == {("ingestion-alerts", "run.completed"),
                                                                   ("decision-escalation", "run.completed")}
    Orchestrator(s, store=store).run()                                  # same run (demo as_of) -> same event keys
    assert len(_jobs(store)) == 2


def test_run_events_compare_with_previous_run(world):
    s, store, res, engine, clock, sent = world()
    prev = res.model_copy(deep=True)
    new_path = prev.correlations.pop(0)
    gone = {**next(d for d in prev.decisions if d.get("action_id")), "decision_id": "DEC-gone000001"}
    prev.decisions.append(gone)
    store.save_ticket(res.org_name, gone["action_id"], "SEC-77", "https://itsm.example/SEC-77")
    started = datetime.now(timezone.utc) - timedelta(minutes=1)
    fresh = next(d for d in res.decisions if d["urgency"] == "now")
    store.register_decisions(res.org_name, [fresh["decision_id"]], datetime(2020, 1, 1, tzinfo=timezone.utc))
    with store._conn() as c:                                            # pretend this run raised it
        c.execute("UPDATE decisions SET first_raised=? WHERE decision_id=?",
                  (datetime.now(timezone.utc).isoformat(), fresh["decision_id"]))
    events = automation.run_events(prev, res, store, started)
    by = {}
    for e in events:
        by.setdefault(e.type, []).append(e)
    assert by["attack_path.new"][0].data["correlation_id"] == new_path.correlation_id
    cleared = by["decision.cleared"][0].data
    assert cleared["decision_id"] == "DEC-gone000001" and cleared["has_ticket"] and cleared["ticket"] == "SEC-77"
    assert [e.data["decision_id"] for e in by["decision.raised"]] == [fresh["decision_id"]]
    assert by["run.completed"][0].data["posture_delta"] == 0.0
    assert all(e.data["hours_left"] <= 0 for e in by.get("decision.overdue", []))
    assert "decision.cleared" not in {e.type for e in automation.run_events(None, res, store, started)}   # day one


def test_calendar_fires_once_per_day_and_writes_reports(world):
    s, store, res, engine, clock, sent = world()
    monday = datetime(2026, 1, 5, 8, 0)                                 # Monday 5 January, 08:00: daily + weekly
    types = {e.type for e in engine.calendar(s, monday)}
    assert types == {"schedule.daily", "schedule.weekly"}
    assert {e.type for e in automation.calendar_events(s.org_name, datetime(2026, 4, 1, 6, 0))} == \
        {"schedule.monthly", "schedule.quarterly"}                        # before the brief hour: no brief yet
    n = len(_jobs(store))
    engine.calendar(s, monday + timedelta(hours=3))                     # later tick, restart, or cron: no repeat
    assert len(_jobs(store)) == n
    out = engine.drain()
    assert {(r["workflow"], r["step"], r["status"]) for r in out} >= {
        ("daily-brief", "brief", "done"), ("scheduled-reports", "reports", "done"), ("scheduled-reports", "notify", "done")}
    assert list((s.reports_dir).rglob("*weekly*"))
    assert any("Weekly security report ready" in r.title for r in sent)


# ------------------------------------------------------------------ human verdict -> ticket -> notice -> cleared
def _approvable(res):
    from lodestar.decisions import CISO_ONLY
    return next(d for d in res.decisions if d.get("action_id") and not d.get("regulatory") and d["type"] not in CISO_ONLY)


def test_verdict_flows_to_ticket_retry_and_notice(world, monkeypatch):
    from lodestar import itsm
    from lodestar.decisions import record
    s, store, res, engine, clock, sent = world()
    d = _approvable(res)
    calls = {"n": 0}

    def flaky(action, cfg):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("ITSM down")
        return {"submitted": True, "ticket": "SEC-9", "url": "https://itsm.example/SEC-9"}
    monkeypatch.setattr(itsm, "submit", flaky)
    out = record(store, res, d["decision_id"], "1", "analyst", channel="slack", itsm_cfg={"provider": "jira"})
    assert out["status"] == "approved" and out["itsm"]["submitted"] is False          # inline hand-off failed
    assert [j["workflow"] for j in _jobs(store, status="queued")].count("__dispatch__") == 1
    done = engine.drain()
    steps = {(r["workflow"], r["step"]): r["status"] for r in done}
    assert steps[("approved-ticket-retry", "ticket")] == "done" and steps[("approved-ticket-retry", "notify")] == "done"
    assert steps[("verdict-notice", "notify")] == "done"
    titles = [r.title for r in sent]
    assert "Ticket SEC-9 opened for: " + d["title"] in titles
    assert any(t.startswith("Decision recorded:") for t in titles)
    assert store.ticket_for(res.org_name, d["action_id"])["ref"] == "SEC-9"
    assert engine.drain() == []                                                        # nothing left, nothing repeated


def test_ticket_step_refuses_without_human_approval(world, monkeypatch):
    from lodestar import itsm
    s, store, res, engine, clock, sent = world()
    monkeypatch.setattr(itsm, "submit", lambda a, c: pytest.fail("must not submit"))
    d = _approvable(res)
    store.record_decision(res.org_name, d["decision_id"], "rejected", "Reject", "analyst")
    ev = Event("decision.decided", res.org_name, "x1", {**automation.decision_data(d), "status": "approved",
                                                        "itsm_failed": True, "choice": "1", "role": "analyst"})
    engine.emit(ev)                                                     # event says approved, the store says rejected
    r = next(x for x in engine.drain() if x["step"] == "ticket")
    assert r["status"] == "blocked" and "rejected" in r["error"]
    # a configured workflow cannot open tickets from anything but a verdict
    s.raw["automation"]["workflows"] = [{"name": "auto-ticket", "on": "attack_path.new", "steps": ["ticket"]}]
    engine.emit(Event("attack_path.new", res.org_name, "c1", {"action_id": d["action_id"], "status": "approved"}))
    r = next(x for x in engine.drain() if x["workflow"] == "auto-ticket")
    assert r["status"] == "blocked" and "approved" in r["error"]
    assert any(a["event"] == "step_blocked" for a in store.recent_audit(20))


def test_skipped_step_ends_the_workflow_without_chat(world):
    s, store, res, engine, clock, sent = world(chat=False)
    engine.calendar(s, datetime(2026, 1, 5, 8, 0))
    out = engine.drain()
    assert {(r["workflow"], r["step"]): r["status"] for r in out}[("daily-brief", "brief")] == "skipped"
    assert ("scheduled-reports", "notify") in {(r["workflow"], r["step"]) for r in out}  # reports done -> notify runs
    assert all(r["status"] in ("done", "skipped") for r in out) and sent == []


# ------------------------------------------------------------------ retries, dead letter, recovery
def test_retry_backoff_dead_letter_and_operator_retry(world, monkeypatch):
    s, store, res, engine, clock, sent = world(max_attempts=3, workflows=[
        {"name": "page", "on": "attack_path.new", "steps": [{"webhook": {"url": "https://oncall.example/e"}}]}])
    statuses = iter([503, 503, 503, 202])
    monkeypatch.setattr(automation, "_http_post", lambda url, body, headers, timeout=20.0: next(statuses))
    engine.emit(Event("attack_path.new", res.org_name, "COR-1", {"title": "t", "score": 90}))
    r = _of(engine.drain(), "page")[0]
    assert r["status"] == "retry" and r["retry_in_s"] == 60
    assert _of(engine.drain(), "page") == []                             # not due yet
    clock["skew"] += timedelta(seconds=61)
    assert _of(engine.drain(), "page")[0]["retry_in_s"] == 120           # exponential back-off
    clock["skew"] += timedelta(seconds=121)
    out = engine.drain()
    assert _of(out, "page")[0]["status"] == "dead"
    assert ("dead-letter-alert", "notify", "done") in {(x["workflow"], x["step"], x["status"]) for x in out}
    assert any("Automation gave up: page / webhook" == m.title for m in sent)
    job = next(j for j in _jobs(store, status="dead"))
    assert store.requeue_job(job["job_id"]) and _of(engine.drain(), "page")[0]["status"] == "done"


def test_permanent_http_error_goes_straight_to_dead_letter(world, monkeypatch):
    s, store, res, engine, clock, sent = world(workflows=[
        {"name": "page", "on": "attack_path.new", "steps": [{"webhook": {"url": "https://oncall.example/e"}}]}])
    monkeypatch.setattr(automation, "_http_post", lambda *a, **k: 404)
    engine.emit(Event("attack_path.new", res.org_name, "COR-2", {}))
    r = _of(engine.drain(), "page")[0]
    assert r["status"] == "dead" and r["attempt"] == 1                   # no retries for a 4xx


def test_webhook_is_signed(world, monkeypatch):
    s, store, res, engine, clock, sent = world(workflows=[
        {"name": "soar", "on": "attack_path.new", "steps": [{"webhook": {"url": "https://soar.example/hook",
                                                                         "signing_env": "SOAR_SIGNING_SECRET"}}]}])
    monkeypatch.setenv("SOAR_SIGNING_SECRET", "k3y")
    seen = {}
    monkeypatch.setattr(automation, "_http_post", lambda url, body, headers, timeout=20.0: seen.update(
        url=url, body=body, headers=headers) or 200)
    engine.emit(Event("attack_path.new", res.org_name, "COR-3", {"entity": "web01"}))
    assert _of(engine.drain(), "soar")[0]["status"] == "done"
    h = seen["headers"]
    want = hmac.new(b"k3y", h["X-Lodestar-Timestamp"].encode() + b"." + seen["body"], hashlib.sha256).hexdigest()
    assert h["X-Lodestar-Signature"] == "sha256=" + want and b'"entity": "web01"' in seen["body"]


def test_stuck_job_is_reclaimed(world):
    s, store, res, engine, clock, sent = world()
    job = _jobs(store)[0]
    assert store.claim_job(job["job_id"])                                # a worker took it and died
    assert not store.claim_job(job["job_id"])
    later = datetime.now(timezone.utc) + timedelta(minutes=31)
    assert job["job_id"] in {j["job_id"] for j in store.due_jobs(later)}
    assert store.claim_job(job["job_id"], later)


def test_urgent_intake_triggers_a_run(world):
    s, store, res, engine, clock, sent = world()
    automation.enqueue_event(store, Event("ingest.received", res.org_name, "edr@1", {"domain": "edr", "items": 3}))
    automation.enqueue_event(store, Event("ingest.received", res.org_name, "edr@1", {"domain": "edr", "items": 5}))
    automation.enqueue_event(store, Event("ingest.received", res.org_name, "waf@1", {"domain": "waf", "items": 1}))
    out = engine.drain()
    runs = [r for r in out if r["step"] == "run_pipeline"]
    assert len(runs) == 1 and runs[0]["status"] == "done"                 # debounced; waf is not urgent


def test_disabled_automation_queues_nothing(world):
    s, store, res, engine, clock, sent = world(enabled=False)
    assert _jobs(store) == [] and engine.emit(Event("run.completed", res.org_name, "r", {})) == []


def test_prune_keeps_open_jobs(world):
    s, store, res, engine, clock, sent = world()
    engine.drain()
    finished = sum(n for k, n in store.job_counts().items() if k in ("done", "skipped", "blocked"))
    with store._conn() as c:
        c.execute("UPDATE automation_jobs SET updated='2000-01-01T00:00:00+00:00'")
    engine.emit(Event("run.completed", res.org_name, "later", {}))
    assert finished and store.prune()["automation_jobs"] == finished
    assert store.job_counts().get("queued") == 2                         # new work is never pruned


# ------------------------------------------------------------------ API (needs the shared client fixture)
def test_automation_api(client):
    from lodestar.api import app as appmod
    h = {"X-API-Key": "c" * 32}
    assert client.get("/api/automation", headers={"X-API-Key": "e" * 32}).status_code == 403
    r = client.get("/api/automation", headers=h)
    assert r.status_code == 200
    body = r.json()
    names = {w["name"] for ws in body["workflows"].values() for w in ws}
    assert {"daily-brief", "approved-ticket-retry", "urgent-intake-run"} <= names and "decision.decided" in body["events"]
    store = appmod.get_store()
    automation.enqueue_event(store, Event("run.completed", store.list_orgs()[0], "api-test", {}))
    job = store.list_jobs(None, "queued", 5)[0]
    assert client.post(f"/api/automation/jobs/{job['job_id']}/retry", headers=h).status_code == 409
    assert client.post("/api/automation/jobs/JOB-none/retry", headers=h).status_code == 404


def test_webhook_push_queues_intake_event(client):
    import json

    from lodestar.api import app as appmod
    body = json.dumps([{"finding_id": "EDR-AUTO-1", "title": "x", "severity": "high"}]).encode()
    sig = "sha256=" + hmac.new(b"s3cret-for-tests", body, hashlib.sha256).hexdigest()
    assert client.post("/api/ingest/edr", content=body, headers={"X-Lodestar-Signature": sig}).status_code == 202
    jobs = appmod.get_store().list_jobs(None, "queued", 20)
    assert any(j["event"]["type"] == "ingest.received" and j["event"]["data"]["domain"] == "edr" for j in jobs)
