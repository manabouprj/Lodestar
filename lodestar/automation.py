"""Workflow automation - how work moves through LODESTAR from intake to the board without anyone pushing it.

    trigger  ->  event  ->  workflow (when ...)  ->  steps, one queued job each  ->  outcome / next step

Triggers
  * a persisted pipeline run (scheduler, `lodestar run`, POST /api/run) - the run is compared with the previous one
  * the scheduler's calendar: daily brief hour, Monday, the 1st, the 1st of a quarter (local time)
  * a human verdict on the Decision desk (dashboard, Slack, Teams, CLI chat)
  * a signed webhook push to /api/ingest/{domain}
  * a step that gave up (dead letter)

Events (EVENTS below) carry a stable key, so the same thing never fires twice: a scheduler restart, a cron-style
`schedule --once`, two API replicas or a retried run all produce the same job ids, and the queue ignores repeats.

Workflows are declarative: `on` one or more events, an optional `when` filter on the event data and an ordered list
of steps. Built-in workflows (BUILTIN) reproduce and extend what the scheduler used to hard-code; `automation:` in
lodestar.yaml adds workflows, replaces a built-in by name or disables one.

Steps come from a fixed allow-list (STEPS). Each step is a row in `automation_jobs`; the next step of a workflow is
queued only when the previous one succeeded (a skipped step, e.g. no ticket because ITSM is in dry_run, ends it), and its output (e.g. the ticket number) is available to later steps.
A failing step is retried with exponential back-off and, after `max_attempts`, parked as dead and announced by the
`workflow.dead_letter` event. The scheduler drains the queue every `poll_seconds` between pipeline ticks.

Human in the loop, enforced here and not only by convention
  * no step contains, isolates, blocks, resets, patches, notifies a regulator or accepts risk - there is no such step
  * `ticket` opens an ITSM ticket only for a decision a human approved, and re-checks the verdict before submitting
  * configuration cannot add steps; unknown steps and events are rejected by `lodestar validate`
  * every executed step is audit-logged (actor `automation:<workflow>`)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from .redact import redact

log = logging.getLogger("lodestar")

EVENTS: dict[str, str] = {
    "run.completed": "a pipeline run finished and was stored",
    "run.failed": "a scheduled pipeline run failed (at most once an hour per organisation)",
    "decision.raised": "the Decision desk raised a decision for the first time",
    "decision.overdue": "a pending decision passed its deadline",
    "decision.decided": "a human recorded a verdict (approved, rejected, deferred or escalated)",
    "decision.cleared": "a decision raised in the previous run is no longer raised (the risk is gone)",
    "attack_path.new": "a correlation rule found a new attack path",
    "finding.new_today": "a finding entered the Today horizon",
    "source.alerting": "an ingestion source entered failing, stale or volume_drop",
    "source.recovered": "an ingestion source left an alerting state",
    "ingest.received": "a tool pushed findings to /api/ingest/{domain} (one event per domain per 5 minutes)",
    "schedule.daily": "first scheduler tick after chatops.daily_brief_hour, local time",
    "schedule.weekly": "first scheduler tick on a Monday",
    "schedule.monthly": "first scheduler tick on the 1st",
    "schedule.quarterly": "first scheduler tick on 1 January, April, July or October",
    "workflow.dead_letter": "an automation step gave up after max_attempts",
}

DISPATCH = "__dispatch__"           # pseudo-workflow: an event queued by a process that has no workflow config
TERMINAL = ("done", "skipped", "blocked", "dead")


class StepSkipped(Exception):
    """Nothing to do (e.g. no chat channel enabled). The job ends as 'skipped'; the workflow continues."""


class StepBlocked(Exception):
    """A guardrail refused the step. The job ends as 'blocked', is audit-logged and never retried."""


class StepFailed(Exception):
    """Permanent failure (e.g. HTTP 4xx). The job goes straight to the dead letter, without retries."""


# ---------------------------------------------------------------------------------------------------- model
@dataclass
class Event:
    type: str
    org: str
    ident: str                                # what makes this occurrence unique within (org, type)
    data: dict[str, Any] = field(default_factory=dict)
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def key(self) -> str:
        return f"{self.org}|{self.type}|{self.ident}"

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "org": self.org, "ident": self.ident, "data": self.data, "at": self.at.isoformat()}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        at = datetime.fromisoformat(d["at"]) if d.get("at") else datetime.now(timezone.utc)
        return cls(d["type"], d["org"], d["ident"], d.get("data") or {}, at)


@dataclass
class Workflow:
    name: str
    on: list[str]
    steps: list[dict[str, Any]]                # [{"do": step, "with": {...}}]
    when: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    builtin: bool = False

    def matches(self, event: Event) -> bool:
        return event.type in self.on and matches(self.when, {"type": event.type, "org": event.org, **event.data})

    def summary(self) -> dict[str, Any]:
        return {"name": self.name, "on": self.on, "when": self.when, "steps": [s["do"] for s in self.steps],
                "description": self.description, "builtin": self.builtin}


def matches(when: dict[str, Any] | None, data: dict[str, Any]) -> bool:
    """`when` filter: {field: value} equality (a list = any of), field_in, field_not, field_gte, field_lte.
    All conditions must hold. A field missing from the event never matches a comparison."""
    for k, want in (when or {}).items():
        for suffix in ("_gte", "_lte", "_in", "_not"):
            if k.endswith(suffix) and k[:-len(suffix)] in data:
                name, op = k[:-len(suffix)], suffix
                break
        else:
            name, op = k, ""
        have = data.get(name)
        if op == "_gte":
            ok = isinstance(have, (int, float)) and have >= float(want)
        elif op == "_lte":
            ok = isinstance(have, (int, float)) and have <= float(want)
        elif op == "_not":
            ok = have not in (want if isinstance(want, list) else [want])
        elif op == "_in" or isinstance(want, list):
            ok = have in (want if isinstance(want, list) else [want])
        else:
            ok = have == want
        if not ok:
            return False
    return True


_FIELD = re.compile(r"\{(\w+)\}")


def render(template: str, data: dict[str, Any]) -> str:
    """Fill {field} placeholders from the event data. Plain names only (no attribute or index access)."""
    def sub(m: re.Match) -> str:
        v = data.get(m.group(1))
        if v is None:
            return ""
        return ", ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v)
    return _FIELD.sub(sub, str(template))


# ---------------------------------------------------------------------------------------------------- built-ins
URGENT_INTAKE_DOMAINS = ["soc", "edr", "identity", "email", "fraud", "threat_intel"]


def _wf(name, on, steps, when=None, description=""):
    return Workflow(name, on if isinstance(on, list) else [on], [s if isinstance(s, dict) else {"do": s} for s in steps],
                    when or {}, description, builtin=True)


def builtin_workflows(settings: Any) -> list[Workflow]:
    chat = getattr(settings, "chatops", None) or {}
    acfg = (getattr(settings, "raw", None) or {}).get("automation") or {}
    out = [
        _wf("ingestion-alerts", "run.completed", ["ingestion_alerts"],
            description="Alert when a source fails, goes stale or drops in volume; remind; say when it recovers."),
        _wf("decision-escalation", "run.completed", ["escalate"],
            description="Re-post decisions still waiting after chatops.escalation_hours (second reminder at 2x)."),
        _wf("urgent-decision-alert", "decision.raised", ["alert_decision"], {"urgency": "now"},
            description="Post a new decision that needs a human now, with a one-tap button."),
        _wf("overdue-decision-alert", "decision.overdue",
            [{"do": "notify", "with": {"text": "Deadline passed: {title}",
                                       "lines": ["Decides: {deciders} - due {due_at} - `{decision_id}`",
                                                 "If no decision: {if_no_decision}"]}}],
            description="Say once when a pending decision passes its deadline."),
        _wf("approved-ticket-retry", "decision.decided", ["ticket", {"do": "notify", "with": {
            "text": "Ticket {ticket} opened for: {title}", "lines": ["Approved: {choice} ({role}) - `{decision_id}`"]}}],
            {"status": "approved", "itsm_failed": True},
            description="An approval whose ITSM hand-off failed is retried until the ticket exists."),
        _wf("verdict-notice", "decision.decided",
            [{"do": "notify", "with": {"text": "Decision recorded: {choice}",
                                       "lines": ["{title}", "By role {role} via {channel} - `{decision_id}` {ticket_note}"]}}],
            description="Tell the channel what was decided, so owners can start work."),
        _wf("risk-cleared-notice", "decision.cleared",
            [{"do": "notify", "with": {"text": "Risk no longer detected: {title}",
                                       "lines": ["Ticket {ticket} can be verified and closed. `{decision_id}`"]}}],
            {"has_ticket": True},
            description="Close the loop: the risk behind a ticketed decision has cleared."),
        _wf("daily-brief", "schedule.daily", ["brief"], description="What needs attention now, at daily_brief_hour."),
        _wf("scheduled-reports", ["schedule.weekly", "schedule.monthly", "schedule.quarterly"],
            ["reports", {"do": "notify", "with": {"text": "{period_title} security report ready - {org}",
                                                  "lines": ["{reports_note}"]}}],
            description="Board / management reports on calendar boundaries, published when reporting.publish_url is set."),
        _wf("run-failure-alert", "run.failed",
            [{"do": "notify", "with": {"text": "Pipeline run failed - {org}", "lines": ["{error}"]}}],
            description="Say when a scheduled run fails (findings are kept, not closed)."),
        _wf("dead-letter-alert", "workflow.dead_letter",
            [{"do": "notify", "with": {"text": "Automation gave up: {workflow} / {step}",
                                       "lines": ["{attempts} attempt(s). Last error: {error}",
                                                 "Retry after fixing: lodestar automation retry {job_id}"]}}],
            description="A step that kept failing needs an operator."),
        _wf("urgent-intake-run", "ingest.received", ["run_pipeline"],
            {"domain": list(acfg.get("urgent_intake_domains") or URGENT_INTAKE_DOMAINS)},
            description="A push from a detection tool triggers a run now instead of waiting for the next tick."),
    ]
    if chat.get("alert_on_new_now_decisions", True) is False:
        out = [w for w in out if w.name != "urgent-decision-alert"]
    return out


def _parse_workflow(raw: dict[str, Any]) -> Workflow:
    if not isinstance(raw, dict) or not raw.get("name"):
        raise ValueError("every automation.workflows entry needs a name")
    on = raw.get("on")
    on = [on] if isinstance(on, str) else list(on or [])
    steps = []
    for s in raw.get("steps") or []:
        if isinstance(s, str):
            steps.append({"do": s, "with": {}})
        elif isinstance(s, dict) and "do" in s:
            steps.append({"do": s["do"], "with": dict(s.get("with") or {})})
        elif isinstance(s, dict) and len(s) == 1:           # shorthand: - notify: {text: ...}
            (k, v), = s.items()
            steps.append({"do": k, "with": dict(v or {})})
        else:
            raise ValueError(f"workflow {raw['name']}: bad step {s!r}")
    return Workflow(str(raw["name"]), on, steps, dict(raw.get("when") or {}), str(raw.get("description", "")))


def workflows_for(settings: Any) -> list[Workflow]:
    """Built-ins, minus automation.disable, with automation.workflows added (same name = replace)."""
    acfg = (getattr(settings, "raw", None) or {}).get("automation") or {}
    disabled = set(acfg.get("disable") or [])
    by_name = {w.name: w for w in builtin_workflows(settings) if w.name not in disabled}
    for raw in acfg.get("workflows") or []:
        w = _parse_workflow(raw)
        if w.name not in disabled:
            by_name[w.name] = w
    return list(by_name.values())


def validate(settings: Any) -> list[str]:
    """Configuration problems, for `lodestar validate`."""
    acfg = (getattr(settings, "raw", None) or {}).get("automation") or {}
    problems = []
    known = {w.name for w in builtin_workflows(settings)}
    for name in acfg.get("disable") or []:
        if name not in known:
            problems.append(f"automation.disable: unknown built-in workflow '{name}'")
    for raw in acfg.get("workflows") or []:
        try:
            w = _parse_workflow(raw)
        except ValueError as exc:
            problems.append(str(exc))
            continue
        if not w.on:
            problems.append(f"workflow {w.name}: 'on' names no event")
        for e in w.on:
            if e not in EVENTS:
                problems.append(f"workflow {w.name}: unknown event '{e}'")
        if not w.steps:
            problems.append(f"workflow {w.name}: no steps")
        for s in w.steps:
            if s["do"] not in STEPS:
                problems.append(f"workflow {w.name}: unknown step '{s['do']}' (allowed: {', '.join(sorted(STEPS))})")
            if s["do"] == "webhook":
                err = _webhook_url_problem(str(s["with"].get("url", "")))
                if err:
                    problems.append(f"workflow {w.name}: {err}")
    return problems


# ---------------------------------------------------------------------------------------------------- steps
@dataclass
class StepContext:
    engine: "AutomationEngine"
    settings: Any
    event: Event
    params: dict[str, Any]                    # the step's `with`
    outputs: dict[str, Any]                   # outputs of earlier steps of the same workflow run
    workflow: str

    @property
    def store(self):
        return self.engine.store

    @property
    def data(self) -> dict[str, Any]:
        return {"org": self.event.org, "event": self.event.type, **self.event.data, **self.outputs}

    @property
    def chat(self) -> dict[str, Any]:
        return getattr(self.settings, "chatops", None) or {}

    def latest(self):
        from .decisions import overlay
        res = self.store.latest_result(self.event.org)
        if res is None:
            raise StepSkipped("no pipeline result stored yet")
        return overlay(self.store, res)


def _delivered(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Chat helpers return one result per channel; retry only when nothing got through."""
    if results and not any(r.get("ok", True) for r in results):
        raise RuntimeError("; ".join(str(r.get("error") or r.get("status") or "not delivered") for r in results)[:500])
    return results


def _need_chat(sc: StepContext) -> None:
    from .chatops import notifier
    if not notifier.channels(sc.chat):
        raise StepSkipped("no chat channel enabled (chatops.slack / chatops.teams)")


def step_notify(sc: StepContext) -> dict[str, Any]:
    """Post a message to the enabled chat channels. with: text, lines[], channel (Slack channel override)."""
    from .chatops import notifier, slack
    from .chatops.engine import ChatReply
    _need_chat(sc)
    data = sc.data
    reply = ChatReply(render(sc.params.get("text") or "{event} - {org}", data),
                      [x for x in (render(line, data).strip() for line in sc.params.get("lines") or []) if x],
                      [], sc.chat.get("dashboard_url"), "alert")
    if sc.params.get("channel") and (sc.chat.get("slack") or {}).get("enabled"):
        try:
            res = [{"channel": "slack", **slack.post(reply, sc.chat["slack"], sc.params["channel"])}]
        except Exception as exc:
            res = [{"channel": "slack", "ok": False, "error": redact(exc)}]
    else:
        res = notifier.send(reply, sc.chat)
    return {"sent": _delivered(res)}


def _webhook_url_problem(url: str) -> str | None:
    u = urlparse(url)
    if not u.scheme or not u.netloc:
        return "webhook step needs with.url"
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        return f"webhook url must be https (got {u.scheme}://{u.hostname})"
    return None


def _http_post(url: str, body: bytes, headers: dict[str, str], timeout: float = 20.0) -> int:
    import httpx
    return httpx.post(url, content=body, headers=headers, timeout=timeout, trust_env=True).status_code


def step_webhook(sc: StepContext) -> dict[str, Any]:
    """POST the event as JSON to an on-call / SOAR / ticketing endpoint. with: url, signing_env (HMAC-SHA256 of
    '<unix seconds>.<body>' in X-Lodestar-Signature, the same scheme /api/ingest verifies). 5xx / 429 / network
    errors are retried; other 4xx go to the dead letter."""
    url = str(sc.params.get("url", ""))
    err = _webhook_url_problem(url)
    if err:
        raise StepBlocked(err)
    body = json.dumps({"source": "lodestar", "org": sc.event.org, "event": sc.event.type, "key": sc.event.key,
                       "at": sc.event.at.isoformat(), "workflow": sc.workflow, "data": {**sc.event.data, **sc.outputs}},
                      default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "lodestar-automation"}
    secret = os.environ.get(str(sc.params.get("signing_env", ""))) if sc.params.get("signing_env") else None
    if secret:
        ts = str(int(time.time()))
        headers["X-Lodestar-Timestamp"] = ts
        headers["X-Lodestar-Signature"] = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body,
                                                               hashlib.sha256).hexdigest()
    status = _http_post(url, body, headers)
    if status in (408, 425, 429) or status >= 500:
        raise RuntimeError(f"HTTP {status}")
    if status >= 300:
        raise StepFailed(f"HTTP {status}")
    return {"status": status}


def step_ticket(sc: StepContext) -> dict[str, Any]:
    """Open the ITSM ticket for an APPROVED decision (deduplicated per action). Refuses anything else."""
    from .itsm import submit_once
    d = sc.event.data
    if sc.event.type != "decision.decided" or d.get("status") != "approved" or not d.get("action_id"):
        raise StepBlocked("tickets are opened only for a decision a human approved that has a linked action")
    verdict = (sc.store.decision_state(sc.event.org).get(d["decision_id"]) or {}).get("status")
    if verdict != "approved":
        raise StepBlocked(f"the verdict on {d['decision_id']} is now '{verdict}', not approved")
    res = sc.latest()
    action = next((a for a in res.actions if a["action_id"] == d["action_id"]), None)
    if action is None:
        raise StepSkipped(f"action {d['action_id']} is no longer proposed (the risk changed)")
    out = submit_once(sc.store, sc.event.org, action, getattr(sc.settings, "itsm", None) or {})
    if not out.get("submitted") and not out.get("duplicate"):
        raise StepSkipped(out.get("reason") or ("ITSM dry_run: payload prepared, nothing sent" if out.get("dry_run")
                                                else "not submitted"))
    return {"ticket": out.get("ticket"), "ticket_url": out.get("url"), "duplicate": bool(out.get("duplicate"))}


def step_alert_decision(sc: StepContext) -> dict[str, Any]:
    from .chatops import notifier
    _need_chat(sc)
    d = next((x for x in sc.latest().decisions if x["decision_id"] == sc.event.data.get("decision_id")), None)
    if d is None or d.get("status", "pending") != "pending":
        raise StepSkipped("decision no longer pending")
    return {"sent": _delivered(notifier.decision_alert([d], sc.event.org, sc.chat))}


def step_brief(sc: StepContext) -> dict[str, Any]:
    from .chatops import notifier
    _need_chat(sc)
    return {"sent": _delivered(notifier.daily_brief(sc.latest(), sc.chat))}


def step_escalate(sc: StepContext) -> dict[str, Any]:
    from .chatops import notifier
    _need_chat(sc)
    return {"sent": _delivered(notifier.escalate(sc.latest(), sc.store, sc.chat, sc.engine.now()))}


def step_ingestion_alerts(sc: StepContext) -> dict[str, Any]:
    from .chatops import notifier
    icfg = (getattr(sc.settings, "raw", None) or {}).get("ingestion") or {}
    if not notifier.channels(sc.chat) and not (icfg.get("alerts") or {}).get("webhook_url"):
        raise StepSkipped("no chat channel or ingestion.alerts.webhook_url")
    res = sc.store.latest_result(sc.event.org)
    if res is None:
        raise StepSkipped("no pipeline result stored yet")
    return {"sent": _delivered(notifier.ingestion_alerts(res, sc.store, icfg, sc.chat, sc.engine.now()))}


def step_reports(sc: StepContext) -> dict[str, Any]:
    """Write (and publish, with reporting.publish_url) reports. with: periods [weekly, monthly, quarterly];
    default = the event's period."""
    from .reporting import write_reports
    periods = tuple(sc.params.get("periods") or [sc.event.data.get("period") or "weekly"])
    bad = [p for p in periods if p not in ("weekly", "monthly", "quarterly")]
    if bad:
        raise StepFailed(f"unknown report period(s) {bad}")
    s = sc.settings
    paths = write_reports(sc.latest(), s.reports_dir, periods, llm_cfg=s.llm, publish_url=s.reports_publish_url)
    names = [p.name for p in paths]
    note = f"{len(names)} file(s) written" + (" and published" if s.reports_publish_url else "") + \
           (f"; open {sc.chat['dashboard_url']}" if sc.chat.get("dashboard_url") else "")
    return {"reports": names, "reports_note": note}


def step_run_pipeline(sc: StepContext) -> dict[str, Any]:
    """Run the pipeline for the event's organisation now. A run already in progress covers the intake."""
    from .orchestrator import Orchestrator
    from .store import LockBusy
    try:
        res = Orchestrator(sc.settings, store=sc.store).run(lock_wait=0, scheduled=True)
    except LockBusy as exc:
        raise StepSkipped("a run is already in progress; it picks up the new items") from exc
    return {"posture": res.snapshot.posture_score, "today": res.snapshot.open_by_horizon.get("today")}


def step_audit(sc: StepContext) -> dict[str, Any]:
    """Record the event in the audit log only (evidence that something happened, no side effect)."""
    sc.store.audit(f"automation:{sc.workflow}", str(sc.params.get("event") or sc.event.type),
                   {"org": sc.event.org, "key": sc.event.key, "data": sc.event.data})
    return {}


STEPS: dict[str, Callable[[StepContext], dict[str, Any]]] = {
    "notify": step_notify, "webhook": step_webhook, "ticket": step_ticket, "alert_decision": step_alert_decision,
    "brief": step_brief, "escalate": step_escalate, "ingestion_alerts": step_ingestion_alerts,
    "reports": step_reports, "run_pipeline": step_run_pipeline, "audit": step_audit,
}
STEP_HELP = {k: (v.__doc__ or "").strip().split("\n")[0] for k, v in STEPS.items()}


# ---------------------------------------------------------------------------------------------------- events
def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def decision_data(d: dict[str, Any]) -> dict[str, Any]:
    return {"decision_id": d["decision_id"], "title": d.get("title", ""), "type": d.get("type"),
            "urgency": d.get("urgency"), "deadline_hours": d.get("deadline_hours"), "due_at": d.get("due_at"),
            "hours_left": d.get("hours_left"), "deciders": " / ".join(d.get("deciders") or []),
            "regulatory": bool(d.get("regulatory")), "score": d.get("score"), "status": d.get("status", "pending"),
            "action_id": d.get("action_id"), "has_action": bool(d.get("action_id")), "source": d.get("source"),
            "if_no_decision": d.get("if_no_decision", "")}


def run_events(prev: Any, cur: Any, store: Any, started: datetime) -> list[Event]:
    """Events a stored run produces, by comparing it with the previous stored run of the organisation.
    With no previous run only run.completed and decisions raised by this run are emitted (no flood on day one)."""
    from .ingestion import ALERT_STATES
    from .models import Horizon, Status, safe_title
    org, at = cur.org_name, _aware(cur.generated_at)
    started = _aware(started)
    snap = cur.snapshot
    pending = [d for d in cur.decisions if d.get("status", "pending") == "pending"]
    ev = [Event("run.completed", org, at.isoformat(), {
        "posture": snap.posture_score, "posture_delta": round(snap.posture_score - prev.snapshot.posture_score, 1) if prev else 0.0,
        "today": snap.open_by_horizon.get("today", 0), "week": snap.open_by_horizon.get("week", 0),
        "attack_paths": len(cur.correlations), "decisions_pending": len(pending),
        "provisional": bool(snap.posture_provisional)}, at)]
    raised = {k: v["first_raised"] for k, v in store.decision_state(org).items()} if store else {}
    for d in pending:
        first = raised.get(d["decision_id"])
        if first is not None and _aware(first) >= started:
            ev.append(Event("decision.raised", org, d["decision_id"], decision_data(d), at))
        if (d.get("hours_left") or 0) <= 0:
            ev.append(Event("decision.overdue", org, d["decision_id"], decision_data(d), at))
    if prev is None:
        return ev
    now_ids = {d["decision_id"] for d in cur.decisions}
    for d in prev.decisions:
        if d["decision_id"] not in now_ids:
            t = store.ticket_for(org, d["action_id"]) if store and d.get("action_id") else None
            ev.append(Event("decision.cleared", org, f"{d['decision_id']}@{at.isoformat()}",
                            {**decision_data(d), "ticket": (t or {}).get("ref"), "has_ticket": bool(t)}, at))
    old_paths = {c.correlation_id for c in prev.correlations}
    for c in cur.correlations:
        if c.correlation_id not in old_paths:
            ev.append(Event("attack_path.new", org, c.correlation_id, {
                "correlation_id": c.correlation_id, "rule_id": c.rule_id, "title": c.title, "entity": c.entity,
                "score": c.score, "severity": c.severity.value, "findings": len(c.finding_ids),
                "recommended_action": c.recommended_action}, at))
    old_today = {f.finding_id for f in prev.findings if f.horizon == Horizon.TODAY}
    for f in cur.findings:
        if f.horizon == Horizon.TODAY and f.status in (Status.OPEN, Status.IN_PROGRESS) and f.finding_id not in old_today:
            ev.append(Event("finding.new_today", org, f"{f.finding_id}@{at.date().isoformat()}", {
                "finding_id": f.finding_id, "title": safe_title(f), "domain": f.domain.value, "severity": f.severity.value,
                "score": f.score, "owner_team": f.owner_team or "", "kev": bool(f.kev)}, at))
    for t in (cur.data_quality.get("ingestion") or {}).get("transitions") or []:
        if t.get("to") in ALERT_STATES:
            ev.append(Event("source.alerting", org, f"{t['source']}:{t['to']}@{at.isoformat()}",
                            {"source": t["source"], "state": t["to"], "previous": t.get("from"), "detail": t.get("detail", "")}, at))
        elif t.get("from") in ALERT_STATES:
            ev.append(Event("source.recovered", org, f"{t['source']}@{at.isoformat()}",
                            {"source": t["source"], "state": t["to"], "previous": t.get("from")}, at))
    return ev


def calendar_events(org: str, local_now: datetime, brief_hour: int = 7) -> list[Event]:
    """Calendar triggers for one organisation. Keys are per local date, so they fire once whatever the tick."""
    day = local_now.date()
    at = datetime.now(timezone.utc)
    out = []
    if local_now.hour >= int(brief_hour):
        out.append(Event("schedule.daily", org, day.isoformat(), {"date": day.isoformat()}, at))
    if day.weekday() == 0:
        out.append(Event("schedule.weekly", org, day.isoformat(), {"period": "weekly", "period_title": "Weekly"}, at))
    if day.day == 1:
        out.append(Event("schedule.monthly", org, day.isoformat(), {"period": "monthly", "period_title": "Monthly"}, at))
        if day.month in (1, 4, 7, 10):
            out.append(Event("schedule.quarterly", org, day.isoformat(),
                             {"period": "quarterly", "period_title": "Quarterly board"}, at))
    return out


def _job_id(*parts: Any) -> str:
    return "JOB-" + hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:16]


def enqueue_event(store: Any, event: Event) -> bool:
    """Queue an event from a process that has no workflow configuration at hand (decision recording, webhook
    intake). The automation worker expands it into workflow jobs. Idempotent per event key."""
    return store.enqueue_job(_job_id(DISPATCH, event.key), event.org, DISPATCH, 0, "dispatch", event.to_dict(), {})


def resolve_org_name(settings: Any) -> Any:
    """Demo mode: the dataset names the organisation (as the orchestrator does), so queued jobs find their config."""
    if getattr(settings, "mode", None) == "demo" and getattr(settings, "demo_dataset", None):
        try:
            data = json.loads(settings.demo_dataset.read_text(encoding="utf-8"))
            settings.org_name = data.get("org_name", settings.org_name)
            settings.vertical = data.get("vertical", settings.vertical)
        except (OSError, ValueError):
            pass
    return settings


def is_enabled(settings: Any) -> bool:
    return ((getattr(settings, "raw", None) or {}).get("automation") or {}).get("enabled", True) is not False


# ---------------------------------------------------------------------------------------------------- engine
class AutomationEngine:
    """Turns events into queued workflow steps and runs due steps. One engine per process; any number of processes
    may enqueue, one drains at a time (lease lock `automation:drain`)."""

    def __init__(self, store: Any, tenants: Any, clock: Callable[[], datetime] | None = None, resolve: bool = True):
        self.store = store
        items = tenants.values() if isinstance(tenants, dict) else (tenants if isinstance(tenants, (list, tuple)) else [tenants])
        self._tenants = [resolve_org_name(t) if resolve else t for t in items]
        self._clock = clock

    @property
    def tenants(self) -> dict[str, Any]:
        return {t.org_name: t for t in self._tenants}

    def now(self) -> datetime:
        return self._clock() if self._clock else datetime.now(timezone.utc)

    def _cfg(self, settings: Any) -> dict[str, Any]:
        return (getattr(settings, "raw", None) or {}).get("automation") or {}

    # ---- enqueue
    def emit(self, event: Event) -> list[str]:
        """Queue the first step of every enabled workflow the event matches. Returns the new job ids."""
        s = self.tenants.get(event.org)
        if s is None or not is_enabled(s):
            return []
        new = []
        for wf in workflows_for(s):
            if not wf.matches(event) or not wf.steps:
                continue
            jid = _job_id(wf.name, 0, event.key)
            if self.store.enqueue_job(jid, event.org, wf.name, 0, wf.steps[0]["do"], event.to_dict(),
                                      {"with": wf.steps[0].get("with") or {}, "outputs": {}}, self.now()):
                new.append(jid)
        return new

    def emit_all(self, events: list[Event]) -> list[str]:
        return [j for e in events for j in self.emit(e)]

    def after_run(self, prev: Any, cur: Any, started: datetime) -> list[Event]:
        events = run_events(prev, cur, self.store, started)
        self.emit_all(events)
        return events

    def calendar(self, settings: Any, local_now: datetime | None = None) -> list[Event]:
        events = calendar_events(settings.org_name, local_now or datetime.now(),
                                 int((getattr(settings, "chatops", None) or {}).get("daily_brief_hour", 7)))
        self.emit_all(events)
        return events

    # ---- run
    def drain(self, limit: int = 200) -> list[dict[str, Any]]:
        """Run every due job once (queued, retry due, or stuck). Returns one summary per job handled."""
        from .store import LockBusy
        try:
            with self.store.lease("automation:drain", ttl_seconds=900, wait_seconds=0):
                out = []
                for _ in range(10):                     # jobs queued by jobs (next steps, dispatch) run in the same drain
                    batch = [j for j in self.store.due_jobs(self.now(), limit) if self.store.claim_job(j["job_id"], self.now())]
                    if not batch:
                        break
                    out += [self._execute(j) for j in batch]
                return out
        except LockBusy:
            return []

    def _execute(self, job: dict[str, Any]) -> dict[str, Any]:
        event = Event.from_dict(job["event"])
        summary = {"job_id": job["job_id"], "org": job["org"], "workflow": job["workflow"], "step": job["step"],
                   "event": event.type}
        if job["workflow"] == DISPATCH:
            new = self.emit(event)
            self.store.finish_job(job["job_id"], "done", output={"queued": new})
            return {**summary, "status": "done", "queued": len(new)}
        settings = self.tenants.get(job["org"])
        wf = next((w for w in workflows_for(settings) if w.name == job["workflow"]), None) if settings else None
        if wf is None or job["step_index"] >= len(wf.steps):
            self.store.finish_job(job["job_id"], "blocked", error="workflow or organisation no longer configured")
            return {**summary, "status": "blocked"}
        params = job["params"] or {}
        attempt = int(job["attempts"]) + 1             # claim_job counted this attempt
        fn = STEPS.get(job["step"])
        sc = StepContext(self, settings, event, params.get("with") or {}, params.get("outputs") or {}, wf.name)
        status, output, error = "done", None, None
        try:
            if fn is None:
                raise StepBlocked(f"unknown step '{job['step']}'")
            output = fn(sc) or {}
        except StepSkipped as exc:
            status, error = "skipped", str(exc)
        except StepBlocked as exc:
            status, error = "blocked", str(exc)
        except StepFailed as exc:
            status, error = "dead", str(exc)
        except Exception as exc:                        # transient: retry with back-off, then the dead letter
            error = f"{type(exc).__name__}: {redact(exc)}"
            status = "dead" if attempt >= int(self._cfg(settings).get("max_attempts", 5)) else "retry"
        if status == "retry":
            base = float(self._cfg(settings).get("retry_base_seconds", 60))
            delay = min(base * 2 ** (attempt - 1), float(self._cfg(settings).get("retry_max_seconds", 3600)))
            self.store.finish_job(job["job_id"], "retry", error=error, next_at=self.now() + timedelta(seconds=delay))
            log.warning("automation %s/%s retry in %ss: %s", wf.name, job["step"], int(delay), error)
            return {**summary, "status": "retry", "error": error, "retry_in_s": int(delay)}
        self.store.finish_job(job["job_id"], status, error=error, output=output)
        self.store.audit(f"automation:{wf.name}", f"step_{status}",
                         {"org": job["org"], "job_id": job["job_id"], "step": job["step"], "event": event.type,
                          "key": event.key, **({"error": error} if error else {})})
        if status == "dead" and event.type != "workflow.dead_letter":
            self.emit(Event("workflow.dead_letter", job["org"], job["job_id"], {
                "job_id": job["job_id"], "workflow": wf.name, "step": job["step"], "attempts": attempt,
                "error": error, "trigger": event.type}, self.now()))
        if status == "done" and job["step_index"] + 1 < len(wf.steps):     # a skipped or failed step ends the run
            nxt = job["step_index"] + 1
            outputs = {**(params.get("outputs") or {}), **{k: v for k, v in (output or {}).items() if k != "sent"}}
            self.store.enqueue_job(_job_id(wf.name, nxt, event.key), job["org"], wf.name, nxt, wf.steps[nxt]["do"],
                                   event.to_dict(), {"with": wf.steps[nxt].get("with") or {}, "outputs": outputs}, self.now())
        return {**summary, "status": status, "attempt": attempt, **({"error": error} if error else {})}
