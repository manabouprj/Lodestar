"""LODESTAR command line.

  python -m lodestar demo                 # one command: generate data for 8 industries, run, reports, dashboard
  python -m lodestar demo-data [--vertical banking]
  python -m lodestar run [--config cfg.yaml] [--phase N] [--org key] [--force]   # every tenant unless --org
  python -m lodestar backup [--out file.db]
  python -m lodestar report --period weekly|monthly|quarterly|all [--org slug]
  python -m lodestar export-dashboard --out dist/dashboard.html
  python -m lodestar serve [--host 0.0.0.0 --port 8080]
  python -m lodestar schedule [--tick-minutes 15]    # long-running: runs, workflow automation queue, reports
  python -m lodestar automation [list|status|drain|retry JOB]   # workflows, queue, run the queue now, retry
  python -m lodestar chat ["what needs attention now"]   # talk to the prioritisation agent (same engine as Slack/Teams)
  python -m lodestar notify [--channel slack|teams|stdout]  # push the focus brief
  python -m lodestar init                 # generate a live config: org, industry, SIEM-first connectors, .env secrets
  python -m lodestar doctor [--online]    # readiness report with the fix for every problem
  python -m lodestar validate             # config, secrets and phase-readiness checks
  python -m lodestar test-connector edr      # integrate one product at a time: run it alone and inspect the result
  python -m lodestar kpis                 # KRI provenance: connector / measured by LODESTAR / manual / not measured
  python -m lodestar agents               # print the agent catalogue
  python -m lodestar db-migrate           # PostgreSQL: migrate as the administrator, grant the app login DML only
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .config import ROOT, ConfigError, load_settings
from .objstore import is_url
from .redact import redact


def _settings(args, **over):
    o = dict(over)
    if getattr(args, "phase", None) is not None:
        o["deployment_phase"] = args.phase
    if getattr(args, "dataset", None):
        o["mode"] = "demo"
        o["demo"] = {"dataset": args.dataset}
    return load_settings(getattr(args, "config", None), overrides=o)


def cmd_demo_data(args) -> int:
    from .demo.generator import ORGS, generate
    as_of = datetime.fromisoformat(args.as_of).replace(tzinfo=timezone.utc) if args.as_of else None
    targets = list(ORGS) if args.vertical == "all" else [args.vertical]
    for v in targets:
        p = generate(v, ROOT / "data" / "demo", as_of)
        print(f"  generated {p.relative_to(ROOT)}")
    return 0


def _tenants(args, **over):
    """Organisations to act on: config/tenants/*.yaml (multi-tenant) or the single config; --org filters."""
    from .config import load_tenants
    o = dict(over)
    if getattr(args, "phase", None) is not None:
        o["deployment_phase"] = args.phase
    if getattr(args, "dataset", None):
        return [_settings(args, **over)]
    ts = load_tenants(getattr(args, "config", None), overrides=o)
    want = getattr(args, "org", None)
    if want:
        ts = [t for t in ts if t.org_key == want]
        if not ts:
            raise SystemExit(f"Unknown org '{want}'")
    return ts


def cmd_run(args) -> int:
    from .orchestrator import Orchestrator
    from .store import LockBusy
    rc = 0
    for s in _tenants(args):
        try:
            res = Orchestrator(s).run(force=getattr(args, "force", False))
        except LockBusy:
            print(f"{s.org_name}: another run is in progress - skipped", file=sys.stderr)
            rc = 3
            continue
        snap = res.snapshot
        print(f"{res.org_name} [{res.vertical}] phase {s.deployment_phase}: posture {snap.posture_score}/100"
              f"{' (provisional)' if snap.posture_provisional else ''} | today {snap.open_by_horizon['today']} | "
              f"week {snap.open_by_horizon['week']} | attack paths {len(res.correlations)} | signals {len(res.findings)} | "
              f"KRIs measured {snap.kri_coverage_pct}%")
        srcs = res.data_quality.get("sources") or {}
        bad = {k: v for k, v in srcs.items() if v.get("status") == "failed"}
        if bad:
            rc = rc or 1
            for k, v in bad.items():
                print(f"  source FAILED {k}: {v.get('error', '')[:200]}  (its findings were carried forward, not closed)")
        skipped = [k for k, v in srcs.items() if v.get("status") == "skipped"]
        if skipped:
            print(f"  {len(skipped)} source(s) not due yet (interval_minutes): {', '.join(skipped[:8])} - use --force to fetch now")
        for k, v in sorted(((res.data_quality.get("ingestion") or {}).get("sources") or {}).items()):
            if v.get("state") in ("failing", "stale", "volume_drop", "volume_spike", "degraded"):
                print(f"  ingestion {v['state'].upper()} {k}: {v.get('detail', '')[:160]}")
    return rc


def cmd_report(args) -> int:
    from .reporting import write_reports
    from .store import open_store
    from .web import slug
    s = _settings(args)
    store = open_store(s)
    orgs = [o for o in store.list_orgs() if not args.org or slug(o) == args.org]
    if not orgs:
        print("No results in store. Run `python -m lodestar run` first.", file=sys.stderr)
        return 1
    periods = ("weekly", "monthly", "quarterly") if args.period == "all" else (args.period,)
    for org in orgs:
        for p in write_reports(store.latest_result(org), s.reports_dir, periods, llm_cfg=s.llm,
                               publish_url=s.reports_publish_url):
            print(f"  wrote {p.relative_to(ROOT) if p.is_relative_to(ROOT) else p}")
    return 0


def cmd_export(args) -> int:
    from .dashboard import build_payload
    from .store import open_store
    from .web import render_dashboard
    s = _settings(args)
    store = open_store(s)
    payloads = [build_payload(store.latest_result(o)) for o in store.list_orgs()]
    payloads.sort(key=lambda p: (p["vertical_id"] != "banking", p["org"]))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_dashboard(payloads, demo=s.mode == "demo", api=False, full_document=not args.fragment),
                   encoding="utf-8")
    print(f"  dashboard -> {out} ({out.stat().st_size // 1024} KB, {len(payloads)} organisation(s))")
    return 0


def cmd_demo(args) -> int:
    from .demo.generator import ORGS, generate
    from .orchestrator import Orchestrator
    from .reporting import write_reports
    from .store import open_store
    base = load_settings(getattr(args, "config", None), overrides={"mode": "demo"})
    store = open_store(base)
    as_of = datetime.fromisoformat(args.as_of).replace(tzinfo=timezone.utc) if args.as_of else None
    print("LODESTAR demo - generating fictional organisations for 8 industries")
    for v in ORGS:
        path = generate(v, ROOT / "data" / "demo", as_of)
        s = load_settings(getattr(args, "config", None), overrides={"mode": "demo", "demo": {"dataset": str(path)}})
        res = Orchestrator(s, store=store).run()
        write_reports(res, s.reports_dir, llm_cfg=s.llm)
        print(f"  {res.org_name:32s} {res.vertical:16s} posture {res.snapshot.posture_score:5.1f} | "
              f"signals {len(res.findings):5d} -> today {res.snapshot.open_by_horizon['today']:3d} | "
              f"attack paths {len(res.correlations):2d}")
    if not args.out:
        dist = ROOT / "dist"
        try:
            dist.mkdir(exist_ok=True)
            if not os.access(dist, os.W_OK):
                raise PermissionError(dist)
        except OSError:                     # the container's read-only image: write next to the reports instead
            dist = Path(base.reports_dir)
        args.out = str(dist / "lodestar-dashboard.html")
    args.fragment = False
    cmd_export(argparse.Namespace(config=getattr(args, "config", None), out=args.out, fragment=False,
                                  phase=None, dataset=None))
    print(f"  reports -> {base.reports_dir}")
    print("Next: python -m lodestar serve   then open http://127.0.0.1:8080")
    return 0


def cmd_serve(args) -> int:
    import uvicorn
    if args.config:
        os.environ["LODESTAR_CONFIG"] = args.config
    # Behind a cloud load balancer (Azure Container Apps ingress, AWS ALB) the client address and scheme come
    # from X-Forwarded-*; trust them only from the proxy. keep-alive outlives the balancer's 60 s idle timeout
    # so it never reuses a connection the app already closed (intermittent 502s).
    trusted = args.forwarded_allow_ips or os.environ.get("LODESTAR_TRUSTED_PROXIES") or "127.0.0.1"
    uvicorn.run("lodestar.api.app:app", host=args.host, port=args.port, log_level="info",
                proxy_headers=True, forwarded_allow_ips=trusted,
                timeout_keep_alive=int(os.environ.get("LODESTAR_KEEPALIVE_SECONDS", "75")))
    return 0


def cmd_schedule(args) -> int:
    """Long-running scheduler and automation worker for every organisation.

    Every tick (default 15 min) the pipeline runs and each ingestion source is fetched only when its own cadence is
    due (interval_minutes, or the domain default - docs/INGESTION_OPERATIONS.md). Each stored run is handed to
    workflow automation (lodestar/automation.py, docs/AUTOMATION.md), which queues the workflows its changes match:
    ingestion alerts, urgent-decision alerts, escalations, overdue notices, cleared-risk notices. The calendar adds
    the daily brief (chatops.daily_brief_hour) and weekly / monthly / quarterly reports (local time). Between ticks
    the queue is drained every --poll-seconds: verdicts from the dashboard / Slack / Teams, early runs after urgent
    webhook pushes, and retries with back-off. Nightly: prune + backup. --once = one tick and one drain (cron)."""
    import time

    from .automation import AutomationEngine, Event, is_enabled
    from .orchestrator import Orchestrator
    from .store import LockBusy, open_store
    tenants = _tenants(args)
    base = tenants[0]
    store = open_store(base)
    engine = AutomationEngine(store, tenants)
    last_maint = None
    tick = args.interval_hours * 60 if args.interval_hours else args.tick_minutes
    tick = max(5.0, float(tick))
    poll = max(5.0, float(args.poll_seconds))

    def drain() -> None:
        for r in engine.drain():
            extra = f" ({r['error'][:160]})" if r.get("error") else ""
            print(f"  automation {r['org']}: {r['workflow']}/{r['step']} on {r['event']} -> {r['status']}{extra}", flush=True)

    print(f"LODESTAR scheduler: tick every {tick:g} min, automation queue every {poll:g} s, {len(tenants)} "
          f"organisation(s); sources follow their own cadence", flush=True)
    while True:
        loop_started = time.monotonic()
        for s in tenants:
            try:
                res = Orchestrator(s, store=store).run(lock_wait=0, scheduled=True)     # queues the run's events
                ing = res.data_quality.get("ingestion") or {}
                for t in ing.get("transitions") or []:
                    print(f"  ingestion {t['source']}: {t['from']} -> {t['to']} {t['detail']}", flush=True)
                fetched = sum(1 for v in (res.data_quality.get("sources") or {}).values() if v.get("status") != "skipped")
                print(f"[{datetime.now().isoformat(timespec='seconds')}] {s.org_key}: run ok, posture "
                      f"{res.snapshot.posture_score} today {res.snapshot.open_by_horizon['today']}, sources fetched "
                      f"{fetched}/{len(res.data_quality.get('sources') or {})}, ingestion {ing.get('states', {})}", flush=True)
            except LockBusy:
                print(f"[{datetime.now().isoformat(timespec='seconds')}] {s.org_key}: run in progress elsewhere - skipped",
                      flush=True)
            except Exception as exc:  # keep the scheduler alive; failures are visible in logs, audit and /metrics
                print(f"[{datetime.now().isoformat(timespec='seconds')}] {s.org_key}: run FAILED: {redact(exc)}", file=sys.stderr, flush=True)
                if is_enabled(s):
                    now = datetime.now(timezone.utc)
                    engine.emit(Event("run.failed", s.org_name, now.strftime("%Y-%m-%dT%H"),
                                      {"error": f"{type(exc).__name__}: {redact(exc)}"[:400]}, now))
            if is_enabled(s):
                engine.calendar(s)                       # daily brief, weekly / monthly / quarterly reports
        drain()
        if last_maint != datetime.now().date():
            try:
                ops = base.raw.get("ops") or {}
                pruned = store.prune(**{k: v for k, v in (ops.get("retention") or {}).items()})
                print(f"  maintenance: pruned {pruned}", flush=True)
                if ops.get("backup_dir") and not store.pg:      # PostgreSQL: the database service backs up
                    dest = base.path(ops["backup_dir"]) / f"lodestar-{datetime.now():%Y%m%d}.db"
                    store.backup(dest)
                    _rotate_backups(dest.parent, int(ops.get("backup_keep", 14)))
                    print(f"  maintenance: backup {dest}", flush=True)
            except Exception as exc:
                print(f"  maintenance FAILED: {redact(exc)}", file=sys.stderr, flush=True)
            last_maint = datetime.now().date()
        if args.once:
            return 0
        deadline = loop_started + tick * 60                  # tick-aligned, not tick + run time
        while (left := deadline - time.monotonic()) > 0:
            time.sleep(max(1.0, min(poll, left)))
            try:
                drain()
            except Exception as exc:
                print(f"  automation FAILED: {redact(exc)}", file=sys.stderr, flush=True)


def _rotate_backups(folder: Path, keep: int) -> None:
    files = sorted(folder.glob("lodestar-*.db"))
    for f in files[:-keep] if keep > 0 else []:
        f.unlink(missing_ok=True)


def cmd_backup(args) -> int:
    """Consistent online backup of the store (safe while the API and scheduler run)."""
    from .store import open_store
    s = _settings(args)
    dest = Path(args.out) if args.out else s.path("data/backups") / f"lodestar-{datetime.now():%Y%m%d-%H%M%S}.db"
    store = open_store(s)
    if store.pg:
        print("PostgreSQL store: use the database service's backups (Azure Database for PostgreSQL / Amazon RDS "
              "automated backups and point-in-time restore) or pg_dump.", file=sys.stderr)
        return 2
    out = store.backup(dest)
    print(f"backup written: {out} ({out.stat().st_size // 1024} KB). Restore: stop LODESTAR, copy it over "
          f"{s.sqlite_path}, start LODESTAR.")
    return 0


def _latest(s, org_slug=None):
    from .decisions import overlay
    from .store import open_store
    from .web import slug
    store = open_store(s)
    orgs = [o for o in store.list_orgs() if not org_slug or slug(o) == org_slug]
    if not orgs:
        raise SystemExit("No results in store. Run `python -m lodestar run` (or `demo`) first.")
    return store, overlay(store, store.latest_result(orgs[0]))


def cmd_chat(args) -> int:
    """Talk to the prioritisation agent from the terminal - same engine as Slack/Teams."""
    from .chatops import ChatEngine
    from .decisions import record
    s = _settings(args)
    store, res = _latest(s, args.org)
    eng = ChatEngine(res, (s.chatops or {}).get("dashboard_url"))
    rec = (lambda d, c, r: record(store, res, d, c, r, channel="cli", itsm_cfg=s.itsm))

    def show(text):
        rep = eng.handle(text, args.role, rec)
        print("\n" + rep.plain() + "\n")
    if args.text:
        show(" ".join(args.text))
        return 0
    print(f"LODESTAR chat - {res.org_name} (role: {args.role}). Type 'help', or 'quit'.")
    while True:
        try:
            line = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        if line.lower() in ("quit", "exit"):
            return 0
        show(line)


def cmd_notify(args) -> int:
    from .chatops import notifier
    s = _settings(args)
    _, res = _latest(s, args.org)
    cfg = s.chatops or {}
    if args.channel == "stdout" or not notifier.channels(cfg):
        from .chatops import ChatEngine
        print(ChatEngine(res, cfg.get("dashboard_url")).brief().plain())
        if args.channel != "stdout":
            print("\n(no chat channel enabled in config - printed instead)")
        return 0
    for r in notifier.daily_brief(res, cfg, None if args.channel == "all" else args.channel):
        print(" ", r)
    return 0


def cmd_automation(args) -> int:
    """Workflow automation: what is configured, what is queued, run the queue now, retry a dead job."""
    from .automation import EVENTS, STEP_HELP, AutomationEngine, resolve_org_name, workflows_for
    from .store import open_store
    tenants = [resolve_org_name(t) for t in _tenants(args)]
    store = open_store(tenants[0])
    if args.action == "list":
        for t in tenants:
            print(f"{t.org_name}:")
            for w in workflows_for(t):
                when = f" when {w.when}" if w.when else ""
                print(f"  {w.name:28s} on {', '.join(w.on)}{when} -> {' > '.join(s['do'] for s in w.steps)}"
                      f"{'' if w.builtin else '  (configured)'}")
        print("\nevents:")
        for k, v in EVENTS.items():
            print(f"  {k:22s} {v}")
        print("steps:")
        for k, v in STEP_HELP.items():
            print(f"  {k:18s} {v}")
        return 0
    if args.action == "status":
        names = [t.org_name for t in tenants]
        print("queue:", store.job_counts(names) or "empty")
        for j in store.list_jobs(names, args.status, args.limit):
            err = f"  {j['last_error'][:120]}" if j.get("last_error") else ""
            print(f"  {j['updated'][:19]}  {j['status']:8s} {j['job_id']}  {j['org']}: {j['workflow']}/{j['step']} "
                  f"on {j['event'].get('type')} (attempt {j['attempts']}){err}")
        return 0
    if args.action == "drain":
        out = AutomationEngine(store, tenants).drain()
        for r in out:
            print(f"  {r['org']}: {r['workflow']}/{r['step']} on {r['event']} -> {r['status']}"
                  f"{'  ' + r['error'][:160] if r.get('error') else ''}")
        print(f"{len(out)} job(s) handled")
        return 0
    if args.action == "retry":
        if not args.job_id:
            print("usage: lodestar automation retry JOB-...", file=sys.stderr)
            return 2
        ok = store.requeue_job(args.job_id)
        if ok:
            store.audit("cli", "automation_retry", {"job_id": args.job_id})
        print("queued again - runs at the next drain" if ok else "not found, or not dead / blocked")
        return 0 if ok else 1
    return 2


def cmd_validate(args) -> int:
    from .agents.connectors.adapters import REGISTRY
    from .agents.connectors.domains import SPECS
    from .ingestion import DEFAULT_EXPECT
    from .verticals import list_verticals, load_vertical
    ok = True
    try:
        s = _settings(args)
    except ConfigError as exc:
        print(f"[FAIL] config: {exc}")
        return 2
    print(f"[ OK ] config loaded: org='{s.org_name}' vertical={s.vertical} mode={s.mode} phase={s.deployment_phase}")
    for v in list_verticals():
        load_vertical(v)
    print(f"[ OK ] {len(list_verticals())} vertical profiles valid: {', '.join(list_verticals())}")
    vert = load_vertical(s.vertical)
    for d, cc in sorted(s.connectors.items(), key=lambda x: (SPECS[x[0]].phase, x[0].value)):
        sp = SPECS[d]
        if sp.phase > s.deployment_phase or not cc.enabled:
            status = "SKIP" if not cc.enabled else "LATER"
            print(f"[{status:>4}] phase {sp.phase} {sp.agent_name:24s} {cc.adapter}")
            continue
        problems = []
        srcs = cc.sources or [{"adapter": cc.adapter, "product": cc.product, "settings": cc.settings, "expect": cc.expect}]
        for src in srcs:
            tag = f"{src['product'] or src['adapter']}: " if len(srcs) > 1 else ""
            if src["adapter"] not in REGISTRY:
                problems.append(f"{tag}unknown adapter '{src['adapter']}'")
            bad_expect = sorted(set(src.get("expect") or {}) - set(DEFAULT_EXPECT))
            if bad_expect:
                problems.append(f"{tag}unknown expect key(s) {bad_expect} - see docs/INGESTION_OPERATIONS.md")
            if s.mode == "live":
                st = src["settings"]
                missing = [k for k, v in st.items() if v in ("", None) and k != "coverage_pct"]
                if missing:
                    problems.append(f"{tag}missing settings/env: {missing}")
                if src["adapter"] in ("file_drop", "csaf", "taxii", "mailbox") and st.get("path") and \
                        (st.get("mode", "path") == "path") and not is_url(st["path"]) and not s.path(st["path"]).exists():
                    problems.append(f"{tag}folder missing: {st['path']}")
        ok &= not problems
        label = "+".join(x["adapter"] for x in srcs)
        print(f"[{'FAIL' if problems else ' OK '}] phase {sp.phase} {sp.agent_name:24s} {label[:26]:26s} {'; '.join(problems)}")
    missing_mand = [m for m in vert.mandatory_domains if not (s.connectors.get(m) and s.connectors[m].enabled)]
    if missing_mand:
        print(f"[WARN] mandatory controls for {vert.name} not enabled: {missing_mand}")
    from . import automation
    auto_problems = automation.validate(s)
    for p in auto_problems:
        print(f"[FAIL] automation: {p}")
    ok &= not auto_problems
    if not auto_problems:
        print(f"[ OK ] automation: {len(automation.workflows_for(s))} workflow(s) active")
    if s.mode == "live":
        if not os.environ.get("LODESTAR_API_KEYS"):
            ok = False
            print("[FAIL] LODESTAR_API_KEYS not set - live mode requires authenticated API")
        if not os.environ.get("LODESTAR_WEBHOOK_SECRET") and any(
                c.adapter == "webhook" and c.enabled and SPECS[d].phase <= s.deployment_phase for d, c in s.connectors.items()):
            ok = False
            print("[FAIL] LODESTAR_WEBHOOK_SECRET not set but webhook adapters are configured")
    print("RESULT:", "ready" if ok else "fix the FAIL items above")
    return 0 if ok else 1


def cmd_test_connector(args) -> int:
    """Run ONE connector agent (plus asset context and data quality) and print what it collected.
    Nothing is stored. Use it while integrating a product: credentials, field maps, asset matching."""
    from .agents.base import AgentContext, PipelineState
    from .agents.connectors import build_connector_agents
    from .agents.core import AssetContextAgent, DataQualityAgent
    from .models import Domain
    from .orchestrator import load_dataset
    from .verticals import load_vertical
    try:
        domain = Domain(args.domain)
    except ValueError:
        print(f"Unknown domain '{args.domain}'. Choose from: {', '.join(d.value for d in Domain)}", file=sys.stderr)
        return 2
    s = _settings(args, deployment_phase=4)
    agents = [a for a in build_connector_agents(s, 4) if a.spec.domain == domain]
    if not agents:
        print(f"Connector '{domain.value}' is not enabled in {s.raw.get('_path', 'config')}. Add it under connectors:.", file=sys.stderr)
        return 2
    dataset = load_dataset(s.demo_dataset) if s.mode == "demo" else None
    from .store import open_store
    ctx = AgentContext(settings=s, vertical=load_vertical(dataset.get("vertical") if dataset else s.vertical),
                       now=datetime.now(timezone.utc), dataset=dataset, store=open_store(s), dry_run=True, force=True)
    st = PipelineState()
    for agent in (AssetContextAgent(), agents[0], DataQualityAgent()):
        st = agent(ctx, st)
    failed = [e for e in ctx.audit if e["event"] in ("failed", "source_failed")]
    dq = st.data_quality.get("connectors", {}).get(domain.value, {})
    print(f"Connector : {agents[0].name} ({domain.value}) via {dq.get('adapter', ', '.join(a.name for a in agents[0].adapters))}  [mode={s.mode}]")
    if failed:
        print(f"RESULT    : FAILED - {failed[0].get('error')}")
        return 1
    if domain.value in (st.data_quality.get("not_integrated") or []):
        print("RESULT    : no data returned (check the adapter settings, drop folder or webhook sender)")
        return 1
    h = next((c for c in st.controls if c.domain == domain), None)
    found = [f for f in st.findings if f.domain == domain]
    unmatched = sorted({f.asset_id for f in found if f.asset_id and f.asset_id not in st.assets})
    print(f"Findings  : {len(found)} collected; by severity " +
          ", ".join(f"{k}={sum(1 for f in found if f.severity.value == k)}" for k in ("critical", "high", "medium", "low", "info")))
    if h:
        print(f"Health    : product='{h.product}' coverage={h.coverage_pct}% freshness={h.data_freshness_hours}h issues={h.health_issues or 'none'}")
        if h.kpis:
            print("KPIs      : " + ", ".join(f"{k}={v}" for k, v in list(h.kpis.items())[:10]))
    matched = sum(1 for f in found if f.asset_id in st.assets)
    no_asset = sum(1 for f in found if not f.asset_id)
    print(f"Assets    : {matched} matched to CMDB, {len(found) - matched - no_asset} unmatched, {no_asset} user/advisory-level"
          + (f" (unmatched e.g. {', '.join(unmatched[:5])} - add them or their aliases to the CMDB export)" if unmatched else ""))
    if domain == Domain.THREAT_INTEL:
        print("Note      : relevance filtering (our CVEs / products / IOC sightings / sector) runs in the full pipeline (`lodestar run`)")
    for w in (dq.get("warnings") or [])[:5] + (dq.get("source_failures") or [])[:5]:
        print(f"Warning   : {w}")
    for f in found[: args.show]:
        print(f"  - [{f.severity.value:8s}] {f.title[:90]}  asset={f.asset_id or '-'} user={f.user_id or '-'}")
    if not found:
        print("RESULT    : CONNECTED, NO FINDINGS YET - check the drop folder / webhook sender / lookback window")
        return 0
    print("RESULT    : OK")
    return 0


def cmd_check_ingestion(args) -> int:
    """Ingestion sanity test: fetch every enabled source now, grade it PASS / WARN / FAIL. Nothing is stored.
    Exit code 1 when any source FAILs (use it in CI / after credential rotation / after a vendor upgrade)."""
    import json as _json

    from .ingestion import sanity_check
    from .models import Domain
    if args.domain and args.domain not in {d.value for d in Domain}:
        print(f"Unknown domain '{args.domain}'. Choose from: {', '.join(d.value for d in Domain)}", file=sys.stderr)
        return 2
    s = _settings(args)
    rep = sanity_check(s, args.domain, full=args.full)
    if args.json:
        print(_json.dumps(rep, indent=2, default=str))
        return 1 if rep["result"] == "fail" else 0
    if not rep["sources"]:
        print("No enabled connector" + (f" for '{args.domain}'" if args.domain else "") + " - add one under connectors:.")
        return 2
    print(f"Ingestion sanity test - {rep['org']} [mode={rep['mode']}]{' (full lookback window)' if args.full else ''}")
    for key, r in sorted(rep["sources"].items()):
        later = "" if r["phase_enabled"] else "  (later phase - not in scheduled runs yet)"
        print(f"\n[{r['verdict'].upper():4s}] {key:28s} {r['product'] or ''}  {r['items']} item(s), {r['mode']}, "
              f"every {r['cadence_minutes']} min{later}")
        for c in r["checks"]:
            mark = {"pass": " ok ", "warn": "WARN", "fail": "FAIL"}[c["status"]]
            print(f"   {mark}  {c['name']:10s} {c['detail']}")
        if r["monitor_state"]:
            print(f"   info  monitor    continuous state: {r['monitor_state']} (last success {r['last_success'] or 'never'})")
        for smp in r["samples"][: args.show]:
            print(f"         sample     [{smp['severity']}] {smp['title'][:80]}  asset={smp['asset'] or '-'}")
    sm = rep["summary"]
    print(f"\nRESULT: {rep['result'].upper()} - {sm['pass']} pass, {sm['warn']} warn, {sm['fail']} fail")
    return 1 if rep["result"] == "fail" else 0


def cmd_mcp(args) -> int:
    """Serve the LODESTAR MCP server over stdio for a desktop AI client on this host (Claude Desktop, an IDE).
    Over the network use the API's /mcp/ endpoint instead (API key or OIDC bearer)."""
    from .api.auth import Principal
    from .config import load_tenants
    from .mcp_server import Hub, run_stdio
    from .store import open_store
    base = _settings(args)
    tenants = {t.org_key: t for t in load_tenants(getattr(args, "config", None))} or {base.org_key: base}
    p = Principal(actor=f"mcp-stdio:{os.environ.get('USERNAME') or os.environ.get('USER') or 'local'}", role=args.role,
                  orgs={args.org} if args.org else {"*"}, via="stdio")
    store = open_store(base)
    run_stdio(Hub(lambda: store, lambda key: tenants.get(key, base), default_principal=p))
    return 0


def _ask(prompt: str, default: str | None = None, choices: list[str] | None = None) -> str:
    if not sys.stdin.isatty():
        if default is None:
            raise SystemExit(f"{prompt}: required (pass it as an option when not running interactively)")
        return default
    hint = f" [{'/'.join(choices)}]" if choices else ""
    while True:
        v = input(f"{prompt}{hint}{f' ({default})' if default else ''}: ").strip() or (default or "")
        if v and (not choices or v in choices):
            return v


def cmd_init(args) -> int:
    """Generate a working live configuration in minutes (see docs/QUICKSTART.md)."""
    from .agents.connectors.domains import SPECS
    from .onboarding import init
    from .verticals import list_verticals, load_vertical
    org = args.org or _ask("Organisation name")
    vertical = args.vertical or _ask("Industry profile", "banking", list_verticals())
    siem = args.siem or _ask("Which SIEM already receives your security alerts", "sentinel",
                             ["sentinel", "splunk", "qradar", "elastic", "sumologic", "google_secops", "none"])
    v = load_vertical(vertical)
    default_domains = list(dict.fromkeys([*v.mandatory_domains, "threat_intel"]))
    if args.domains:
        domains = [d.strip() for d in args.domains.split(",") if d.strip()]
    else:
        if sys.stdin.isatty():
            print("Control domains: " + ", ".join(d.value for d in SPECS))
        domains = [d.strip() for d in _ask("Domains to integrate first (comma separated)", ",".join(default_domains)).split(",")]
    bad = [d for d in domains if d not in {x.value for x in SPECS}]
    if bad:
        raise SystemExit(f"unknown domain(s): {bad}")
    pd = args.primary_domain or _ask("Primary e-mail / UPN domain (e.g. acme.com)", "")
    out = init(org=org, vertical=vertical, siem=siem, domains=domains, primary_domain=pd or None, tenant=args.tenant,
               out=Path(args.out) if args.out else None)
    print(f"\nLODESTAR initialised for {org} ({v.name}) - org key '{out['org_key']}'")
    for f in out["files"]:
        print(f"  + {f}")
    print("  connector templates: " + ", ".join(f"{d}={k}" for d, k in out["templates"].items()))
    if out["generated"].get("LODESTAR_API_KEYS"):
        print("\n  API keys (also in .env - store them in your password vault):")
        for pair in out["generated"]["LODESTAR_API_KEYS"].split(","):
            role, _, key = pair.partition(":")
            print(f"    {role:8s} {key}")
    if out["mandatory_missing"]:
        print(f"\n  note: {v.name} normally needs {out['mandatory_missing']} too - add them when you can.")
    print("\nNext:\n  1. fill the blank values in .env (" + ", ".join(e for e in out["env_to_fill"] if not e.startswith("LODESTAR_"))[:200]
          + ")\n  2. export your CMDB into config/assets.csv\n  3. lodestar doctor\n  4. lodestar test-connector <domain>   (one at a time)"
          "\n  5. lodestar run   then   lodestar serve")
    return 0


def cmd_doctor(args) -> int:
    from .onboarding import doctor
    rep = doctor(getattr(args, "config", None), online=args.online)
    print(rep.render())
    return 1 if rep.failed else 0


def cmd_kpis(args) -> int:
    """Where every KRI comes from, and how to measure the ones that are missing."""
    from .metrics import KRI_CONNECTOR, KRI_REQUIRES, kri_table
    from .verticals import load_vertical
    s = _settings(args)
    _, res = _latest(s, args.org)
    snap, v = res.snapshot, load_vertical(res.vertical)
    print(f"{res.org_name} [{v.name}] - KRIs measured: {snap.kri_coverage_pct}%"
          + ("  (posture score is PROVISIONAL)" if snap.posture_provisional else ""))
    for k in kri_table(snap.kris, v, snap.kri_sources):
        if k["metric"] == "posture_score":
            continue
        val = "not measured" if k["value"] is None else f"{k['value']:g}{k.get('unit', '') if k.get('unit') != 'count' else ''}"
        print(f"  {k['status']:12s} {k['label'][:44]:44s} {val:>14s}   {k['source']}")
        if k["value"] is None:
            if k["metric"] in KRI_CONNECTOR:
                dom, keys = KRI_CONNECTOR[k["metric"]]
                hint = (f"integrate the '{dom}' connector and report KPI '{keys[0]}' (SIEM health_query column or "
                        f"settings.health.kpis), or")
            elif KRI_REQUIRES.get(k["metric"]):
                hint = f"integrate one of {list(KRI_REQUIRES[k['metric']])}, or"
            else:
                hint = "LODESTAR computes this after ~3 closed items (run history), or"
            print(f"  {'':12s}   -> {hint} add kpis_manual.{k['metric']} {{value, as_of, source}} to the config")
    stale = res.data_quality.get("kpis", {}).get("manual_stale") or []
    if stale:
        print(f"  manual KPIs ignored because they are older than max_age_days: {', '.join(stale)}")
    return 0


def cmd_agents(args) -> int:
    from .catalog import agent_catalog
    for a in agent_catalog():
        print(f"phase {a['phase']}  {a['kind']:9s}  {a['name']:26s} {a['description']}")
    return 0


def cmd_siem_simulate(args) -> int:
    """Size the SIEM intake on synthetic data: what the SIEM keeps, what crosses the network, what the agents read."""
    import json

    from .models import Domain
    from .siem import synthetic as S
    from .siem.pipeline import process
    print(f"{'alerts in window':>17} {'alert row bytes':>16} {'rows from SIEM':>15} {'findings':>9} {'bytes out':>10} "
          f"{'est. tokens':>12} {'reduction':>10}")
    for n in args.alerts:
        alerts = S.sentinel_alerts(n, hosts=max(50, n // 20), users=max(40, n // 25))
        raw = sum(len(json.dumps(a)) for a in alerts)
        rows = S.aggregate_sentinel(alerts, limit=args.max_groups + 1)
        b = process(rows, domain=Domain("edr"), product="Microsoft Sentinel", platform="Microsoft Sentinel",
                    fmt="sentinel_alert_group", settings={"max_groups": args.max_groups})
        st = b.stats
        print(f"{n:>17,} {raw:>16,} {len(rows):>15,} {st['groups_emitted']:>9,} {st['bytes_out']:>10,} "
              f"{st['est_tokens']:>12,} {str(st['reduction_x']) + 'x':>10}")
    print("\nSynthetic data only. Raw log volume never reaches LODESTAR: the SIEM aggregates its alert table and "
          "returns at most max_groups + 1 rows (docs/SIEM_AT_SCALE.md).")
    return 0


def cmd_db_migrate(args) -> int:
    """PostgreSQL: apply the schema as the administrator and give the application login run-time rights only."""
    from .dbsetup import admin_url, app_login, migrate
    from .store import StoreError, redact_url
    admin = ""
    try:
        admin = admin_url()
        user, password = app_login()
        res = migrate(admin, user, password)
    except (ConfigError, StoreError) as exc:
        print(f"db-migrate: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:                    # connection refused, wrong password, no privilege
        print(f"db-migrate failed on {redact_url(admin) if admin else 'the database'}: "
              f"{type(exc).__name__}: {redact(str(exc))[:300]}", file=sys.stderr)
        return 1
    print(f"schema v{res.schema_version} owned by {res.admin_user}; application login {res.app_user} "
          f"{'created' if res.created else 'updated'} with SELECT, INSERT, UPDATE, DELETE only")
    for n in res.notes:
        print(f"  note: {n}")
    return 0


def main(argv=None) -> int:
    from .config import load_secret_files
    from .ops import configure_logging
    configure_logging()
    load_secret_files()                 # NAME_FILE / LODESTAR_SECRETS_DIR, before any command reads its environment
    p = argparse.ArgumentParser(prog="lodestar", description="LODESTAR security posture agents")
    p.add_argument("--config", help="path to lodestar.yaml (default config/lodestar.yaml or $LODESTAR_CONFIG)")
    from . import __version__
    p.add_argument("--version", action="version", version=f"lodestar {__version__} (Apache-2.0)")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo-data"); d.add_argument("--vertical", default="all"); d.add_argument("--as-of")
    d.set_defaults(fn=cmd_demo_data)
    r = sub.add_parser("run", help="run the pipeline for every configured organisation (or --org)")
    r.add_argument("--phase", type=int); r.add_argument("--dataset"); r.add_argument("--org")
    r.add_argument("--force", action="store_true", help="ignore connector interval_minutes"); r.set_defaults(fn=cmd_run)
    rp = sub.add_parser("report"); rp.add_argument("--period", default="all", choices=["weekly", "monthly", "quarterly", "all"])
    rp.add_argument("--org"); rp.set_defaults(fn=cmd_report, phase=None, dataset=None)
    e = sub.add_parser("export-dashboard"); e.add_argument("--out", default=str(ROOT / "dist" / "lodestar-dashboard.html"))
    e.add_argument("--fragment", action="store_true", help="omit <html>/<body> wrapper (for embedding/publishing)")
    e.set_defaults(fn=cmd_export, phase=None, dataset=None)
    dm = sub.add_parser("demo"); dm.add_argument("--out"); dm.add_argument("--as-of"); dm.set_defaults(fn=cmd_demo)
    from .demo import drops as _drops
    sd = sub.add_parser("seed-drops", help="write a FICTIONAL organisation's exports to a folder or s3:// az:// gs:// "
                                           "(cloud smoke tests)")
    _drops.add_arguments(sd); sd.set_defaults(fn=_drops.run)
    sv = sub.add_parser("serve"); sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--forwarded-allow-ips", default=None,
                    help="addresses of the reverse proxy / load balancer whose X-Forwarded-* headers are trusted "
                         "(env LODESTAR_TRUSTED_PROXIES; '*' only when the container is reachable through it alone)")
    sv.set_defaults(fn=cmd_serve)
    ch = sub.add_parser("chat"); ch.add_argument("text", nargs="*"); ch.add_argument("--org")
    ch.add_argument("--role", default="ciso", choices=["exec", "analyst", "ciso"]); ch.set_defaults(fn=cmd_chat, phase=None, dataset=None)
    nt = sub.add_parser("notify"); nt.add_argument("--channel", default="all", choices=["all", "slack", "teams", "stdout"])
    nt.add_argument("--org"); nt.set_defaults(fn=cmd_notify, phase=None, dataset=None)
    sc = sub.add_parser("schedule", help="long-running: per-source cadence, continuous ingestion validation, reports")
    sc.add_argument("--tick-minutes", type=float, default=15.0,
                    help="how often to wake up; each source is still fetched only on its own cadence (default 15)")
    sc.add_argument("--interval-hours", type=float, help=argparse.SUPPRESS)   # v2.1 compatibility: tick in hours
    sc.add_argument("--poll-seconds", type=float, default=30.0,
                    help="how often the automation queue is drained between ticks (default 30)")
    sc.add_argument("--once", action="store_true"); sc.add_argument("--org")
    sc.set_defaults(fn=cmd_schedule, phase=None, dataset=None)
    au = sub.add_parser("automation", help="workflow automation: list workflows, queue status, drain now, retry a job")
    au.add_argument("action", nargs="?", default="list", choices=["list", "status", "drain", "retry"])
    au.add_argument("job_id", nargs="?"); au.add_argument("--org"); au.add_argument("--status")
    au.add_argument("--limit", type=int, default=30); au.set_defaults(fn=cmd_automation, phase=None, dataset=None)
    bk = sub.add_parser("backup", help="online backup of the SQLite store"); bk.add_argument("--out")
    bk.set_defaults(fn=cmd_backup, phase=None, dataset=None)
    v = sub.add_parser("validate"); v.add_argument("--phase", type=int); v.set_defaults(fn=cmd_validate, dataset=None)
    a = sub.add_parser("agents"); a.set_defaults(fn=cmd_agents)
    it = sub.add_parser("init", help="generate a live configuration: org, industry, SIEM-first connectors, .env secrets")
    it.add_argument("--org"); it.add_argument("--vertical"); it.add_argument("--siem", choices=["sentinel", "splunk", "qradar", "elastic", "sumologic", "google_secops", "none"])
    it.add_argument("--domains", help="comma separated, default = the industry's mandatory domains + threat_intel")
    it.add_argument("--primary-domain"); it.add_argument("--out")
    it.add_argument("--tenant", action="store_true", help="add an organisation as config/tenants/<key>.yaml")
    it.set_defaults(fn=cmd_init)
    dr = sub.add_parser("doctor", help="readiness report: config, secrets, CMDB, every connector, KRIs, SSO, backups")
    dr.add_argument("--online", action="store_true", help="also test network reachability of every API endpoint")
    dr.set_defaults(fn=cmd_doctor)
    kp = sub.add_parser("kpis", help="show where each KRI comes from and how to measure missing ones")
    kp.add_argument("--org"); kp.set_defaults(fn=cmd_kpis, phase=None, dataset=None)
    tc = sub.add_parser("test-connector", help="run one connector agent and show what it collects (nothing stored)")
    tc.add_argument("domain"); tc.add_argument("--show", type=int, default=5); tc.add_argument("--dataset")
    tc.set_defaults(fn=cmd_test_connector, phase=None)
    ci = sub.add_parser("check-ingestion", help="sanity test: fetch every source now, PASS/WARN/FAIL (nothing stored)")
    ci.add_argument("--domain"); ci.add_argument("--json", action="store_true")
    ci.add_argument("--full", action="store_true", help="ignore sync cursors and read the whole lookback window")
    ci.add_argument("--show", type=int, default=2, help="sample items per source"); ci.add_argument("--dataset")
    ci.set_defaults(fn=cmd_check_ingestion, phase=None)
    mc = sub.add_parser("mcp", help="MCP server over stdio for a local AI client (network clients use /mcp/ on the API)")
    mc.add_argument("--role", default="analyst", choices=["exec", "analyst", "ciso"]); mc.add_argument("--org")
    mc.set_defaults(fn=cmd_mcp, phase=None, dataset=None)
    ss = sub.add_parser("siem-simulate", help="size the SIEM alert intake on synthetic data (nothing is contacted)")
    ss.add_argument("--alerts", type=int, nargs="+", default=[1_000, 10_000, 100_000])
    ss.add_argument("--max-groups", type=int, default=500)
    ss.set_defaults(fn=cmd_siem_simulate)
    dbm = sub.add_parser("db-migrate", help="PostgreSQL: migrate the schema with the administrator login and grant the "
                                            "application login run-time rights only (run before serve / schedule)")
    dbm.set_defaults(fn=cmd_db_migrate)
    args = p.parse_args(argv)
    return args.fn(args)
