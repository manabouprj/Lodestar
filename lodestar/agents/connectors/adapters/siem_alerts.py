"""SIEM intake at scale: alerts, incidents and summaries from the SIEM, never raw logs (docs/SIEM_AT_SCALE.md).

Three adapters share one pipeline (lodestar/siem): OCSF normalisation -> privacy filter -> de-duplication and
grouping by rule, asset and user -> a budget of `max_groups` findings per source.

sentinel_alerts  (pull, snapshot; Azure Monitor Logs query API, Log Analytics Reader on the workspace)
  settings: workspace_id, tenant_id, client_id, client_secret, source (alerts | incidents), window_hours (24),
            incident_days (30), products (SecurityAlert ProductName filter; default per domain), max_groups (500),
            summary (true: ingest GB, alerts, open incidents, silent tables as KPIs), query (override), privacy,
            authority / endpoint (sovereign clouds only)
splunk_alerts    (pull, snapshot; REST search export, a role that can search the notable index)
  settings: base_url (https://splunk.example:8089), token, web_url (Splunk Web, for links), window_hours (24),
            security_domains (ES security_domain filter; default per domain), max_groups, summary, search
            (override), ca_bundle, privacy
siem_queue       (push, incremental; the SIEM sends each alert once to a queue, LODESTAR reads the queue)
  settings: backend (kafka | eventhubs | kinesis | objstore) + its settings (lodestar/siem/queues.py), format
            (auto | sentinel_alert | sentinel_incident | splunk_notable | ocsf), platform (label), max_messages
            (20000 per run), window_hours (24: an alert group with no new alert for this long is closed),
            max_open_groups (1000), web_url (Splunk links), privacy, max_groups

The SIEM queries aggregate inside the SIEM and return at most max_groups + 1 rows. When a query returns more,
the pull is marked incomplete, so nothing is resolved because it fell outside the top of the list.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from ....models import ControlHealth, Domain
from ....siem import queries as Q
from ....siem.grouping import AlertGroup
from ....siem.ocsf import INCIDENT_FINDING, OPEN_STATUS
from ....siem.pipeline import DEFAULT_MAX_GROUPS, process
from ....siem.queues import BACKENDS, MAX_MESSAGE_BYTES, ObjectStoreSource, decode
from .base import Adapter, AdapterResult, http_client, request_with_retry
from .ms_graph_security import get_token
from .siem import LA_SCOPE, SplunkSearchAdapter, _kpis_from_row, _num


def _secure(url: str, what: str) -> str:
    u = urlparse(url)
    if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"{what} must be https (got {u.scheme}://{u.hostname})")
    return url.rstrip("/")


def _health(adapter: Adapter, row: dict[str, Any] | None, freshness_hours: float = 0.0) -> ControlHealth:
    hr = {k: _num(v) for k, v in (row or {}).items()}
    cov, kpis = _kpis_from_row(hr if row else None)
    static = adapter.settings.get("health") or {}
    cov = cov if cov is not None else static.get("coverage_pct")
    issues = [] if cov is not None else ["Coverage not reported - set health.coverage_pct (share of log sources "
                                         "forwarding to the SIEM)"]
    silent = kpis.get("silent_tables_24h") or kpis.get("silent_sourcetypes_24h")
    if isinstance(silent, (int, float)) and silent > 0:
        issues.append(f"{int(silent)} SIEM data source(s) sent nothing in the last 24h")
    return ControlHealth(domain=adapter.domain, product=adapter.product,
                         coverage_pct=float(cov if cov is not None else 100.0), data_freshness_hours=round(freshness_hours, 1),
                         kpis={**static.get("kpis", {}), **kpis}, health_issues=issues)


def _max_groups(settings: dict[str, Any]) -> int:
    return max(1, int(settings.get("max_groups", DEFAULT_MAX_GROUPS)))


def _capped(rows: list, limit: int) -> tuple[list, bool]:
    return (rows[:limit], True) if len(rows) > limit else (rows, False)


class SentinelAlertsAdapter(Adapter):
    name = "sentinel_alerts"
    sync_mode = "snapshot"

    def __init__(self, domain: Domain, product: str, settings: dict[str, Any]):
        super().__init__(domain, product, settings)
        self.source = str(settings.get("source", "alerts")).lower()
        if self.source not in ("alerts", "incidents"):
            raise ValueError("sentinel_alerts: source must be alerts or incidents")
        self.sync_mode = "snapshot"

    def query(self) -> str:
        s = self.settings
        tpl = s.get("query") or (Q.SENTINEL_ALERT_GROUPS if self.source == "alerts" else Q.SENTINEL_OPEN_INCIDENTS)
        return Q.fill(tpl, window_hours=int(s.get("window_hours", 24)), incident_days=int(s.get("incident_days", 30)),
                      limit=_max_groups(s) + 1, product_filter=Q.sentinel_product_filter(self.domain.value, s))

    def _rows(self, c, token: str, kql: str, hours: int) -> tuple[list[dict[str, Any]], str | None]:
        base = _secure(self.settings.get("endpoint", "https://api.loganalytics.io"), "endpoint")
        r = request_with_retry(c, "POST", f"{base}/v1/workspaces/{self.settings['workspace_id']}/query",
                               json={"query": kql, "timespan": f"PT{max(1, hours)}H"},
                               headers={"Authorization": f"Bearer {token}", "Prefer": "wait=120"})
        data = r.json()
        err = data.get("error")
        tables = data.get("tables") or []
        if err and not (err.get("code") == "PartialError" and tables):
            raise RuntimeError(f"Log Analytics error: {err.get('code')}: {err.get('message')}")
        if not tables:
            return [], None
        cols = [col["name"] for col in tables[0]["columns"]]
        rows = [dict(zip(cols, row, strict=False)) for row in tables[0]["rows"]]
        return rows, (f"partial result from Log Analytics: {err.get('message')}" if err else None)

    def fetch(self, ctx) -> AdapterResult:
        s = self.settings
        self.require("workspace_id", "tenant_id", "client_id", "client_secret")
        authority = _secure(s.get("authority", "https://login.microsoftonline.com"), "authority")
        hours = max(int(s.get("window_hours", 24)), 24 * int(s.get("incident_days", 30)) if self.source == "incidents" else 0)
        with http_client(180) as c:
            token = get_token(c, s["tenant_id"], s["client_id"], s["client_secret"], scope=LA_SCOPE, authority=authority)
            rows, partial = self._rows(c, token, self.query(), hours)
            summary = None
            if s.get("summary", True):
                srows, _ = self._rows(c, token, s.get("summary_query") or Q.SENTINEL_SUMMARY, 24 * 7)
                summary = srows[0] if srows else None
        limit = _max_groups(s)
        rows, capped = _capped(rows, limit)
        fmt = s.get("format") or ("auto" if s.get("query") else
                                  "sentinel_alert_group" if self.source == "alerts" else "sentinel_incident")
        batch = process(rows, domain=self.domain, product=self.product, platform="Microsoft Sentinel", settings=s, fmt=fmt)
        warnings = batch.warnings + [f"{len(rows)} grouped rows from Sentinel ({batch.stats['alerts_represented']} alerts)"]
        if partial:
            warnings.append(partial)
        if capped:
            warnings.append(f"more than {limit} alert groups: showing the top {limit}; nothing resolved from this pull")
        return AdapterResult(findings=batch.findings, health=_health(self, summary), warnings=warnings,
                             complete=not (capped or partial), stats={**batch.stats, "capped": capped})


class SplunkAlertsAdapter(SplunkSearchAdapter):
    name = "splunk_alerts"

    def __init__(self, domain: Domain, product: str, settings: dict[str, Any]):
        Adapter.__init__(self, domain, product, settings)
        self.sync_mode = "snapshot"

    def _search(self, c, spl: str, earliest: str) -> list[dict[str, Any]]:
        """Like the base export search, but a FATAL / ERROR message (unknown macro, no permission on an index)
        fails the pull instead of looking like an empty result."""
        spl = spl.strip()
        if not spl.startswith(("search ", "|")):
            spl = "search " + spl
        try:
            r = request_with_retry(c, "POST", f"{_secure(self.settings['base_url'], 'base_url')}/services/search/jobs/export",
                                   data={"search": spl, "output_mode": "json", "earliest_time": earliest, "latest_time": "now"},
                                   headers={"Authorization": f"Bearer {self.settings['token']}"})
        except httpx.HTTPStatusError as exc:
            # Splunk rejects a search it cannot parse (an unknown macro: Enterprise Security missing) with HTTP 400
            # and the reason in the body; pass the reason on instead of a bare status code.
            if exc.response.status_code != 400:
                raise
            try:
                msgs = [str(m.get("text")) for m in exc.response.json().get("messages") or []]
            except ValueError:
                msgs = []
            raise RuntimeError(f"Splunk search refused: {'; '.join(msgs)[:300] or exc}") from exc
        out = []
        for line in r.text.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            for m in obj.get("messages") or []:
                if str(m.get("type", "")).upper() in ("FATAL", "ERROR"):
                    raise RuntimeError(f"Splunk search {m.get('type')}: {str(m.get('text'))[:200]}")
            if obj.get("result") is not None and not obj.get("preview"):
                out.append(obj["result"])
        return out

    def fetch(self, ctx) -> AdapterResult:
        s = self.settings
        self.require("base_url", "token")
        hours = int(s.get("window_hours", 24))
        limit = _max_groups(s)
        spl = Q.fill(s.get("search") or Q.SPLUNK_NOTABLE_GROUPS, window_hours=hours, limit=limit + 1,
                     domain_filter=Q.splunk_domain_filter(self.domain.value, s))
        with http_client(300, verify=s.get("ca_bundle") or True) as c:
            rows = self._search(c, spl, f"-{hours}h")
            summary = None
            if s.get("summary", True):
                srows = self._search(c, s.get("summary_search") or Q.SPLUNK_SUMMARY, "-24h")
                summary = srows[0] if srows else None
        rows, capped = _capped(rows, limit)
        fmt = s.get("format") or ("auto" if s.get("search") else "splunk_notable_group")
        batch = process(rows, domain=self.domain, product=self.product, platform="Splunk Enterprise Security", settings=s,
                        fmt=fmt)
        warnings = batch.warnings + [f"{len(rows)} grouped rows from Splunk ({batch.stats['alerts_represented']} notables)"]
        if capped:
            warnings.append(f"more than {limit} alert groups: showing the top {limit}; nothing resolved from this pull")
        return AdapterResult(findings=batch.findings, health=_health(self, summary), warnings=warnings,
                             complete=not capped, stats={**batch.stats, "capped": capped})


class SiemQueueAdapter(Adapter):
    name = "siem_queue"
    sync_mode = "incremental"

    def __init__(self, domain: Domain, product: str, settings: dict[str, Any]):
        super().__init__(domain, product, settings)
        self.sync_mode = "incremental"
        if settings.get("backend") not in BACKENDS:
            raise ValueError(f"siem_queue: backend must be one of {sorted(BACKENDS)}")

    def _source(self, ctx):
        b = self.settings["backend"]
        if b == "objstore":
            return ObjectStoreSource(self.settings, base=ctx.settings.path(".") if ctx is not None else None)
        return BACKENDS[b](self.settings)

    def _state(self) -> dict[str, Any]:
        if not self.cursor:
            return {}
        try:
            st = json.loads(self.cursor)
        except ValueError:
            return {}
        return st if isinstance(st, dict) else {}

    def fetch(self, ctx) -> AdapterResult:
        s = self.settings
        now = getattr(ctx, "now", None) or datetime.now(timezone.utc)
        state = self._state()
        prior = {gid: AlertGroup.from_state(d) for gid, d in (state.get("groups") or {}).items()}
        read = self._source(ctx).read(state.get("pos") or {}, int(s.get("max_messages", 20000)),
                                      float(s.get("poll_seconds", 2.0)))
        records, bad, too_big = [], 0, 0
        limit = int(s.get("max_message_bytes", MAX_MESSAGE_BYTES))
        for p in read.payloads:
            if len(p) > limit:
                too_big += 1
                continue
            try:
                records.extend(decode(p))
            except (ValueError, UnicodeDecodeError, OSError):
                bad += 1
        platform = s.get("platform") or {"eventhubs": "Microsoft Sentinel (Event Hubs)"}.get(s["backend"], s["backend"])
        batch = process(records, domain=self.domain, product=self.product, platform=platform, settings=s,
                        fmt=s.get("format", "auto"), prior=prior, emit="touched")
        # close groups that have been quiet for the whole window, keep the rest for the next run
        cutoff = int((now - timedelta(hours=float(s.get("window_hours", 24)))).timestamp() * 1000)
        closed = [g for g in batch.groups.values() if (g.last_ms or 0) < cutoff]
        findings = list(batch.findings)
        emitted = {f.finding_id for f in findings}
        for g in closed:
            f = g.to_finding(self.domain, self.product, platform, open_override=False)
            if f.finding_id not in emitted:
                findings.append(f)
        # an alert group stays until it has been quiet for the window; a closed incident is done once emitted
        keep = sorted((g for g in batch.groups.values() if (g.last_ms or 0) >= cutoff and
                       (g.class_uid != INCIDENT_FINDING or g.status_id in OPEN_STATUS)),
                      key=lambda g: g.last_ms or 0, reverse=True)
        cap = int(s.get("max_open_groups", 1000))
        cursor = json.dumps({"v": 1, "pos": read.positions, "groups": {g.gid: g.to_state() for g in keep[:cap]}},
                            separators=(",", ":"), default=str)
        warnings = list(batch.warnings)
        if bad or too_big:
            warnings.append(f"skipped {bad + too_big} unreadable message(s)" +
                            (f", {too_big} over {limit} bytes (raw logs or wrong topic?)" if too_big else ""))
        if not read.complete:
            backlog = f"{read.lag_messages} message(s)" if read.lag_messages else f"{read.lag_seconds}s of data"
            warnings.append(f"{backlog} still waiting in the queue: raise max_messages or run more often")
        if len(keep) > cap:
            warnings.append(f"{len(keep) - cap} quiet open group(s) dropped from the carry-over state (max_open_groups {cap})")
        newest = max((g.last_ms or 0 for g in batch.groups.values()), default=0)
        fresh = (now.timestamp() * 1000 - newest) / 3_600_000 if newest else 0.0
        stats = {**batch.stats, "messages_in": len(read.payloads), "messages_rejected": bad + too_big,
                 "groups_closed": len(closed), "groups_carried": min(len(keep), cap), "lag_messages": read.lag_messages,
                 "lag_seconds": read.lag_seconds, "queue_drained": read.complete, "backend": s["backend"]}
        if not read.payloads and not findings:
            return AdapterResult(health=_health(self, None, max(0.0, fresh)), warnings=warnings + ["no new messages"],
                                 cursor=cursor, stats=stats)
        return AdapterResult(findings=findings, health=_health(self, None, max(0.0, fresh)), warnings=warnings,
                             cursor=cursor, stats=stats)
