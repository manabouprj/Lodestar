"""Persistence - SQLite (WAL) or PostgreSQL, with versioned schema migrations.

Two back ends, one schema and one set of queries (written in SQLite dialect, translated for PostgreSQL):

* SQLite (default, `storage.sqlite_path`) - single node on a LOCAL disk (a VM, a laptop, docker compose).
  Do not put the SQLite file on a network share (Azure Files, Amazon EFS, NFS/SMB): WAL needs shared memory
  and network file locking is unreliable, which corrupts databases.
* PostgreSQL (`storage.database_url` / env LODESTAR_DATABASE_URL = postgresql://...) - cloud deployments
  (Azure Database for PostgreSQL Flexible Server, Amazon RDS / Aurora PostgreSQL), several API replicas plus
  the scheduler. Needs the `postgres` extra (psycopg + psycopg-pool).

All writes go through short transactions; cross-process runs are serialised with lease locks in the `locks`
table, so the API replicas, scheduler and CLI can share one database.

Tables
  runs             last N pipeline results per org (dashboard / API source)
  snapshots        one row per org per day (trends, reports)
  findings         lifecycle state of every finding (first seen, last seen, missed pulls, resolution)
  connector_state  per org + source: sync cursor, last success / attempt / error
  webhook_items    findings pushed via /api/ingest/{domain}, per org
  webhook_health   health blocks pushed via webhook, per org + domain
  decisions        Decision-desk clocks and human verdicts
  escalations      chat escalations already sent (no repeats)
  itsm_tickets     tickets created per action (no duplicates)
  automation_jobs  workflow automation queue: one row per workflow step, idempotent, retried with back-off
  locks            lease locks (one pipeline run per org at a time)
  audit            append-only audit trail
"""
from __future__ import annotations

import atexit
import json
import os
import re
import socket
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator, Optional

from .models import DailySnapshot, PipelineResult

MIGRATIONS: list[str] = [
    # 1 - v1.x baseline
    """
    CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY AUTOINCREMENT, org TEXT, generated_at TEXT, result TEXT);
    CREATE TABLE IF NOT EXISTS snapshots (org TEXT, date TEXT, data TEXT, PRIMARY KEY (org, date));
    CREATE TABLE IF NOT EXISTS findings (org TEXT, finding_id TEXT, domain TEXT, status TEXT, score REAL,
        horizon TEXT, first_seen TEXT, resolved_at TEXT, data TEXT, PRIMARY KEY (org, finding_id));
    CREATE TABLE IF NOT EXISTS webhook (domain TEXT, finding_id TEXT, received_at TEXT, data TEXT, PRIMARY KEY (domain, finding_id));
    CREATE TABLE IF NOT EXISTS decisions (org TEXT, decision_id TEXT, first_raised TEXT, status TEXT DEFAULT 'pending',
        choice TEXT, role TEXT, note TEXT, decided_at TEXT, PRIMARY KEY (org, decision_id));
    CREATE TABLE IF NOT EXISTS webhook_health (domain TEXT PRIMARY KEY, received_at TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, event TEXT, details TEXT);
    """,
    # 2 - v2.0: lifecycle, connector state, tenancy-aware webhooks, locks, escalations, ITSM de-duplication
    """
    ALTER TABLE findings ADD COLUMN last_seen TEXT;
    ALTER TABLE findings ADD COLUMN missed_runs INTEGER DEFAULT 0;
    ALTER TABLE findings ADD COLUMN resolution TEXT;
    CREATE INDEX IF NOT EXISTS ix_findings_open ON findings (org, resolved_at);
    CREATE TABLE IF NOT EXISTS connector_state (org TEXT, source_key TEXT, cursor TEXT, last_success TEXT,
        last_attempt TEXT, last_error TEXT, items INTEGER, PRIMARY KEY (org, source_key));
    CREATE TABLE IF NOT EXISTS webhook_items (org TEXT, domain TEXT, finding_id TEXT, received_at TEXT, data TEXT,
        PRIMARY KEY (org, domain, finding_id));
    INSERT OR IGNORE INTO webhook_items (org, domain, finding_id, received_at, data)
        SELECT '', domain, finding_id, received_at, data FROM webhook;
    CREATE TABLE IF NOT EXISTS webhook_health2 (org TEXT, domain TEXT, received_at TEXT, data TEXT, PRIMARY KEY (org, domain));
    INSERT OR IGNORE INTO webhook_health2 (org, domain, received_at, data) SELECT '', domain, received_at, data FROM webhook_health;
    CREATE TABLE IF NOT EXISTS escalations (org TEXT, decision_id TEXT, stage TEXT, sent_at TEXT, PRIMARY KEY (org, decision_id, stage));
    CREATE TABLE IF NOT EXISTS itsm_tickets (org TEXT, action_id TEXT, ref TEXT, url TEXT, created TEXT, PRIMARY KEY (org, action_id));
    CREATE TABLE IF NOT EXISTS locks (name TEXT PRIMARY KEY, holder TEXT, expires REAL);
    CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit (ts);
    """,
    # 3 - v2.2: continuous ingestion validation (consecutive failures, last good health, monitor/alert state,
    #     per-fetch history for volume baselines)
    """
    ALTER TABLE connector_state ADD COLUMN failures INTEGER DEFAULT 0;
    ALTER TABLE connector_state ADD COLUMN health TEXT;
    ALTER TABLE connector_state ADD COLUMN monitor TEXT;
    CREATE TABLE IF NOT EXISTS source_runs (org TEXT, source_key TEXT, at TEXT, status TEXT, items INTEGER,
        warnings INTEGER);
    CREATE INDEX IF NOT EXISTS ix_source_runs ON source_runs (org, source_key, at);
    """,
    # 4 - v2.6: workflow automation queue (lodestar/automation.py)
    """
    CREATE TABLE IF NOT EXISTS automation_jobs (job_id TEXT PRIMARY KEY, org TEXT, workflow TEXT, step_index INTEGER,
        step TEXT, event TEXT, params TEXT, status TEXT, attempts INTEGER DEFAULT 0, next_at TEXT, last_error TEXT,
        output TEXT, created TEXT, updated TEXT);
    CREATE INDEX IF NOT EXISTS ix_automation_due ON automation_jobs (status, next_at);
    CREATE INDEX IF NOT EXISTS ix_automation_org ON automation_jobs (org, created);
    """,
]


# PostgreSQL: the same schema as SQLite after every migration above (no legacy PostgreSQL databases exist, so the
# baseline is the current schema; versions 2 and 3 are folded into it). A future migration N is appended to BOTH
# lists - MIGRATIONS[N-1] in SQLite dialect and PG_MIGRATIONS[N-1] in PostgreSQL dialect.
PG_MIGRATIONS: list[str] = [
    """
    CREATE TABLE IF NOT EXISTS runs (id BIGSERIAL PRIMARY KEY, org TEXT, generated_at TEXT, result TEXT);
    CREATE INDEX IF NOT EXISTS ix_runs_org ON runs (org, id);
    CREATE TABLE IF NOT EXISTS snapshots (org TEXT, date TEXT, data TEXT, PRIMARY KEY (org, date));
    CREATE TABLE IF NOT EXISTS findings (org TEXT, finding_id TEXT, domain TEXT, status TEXT, score DOUBLE PRECISION,
        horizon TEXT, first_seen TEXT, resolved_at TEXT, data TEXT, last_seen TEXT, missed_runs INTEGER DEFAULT 0,
        resolution TEXT, PRIMARY KEY (org, finding_id));
    CREATE INDEX IF NOT EXISTS ix_findings_open ON findings (org, resolved_at);
    CREATE TABLE IF NOT EXISTS decisions (org TEXT, decision_id TEXT, first_raised TEXT, status TEXT DEFAULT 'pending',
        choice TEXT, role TEXT, note TEXT, decided_at TEXT, PRIMARY KEY (org, decision_id));
    CREATE TABLE IF NOT EXISTS audit (id BIGSERIAL PRIMARY KEY, ts TEXT, actor TEXT, event TEXT, details TEXT);
    CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit (ts);
    CREATE TABLE IF NOT EXISTS connector_state (org TEXT, source_key TEXT, cursor TEXT, last_success TEXT,
        last_attempt TEXT, last_error TEXT, items INTEGER, failures INTEGER DEFAULT 0, health TEXT, monitor TEXT,
        PRIMARY KEY (org, source_key));
    CREATE TABLE IF NOT EXISTS webhook_items (org TEXT, domain TEXT, finding_id TEXT, received_at TEXT, data TEXT,
        PRIMARY KEY (org, domain, finding_id));
    CREATE TABLE IF NOT EXISTS webhook_health2 (org TEXT, domain TEXT, received_at TEXT, data TEXT, PRIMARY KEY (org, domain));
    CREATE TABLE IF NOT EXISTS escalations (org TEXT, decision_id TEXT, stage TEXT, sent_at TEXT,
        PRIMARY KEY (org, decision_id, stage));
    CREATE TABLE IF NOT EXISTS itsm_tickets (org TEXT, action_id TEXT, ref TEXT, url TEXT, created TEXT,
        PRIMARY KEY (org, action_id));
    CREATE TABLE IF NOT EXISTS locks (name TEXT PRIMARY KEY, holder TEXT, expires DOUBLE PRECISION);
    CREATE TABLE IF NOT EXISTS source_runs (id BIGSERIAL PRIMARY KEY, org TEXT, source_key TEXT, at TEXT, status TEXT,
        items INTEGER, warnings INTEGER);
    CREATE INDEX IF NOT EXISTS ix_source_runs ON source_runs (org, source_key, at)
    """,
    "",
    "",
    """
    CREATE TABLE IF NOT EXISTS automation_jobs (job_id TEXT PRIMARY KEY, org TEXT, workflow TEXT, step_index INTEGER,
        step TEXT, event TEXT, params TEXT, status TEXT, attempts INTEGER DEFAULT 0, next_at TEXT, last_error TEXT,
        output TEXT, created TEXT, updated TEXT);
    CREATE INDEX IF NOT EXISTS ix_automation_due ON automation_jobs (status, next_at);
    CREATE INDEX IF NOT EXISTS ix_automation_org ON automation_jobs (org, created)
    """,
]
assert len(PG_MIGRATIONS) == len(MIGRATIONS), "every migration needs a PostgreSQL counterpart"

# primary keys, for translating INSERT OR REPLACE into INSERT ... ON CONFLICT (pk) DO UPDATE
_PK = {"snapshots": ("org", "date"), "webhook_items": ("org", "domain", "finding_id"),
       "webhook_health2": ("org", "domain"), "findings": ("org", "finding_id")}
_UPSERT_RE = re.compile(r"^\s*INSERT OR (IGNORE|REPLACE) INTO (\w+) \(([^)]*)\)", re.S)


@lru_cache(maxsize=512)
def to_postgres(sql: str) -> str:
    """Translate one statement from the SQLite dialect used in this module to PostgreSQL."""
    s = sql.replace("%", "%%").replace("?", "%s")
    s = s.replace("MIN(findings.first_seen, excluded.first_seen)", "LEAST(findings.first_seen, excluded.first_seen)")
    s = s.replace(", rowid DESC", ", id DESC")
    m = _UPSERT_RE.match(s)
    if m:
        kind, table, cols = m.group(1), m.group(2), [c.strip() for c in m.group(3).split(",")]
        s = s[:m.start()] + f"INSERT INTO {table} ({m.group(3)})" + s[m.end():]
        if kind == "IGNORE":
            s = s.rstrip() + " ON CONFLICT DO NOTHING"
        else:
            pk = _PK[table]
            sets = ", ".join(f"{c}=EXCLUDED.{c}" for c in cols if c not in pk)
            s = s.rstrip() + f" ON CONFLICT ({', '.join(pk)}) DO UPDATE SET {sets}"
    return s


def is_postgres_url(target: Any) -> bool:
    return isinstance(target, str) and target.split("://", 1)[0] in ("postgres", "postgresql", "postgresql+psycopg")


def redact_url(url: str) -> str:
    """postgresql://user:secret@host/db -> postgresql://user:***@host/db (for logs and doctor output)."""
    return re.sub(r"(://[^:/@]+):[^@]*@", r"\1:***@", str(url))


class _Conn:
    """Thin DB-API adapter: callers write SQLite-dialect SQL; PostgreSQL connections translate it."""

    def __init__(self, raw: Any, pg: bool):
        self.raw, self.pg = raw, pg

    def execute(self, sql: str, params: Any = ()):
        return self.raw.execute(to_postgres(sql) if self.pg else sql, tuple(params))

    def executemany(self, sql: str, seq):
        rows = [tuple(r) for r in seq]
        if not self.pg:
            return self.raw.executemany(sql, rows)
        cur = self.raw.cursor()
        if rows:
            cur.executemany(to_postgres(sql), rows)
        return cur


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).isoformat()


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class LockBusy(RuntimeError):
    pass


class StoreError(RuntimeError):
    pass


_POOLS: dict[str, Any] = {}
_POOLS_LOCK = threading.Lock()


def close_pools() -> None:
    """Close every PostgreSQL pool (at process exit), so CLI runs end at once instead of waiting on pool threads."""
    with _POOLS_LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        try:
            pool.close(timeout=2)
        except Exception:      # pragma: no cover - best effort at shutdown
            pass


def _pg_pool(url: str):
    """One connection pool per database URL and process (API replicas, scheduler and CLI each have their own)."""
    with _POOLS_LOCK:
        if url not in _POOLS:
            try:
                from psycopg_pool import ConnectionPool
            except ImportError as exc:      # pragma: no cover - depends on the installed extras
                raise StoreError("PostgreSQL storage needs the 'postgres' extra: pip install 'lodestar-security[postgres]'") from exc
            _POOLS[url] = ConnectionPool(url, min_size=int(os.environ.get("LODESTAR_DB_POOL_MIN", "1")),
                                         max_size=int(os.environ.get("LODESTAR_DB_POOL_MAX", "10")),
                                         kwargs={"autocommit": False, "application_name": "lodestar"},
                                         timeout=30, open=True, name="lodestar")
            if len(_POOLS) == 1:
                atexit.register(close_pools)
        return _POOLS[url]


def open_store(settings: Any, keep_runs: int | None = None) -> "Store":
    """The store a Settings object points at (PostgreSQL URL if configured, else the SQLite file)."""
    if keep_runs is None:
        keep_runs = int((settings.raw.get("storage") or {}).get("keep_runs", 5))
    return Store(getattr(settings, "database_url", None) or settings.sqlite_path, keep_runs=keep_runs)


class Store:
    def __init__(self, path: Path | str, keep_runs: int = 5):
        self.pg = is_postgres_url(path)
        if self.pg:
            self.url, self.path = str(path), None
        else:
            self.url, self.path = None, Path(path)
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.keep_runs = max(1, int(keep_runs))
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[int, PipelineResult]] = {}
        self._migrate()

    @property
    def backend(self) -> str:
        return "postgresql" if self.pg else "sqlite"

    @property
    def location(self) -> str:
        """Where the data lives, safe to print (no password)."""
        return redact_url(self.url) if self.pg else str(self.path)

    @contextmanager
    def _conn(self) -> Iterator[_Conn]:
        """One short transaction: commit on success, roll back on error, always release the connection
        (sqlite3's own context manager commits but never closes, which leaks file handles)."""
        if self.pg:
            with _pg_pool(self.url).connection() as raw:     # the pool commits / rolls back and returns it
                yield _Conn(raw, True)
            return
        raw = sqlite3.connect(self.path, timeout=30)
        try:
            raw.execute("PRAGMA journal_mode=WAL")
            raw.execute("PRAGMA busy_timeout=30000")
            with raw:
                yield _Conn(raw, False)
        finally:
            raw.close()

    # ---- schema -------------------------------------------------------------
    def _migrate(self) -> None:
        if self.pg:
            return self._migrate_pg()
        with self._lock, self._conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER)")
            row = c.execute("SELECT MAX(version) FROM schema_version").fetchone()
            current = row[0] or 0
            if current == 0 and c.execute("SELECT name FROM sqlite_master WHERE name='runs'").fetchone():
                current = 1                                  # v1.x database without a version table
                c.execute("INSERT INTO schema_version VALUES (1)")
            for stmt in [s.strip() for s in MIGRATIONS[0].split(";") if s.strip()]:
                c.execute(stmt)                              # baseline is idempotent: repairs partial v1 schemas
            for version, script in enumerate(MIGRATIONS, start=1):
                if version <= current:
                    continue
                for stmt in [s.strip() for s in script.split(";") if s.strip()]:
                    try:
                        c.execute(stmt)
                    except sqlite3.OperationalError as exc:  # idempotent re-run (column already exists)
                        if "duplicate column" not in str(exc):
                            raise
                c.execute("INSERT INTO schema_version VALUES (?)", (version,))

    def _migrate_pg(self) -> None:
        target = len(PG_MIGRATIONS)
        with self._lock, self._conn() as c:
            # Up to date: touch nothing. A limited application login (lodestar db-migrate) has no right to create
            # tables, and must not need one; even CREATE TABLE IF NOT EXISTS checks that right first.
            if c.execute("SELECT to_regclass('schema_version')").fetchone()[0] is not None:
                current = c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0
                if current >= target:
                    return
        with self._lock, self._conn() as c:
            if not c.execute("SELECT has_schema_privilege(current_schema(), 'CREATE')").fetchone()[0]:
                raise StoreError(
                    f"the database schema is at version {self._pg_version_or_zero(c)} and this release needs "
                    f"{target}, but this login ({c.execute('SELECT current_user').fetchone()[0]}) may not change "
                    "the schema. Run `lodestar db-migrate` with the administrator login first "
                    "(the deployment templates run it as a job before the API and scheduler start).")
            c.execute("SELECT pg_advisory_xact_lock(?)", (0x10D357A2,))   # one replica migrates, the others wait
            c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER)")
            current = c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0
            for version, script in enumerate(PG_MIGRATIONS, start=1):
                if version <= current:
                    continue
                for stmt in [x.strip() for x in script.split(";") if x.strip()]:
                    c.raw.execute(stmt)
                c.execute("INSERT INTO schema_version VALUES (?)", (version,))

    @staticmethod
    def _pg_version_or_zero(c: _Conn) -> int:
        if c.execute("SELECT to_regclass('schema_version')").fetchone()[0] is None:
            return 0
        return int(c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0)

    def schema_version(self) -> int:
        with self._conn() as c:
            return int(c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0])

    # ---- locks --------------------------------------------------------------
    @contextmanager
    def lease(self, name: str, ttl_seconds: int = 3600, wait_seconds: float = 0) -> Iterator[None]:
        """Cross-process lease lock. Raises LockBusy if another holder has it (after waiting)."""
        holder = f"{socket.gethostname()}:{os.getpid()}:{threading.get_ident()}"
        deadline = time.time() + wait_seconds
        while True:
            with self._lock, self._conn() as c:
                now = time.time()
                c.execute("INSERT INTO locks (name, holder, expires) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET "
                          "holder=excluded.holder, expires=excluded.expires WHERE locks.expires < ?",
                          (name, holder, now + ttl_seconds, now))
                got = c.execute("SELECT holder FROM locks WHERE name=?", (name,)).fetchone()[0] == holder
            if got:
                break
            if time.time() >= deadline:
                raise LockBusy(f"'{name}' is locked by another process")
            time.sleep(1)
        try:
            yield
        finally:
            with self._lock, self._conn() as c:
                c.execute("DELETE FROM locks WHERE name=? AND holder=?", (name, holder))

    # ---- pipeline results ---------------------------------------------------
    def save_result(self, result: PipelineResult, lifecycle: dict[str, Any] | None = None) -> int:
        """Persist a run. Absent findings are NOT auto-resolved here: the LifecycleAgent decides
        (see `lifecycle` = {"resolve": {id: reason}, "missed": {id: n}})."""
        lifecycle = lifecycle or {}
        payload = result.model_dump_json()
        now = _now().isoformat()
        org = result.org_name
        with self._lock, self._conn() as c:
            if self.pg:
                run_id = int(c.execute("INSERT INTO runs (org, generated_at, result) VALUES (?,?,?) RETURNING id",
                                       (org, result.generated_at.isoformat(), payload)).fetchone()[0])
            else:
                run_id = int(c.execute("INSERT INTO runs (org, generated_at, result) VALUES (?,?,?)",
                                       (org, result.generated_at.isoformat(), payload)).lastrowid)
            c.execute("INSERT OR REPLACE INTO snapshots (org, date, data) VALUES (?,?,?)",
                      (org, result.snapshot.date, result.snapshot.model_dump_json()))
            missed = lifecycle.get("missed", {})
            for f in result.findings:
                closed = f.status.value in ("resolved", "false_positive")
                resolved_at = _iso(f.last_seen) if closed else None
                c.execute(
                    """INSERT INTO findings (org, finding_id, domain, status, score, horizon, first_seen, resolved_at, data,
                                             last_seen, missed_runs, resolution)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(org, finding_id) DO UPDATE SET status=excluded.status, score=excluded.score,
                         horizon=excluded.horizon, data=excluded.data, last_seen=excluded.last_seen,
                         missed_runs=excluded.missed_runs,
                         first_seen=MIN(findings.first_seen, excluded.first_seen),
                         resolved_at=CASE WHEN excluded.resolved_at IS NULL THEN NULL
                                          ELSE COALESCE(findings.resolved_at, excluded.resolved_at) END,
                         resolution=CASE WHEN excluded.resolved_at IS NULL THEN NULL ELSE excluded.resolution END""",
                    (org, f.finding_id, f.domain.value, f.status.value, f.score, f.horizon.value if f.horizon else None,
                     _iso(f.first_seen), resolved_at, f.model_dump_json(), _iso(f.last_seen),
                     int(missed.get(f.finding_id, 0)), "closed at source" if closed else None))
            # LODESTAR-generated findings (control health, ingestion monitor) raised after the LifecycleAgent ran
            # and findings re-derived later in the run (threat-intel fan-out) stay open when they are present
            raised = {f.finding_id for f in result.findings
                      if (f.source.startswith("lodestar.") or f.evidence.get("_fanned_from"))
                      and f.status.value not in ("resolved", "false_positive")}
            for fid, reason in (lifecycle.get("resolve") or {}).items():
                if fid in raised:
                    continue
                c.execute("UPDATE findings SET status='resolved', resolved_at=COALESCE(resolved_at, ?), resolution=? "
                          "WHERE org=? AND finding_id=?", (now, reason, org, fid))
            c.execute("DELETE FROM runs WHERE org=? AND id NOT IN (SELECT id FROM runs WHERE org=? ORDER BY id DESC LIMIT ?)",
                      (org, org, self.keep_runs))
        self._cache[org] = (run_id, result)
        return run_id

    def latest_result(self, org: Optional[str] = None) -> Optional[PipelineResult]:
        q = "SELECT id, org FROM runs" + (" WHERE org=?" if org else "") + " ORDER BY id DESC LIMIT 1"
        with self._conn() as c:
            row = c.execute(q, (org,) if org else ()).fetchone()
            if not row:
                return None
            cached = self._cache.get(row[1])
            if cached and cached[0] == row[0]:
                return cached[1].model_copy(deep=True)
            data = c.execute("SELECT result FROM runs WHERE id=?", (row[0],)).fetchone()[0]
        res = PipelineResult.model_validate_json(data)
        self._cache[row[1]] = (row[0], res)
        return res.model_copy(deep=True)

    def latest_run_info(self, org: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT id, generated_at FROM runs WHERE org=? ORDER BY id DESC LIMIT 1", (org,)).fetchone()
        return {"run_id": row[0], "generated_at": row[1]} if row else None

    def list_orgs(self) -> list[str]:
        with self._conn() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT org FROM runs ORDER BY org")]

    def history(self, org: str, days: int = 400) -> list[DailySnapshot]:
        since = (_now() - timedelta(days=days)).date().isoformat()
        with self._conn() as c:
            rows = c.execute("SELECT data FROM snapshots WHERE org=? AND date>=? ORDER BY date", (org, since)).fetchall()
        return [DailySnapshot.model_validate_json(r[0]) for r in rows]

    def save_snapshots(self, org: str, snaps: list[DailySnapshot]) -> None:
        with self._lock, self._conn() as c:
            c.executemany("INSERT OR IGNORE INTO snapshots (org, date, data) VALUES (?,?,?)",
                          [(org, s.date, s.model_dump_json()) for s in snaps])

    # ---- lifecycle ----------------------------------------------------------
    def open_findings(self, org: str) -> dict[str, dict[str, Any]]:
        """Findings LODESTAR still considers open, with their stored state."""
        with self._conn() as c:
            rows = c.execute("SELECT finding_id, data, missed_runs, first_seen FROM findings "
                             "WHERE org=? AND resolved_at IS NULL", (org,)).fetchall()
        return {r[0]: {"data": r[1], "missed_runs": r[2] or 0, "first_seen": _dt(r[3])} for r in rows}

    def first_seen_map(self, org: str, ids: list[str]) -> dict[str, datetime]:
        out: dict[str, datetime] = {}
        with self._conn() as c:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                q = f"SELECT finding_id, first_seen FROM findings WHERE org=? AND finding_id IN ({','.join('?' * len(chunk))})"
                for fid, fs in c.execute(q, (org, *chunk)).fetchall():
                    if fs:
                        out[fid] = _dt(fs)
        return out

    def resolution_stats(self, org: str, days: int = 90) -> list[dict[str, Any]]:
        """Findings closed in the window: first_seen, resolved_at, severity, domain, due date (for MTTR / SLA KPIs)."""
        since = (_now() - timedelta(days=days)).isoformat()
        with self._conn() as c:
            # administrative closures (connector removed, alert expired) are not remediation and must not improve MTTR / SLA
            rows = c.execute("SELECT first_seen, resolved_at, data FROM findings WHERE org=? AND resolved_at >= ? "
                             "AND status='resolved' AND COALESCE(resolution, '') NOT LIKE 'source no longer%' "
                             "AND COALESCE(resolution, '') NOT LIKE 'expired%'", (org, since)).fetchall()
        out = []
        for fs, ra, data in rows:
            d = json.loads(data)
            out.append({"first_seen": _dt(fs), "resolved_at": _dt(ra), "severity": d.get("severity"),
                        "domain": d.get("domain"), "due_date": _dt(d.get("due_date")), "type": d.get("finding_type")})
        return out

    # ---- connector state ----------------------------------------------------
    def connector_state(self, org: str, source_key: str) -> dict[str, Any]:
        with self._conn() as c:
            row = c.execute("SELECT cursor, last_success, last_attempt, last_error, items, failures, health, monitor "
                            "FROM connector_state WHERE org=? AND source_key=?", (org, source_key)).fetchone()
        if not row:
            return {}
        return {"cursor": row[0], "last_success": _dt(row[1]), "last_attempt": _dt(row[2]), "last_error": row[3],
                "items": row[4], "failures": int(row[5] or 0), "health": json.loads(row[6]) if row[6] else None,
                "monitor": json.loads(row[7]) if row[7] else {}}

    def all_connector_state(self, org: str) -> dict[str, dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT source_key FROM connector_state WHERE org=?", (org,)).fetchall()
        return {r[0]: self.connector_state(org, r[0]) for r in rows}

    def set_connector_state(self, org: str, source_key: str, *, ok: bool, cursor: str | None = None,
                            error: str | None = None, items: int | None = None, health: str | None = None,
                            at: datetime | None = None) -> None:
        """Record a fetch. `at` is the pipeline's clock (run start) so intervals line up with scheduler ticks;
        `health` is the source's ControlHealth JSON, kept as the last good telemetry for carry-forward."""
        now = _iso(at) if at else _now().isoformat()
        with self._lock, self._conn() as c:
            c.execute("INSERT OR IGNORE INTO connector_state (org, source_key) VALUES (?,?)", (org, source_key))
            if ok:
                c.execute("UPDATE connector_state SET last_success=?, last_attempt=?, last_error=NULL, items=?, failures=0, "
                          "cursor=COALESCE(?, cursor), health=COALESCE(?, health) WHERE org=? AND source_key=?",
                          (now, now, items, cursor, health, org, source_key))
            else:
                c.execute("UPDATE connector_state SET last_attempt=?, last_error=?, failures=COALESCE(failures, 0) + 1 "
                          "WHERE org=? AND source_key=?", (now, (error or "")[:1000], org, source_key))

    def set_monitor_state(self, org: str, source_key: str, monitor: dict[str, Any]) -> None:
        with self._lock, self._conn() as c:
            c.execute("INSERT OR IGNORE INTO connector_state (org, source_key) VALUES (?,?)", (org, source_key))
            c.execute("UPDATE connector_state SET monitor=? WHERE org=? AND source_key=?",
                      (json.dumps(monitor, default=str), org, source_key))

    def record_source_run(self, org: str, source_key: str, status: str, items: int | None = None, warnings: int = 0,
                          at: datetime | None = None) -> None:
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO source_runs (org, source_key, at, status, items, warnings) VALUES (?,?,?,?,?,?)",
                      (org, source_key, _iso(at) if at else _now().isoformat(), status, items, warnings))

    def last_items_at(self, org: str, source_key: str) -> datetime | None:
        """When the source last returned at least one item (silence detection)."""
        with self._conn() as c:
            row = c.execute("SELECT MAX(at) FROM source_runs WHERE org=? AND source_key=? AND items > 0",
                            (org, source_key)).fetchone()
        return _dt(row[0]) if row and row[0] else None

    def source_history(self, org: str, source_key: str, limit: int = 14) -> list[dict[str, Any]]:
        """Most recent fetches of a source, newest first (status ok / failed / no_data)."""
        with self._conn() as c:
            rows = c.execute("SELECT at, status, items, warnings FROM source_runs WHERE org=? AND source_key=? "
                             "ORDER BY at DESC, rowid DESC LIMIT ?", (org, source_key, limit)).fetchall()
        return [{"at": _dt(r[0]), "status": r[1], "items": r[2], "warnings": r[3]} for r in rows]

    # ---- webhook ingestion --------------------------------------------------
    def upsert_webhook(self, domain: str, items: list[dict[str, Any]], org: str = "") -> int:
        now = _now().isoformat()
        with self._lock, self._conn() as c:
            c.executemany("INSERT OR REPLACE INTO webhook_items (org, domain, finding_id, received_at, data) VALUES (?,?,?,?,?)",
                          [(org, domain, it["finding_id"], now, json.dumps(it, default=str)) for it in items])
        return len(items)

    def set_webhook_health(self, domain: str, health: dict[str, Any] | None, org: str = "") -> None:
        now = _now().isoformat()
        with self._lock, self._conn() as c:
            row = c.execute("SELECT data FROM webhook_health2 WHERE org=? AND domain=?", (org, domain)).fetchone()
            data = json.loads(row[0]) if row and row[0] else {}
            if health:
                data.update(health)
            c.execute("INSERT OR REPLACE INTO webhook_health2 (org, domain, received_at, data) VALUES (?,?,?,?)",
                      (org, domain, now, json.dumps(data, default=str)))

    def webhook_health(self, domain: str, org: str = "", include_unscoped: bool = True) -> tuple[datetime | None, dict[str, Any]]:
        """include_unscoped: also read items pushed without an org (single-organisation deployments only)."""
        with self._conn() as c:
            row = c.execute("SELECT received_at, data FROM webhook_health2 WHERE domain=? AND org IN (?, ?) "
                            "ORDER BY received_at DESC LIMIT 1", (domain, org, "" if include_unscoped else org)).fetchone()
        return (_dt(row[0]), json.loads(row[1] or "{}")) if row else (None, {})

    def webhook_findings(self, domain: str, retention_days: int = 30, org: str = "",
                         include_unscoped: bool = True) -> list[dict[str, Any]]:
        since = (_now() - timedelta(days=retention_days)).isoformat()
        with self._conn() as c:
            rows = c.execute("SELECT data FROM webhook_items WHERE domain=? AND org IN (?, ?) AND received_at>=?",
                             (domain, org, "" if include_unscoped else org, since)).fetchall()
        return [json.loads(r[0]) for r in rows]

    # ---- human decisions ----------------------------------------------------
    def decision_state(self, org: str) -> dict[str, dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT decision_id, first_raised, status, choice, role, note, decided_at FROM decisions "
                             "WHERE org=?", (org,)).fetchall()
        return {r[0]: {"first_raised": _dt(r[1]), "status": r[2], "choice": r[3], "role": r[4],
                       "note": r[5], "decided_at": r[6]} for r in rows}

    def register_decisions(self, org: str, ids: list[str], when: datetime) -> None:
        with self._lock, self._conn() as c:
            c.executemany("INSERT OR IGNORE INTO decisions (org, decision_id, first_raised) VALUES (?,?,?)",
                          [(org, i, _iso(when)) for i in ids])

    def record_decision(self, org: str, decision_id: str, status: str, choice: str, role: str, note: str = "") -> None:
        now = _now().isoformat()
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO decisions (org, decision_id, first_raised, status, choice, role, note, decided_at) "
                      "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(org, decision_id) DO UPDATE SET status=excluded.status, "
                      "choice=excluded.choice, role=excluded.role, note=excluded.note, decided_at=excluded.decided_at",
                      (org, decision_id, now, status, choice, role, note, now))

    def escalation_sent(self, org: str, decision_id: str, stage: str) -> bool:
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT OR IGNORE INTO escalations (org, decision_id, stage, sent_at) VALUES (?,?,?,?)",
                            (org, decision_id, stage, _now().isoformat()))
            return cur.rowcount == 0     # True = already sent before

    def escalation_pending(self, org: str, decision_id: str, stage: str) -> bool:
        with self._conn() as c:
            return c.execute("SELECT 1 FROM escalations WHERE org=? AND decision_id=? AND stage=?",
                             (org, decision_id, stage)).fetchone() is None

    # ---- ITSM de-duplication ------------------------------------------------
    def ticket_for(self, org: str, action_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT ref, url, created FROM itsm_tickets WHERE org=? AND action_id=?", (org, action_id)).fetchone()
        return {"ref": row[0], "url": row[1], "created": row[2]} if row else None

    def save_ticket(self, org: str, action_id: str, ref: str, url: str = "") -> None:
        with self._lock, self._conn() as c:
            c.execute("INSERT OR IGNORE INTO itsm_tickets (org, action_id, ref, url, created) VALUES (?,?,?,?,?)",
                      (org, action_id, ref, url, _now().isoformat()))

    # ---- workflow automation queue ------------------------------------------
    _JOB_COLS = ("job_id", "org", "workflow", "step_index", "step", "event", "params", "status", "attempts", "next_at",
                 "last_error", "output", "created", "updated")

    def enqueue_job(self, job_id: str, org: str, workflow: str, step_index: int, step: str, event: dict[str, Any],
                    params: dict[str, Any], at: datetime | None = None) -> bool:
        """Queue one workflow step. Idempotent: a job id already queued (or done) is not queued again.
        Returns True when the job is new."""
        now = _iso(at or _now())
        with self._lock, self._conn() as c:
            cur = c.execute("INSERT OR IGNORE INTO automation_jobs (job_id, org, workflow, step_index, step, event, params, "
                            "status, attempts, next_at, created, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                            (job_id, org, workflow, step_index, step, json.dumps(event, default=str),
                             json.dumps(params, default=str), "queued", 0, now, now, now))
            return cur.rowcount == 1

    def _job(self, row) -> dict[str, Any]:
        d = dict(zip(self._JOB_COLS, row, strict=True))
        for k in ("event", "params", "output"):
            d[k] = json.loads(d[k]) if d[k] else ({} if k != "output" else None)
        return d

    def due_jobs(self, now: datetime | None = None, limit: int = 200, stuck_minutes: int = 30) -> list[dict[str, Any]]:
        """Jobs ready to run: queued, waiting for a retry whose time has come, or 'running' for longer than
        stuck_minutes (the worker died mid-step)."""
        now = now or _now()
        with self._conn() as c:
            rows = c.execute(f"SELECT {', '.join(self._JOB_COLS)} FROM automation_jobs WHERE "
                             "(status IN ('queued', 'retry') AND next_at <= ?) OR (status = 'running' AND updated < ?) "
                             "ORDER BY next_at, created LIMIT ?",
                             (_iso(now), _iso(now - timedelta(minutes=stuck_minutes)), limit)).fetchall()
        return [self._job(r) for r in rows]

    def claim_job(self, job_id: str, now: datetime | None = None, stuck_minutes: int = 30) -> bool:
        """Mark a due job running. False if another worker claimed it first."""
        now = now or _now()
        with self._lock, self._conn() as c:
            cur = c.execute("UPDATE automation_jobs SET status='running', attempts=attempts+1, updated=? WHERE job_id=? "
                            "AND (status IN ('queued', 'retry') OR (status = 'running' AND updated < ?))",
                            (_iso(now), job_id, _iso(now - timedelta(minutes=stuck_minutes))))
            return cur.rowcount == 1

    def finish_job(self, job_id: str, status: str, *, error: str | None = None, output: Any = None,
                   next_at: datetime | None = None) -> None:
        now = _now()
        with self._lock, self._conn() as c:
            c.execute("UPDATE automation_jobs SET status=?, last_error=?, output=?, next_at=COALESCE(?, next_at), updated=? "
                      "WHERE job_id=?", (status, (error or None) and str(error)[:1000],
                                         None if output is None else json.dumps(output, default=str)[:20000],
                                         _iso(next_at), _iso(now), job_id))

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(f"SELECT {', '.join(self._JOB_COLS)} FROM automation_jobs WHERE job_id=?", (job_id,)).fetchone()
        return self._job(row) if row else None

    def list_jobs(self, orgs: list[str] | None = None, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql, args = f"SELECT {', '.join(self._JOB_COLS)} FROM automation_jobs WHERE 1=1", []
        if orgs is not None:
            if not orgs:
                return []
            sql += f" AND org IN ({', '.join('?' for _ in orgs)})"
            args += list(orgs)
        if status:
            sql += " AND status=?"
            args.append(status)
        with self._conn() as c:
            rows = c.execute(sql + " ORDER BY updated DESC LIMIT ?", (*args, limit)).fetchall()
        return [self._job(r) for r in rows]

    def requeue_job(self, job_id: str) -> bool:
        """Put a dead or blocked job back in the queue (an operator fixed the cause)."""
        now = _iso(_now())
        with self._lock, self._conn() as c:
            cur = c.execute("UPDATE automation_jobs SET status='queued', attempts=0, next_at=?, updated=? WHERE job_id=? "
                            "AND status IN ('dead', 'blocked')", (now, now, job_id))
            return cur.rowcount == 1

    def job_counts(self, orgs: list[str] | None = None) -> dict[str, int]:
        sql, args = "SELECT status, COUNT(*) FROM automation_jobs", []
        if orgs is not None:
            if not orgs:
                return {}
            sql += f" WHERE org IN ({', '.join('?' for _ in orgs)})"
            args = list(orgs)
        with self._conn() as c:
            return {r[0]: int(r[1]) for r in c.execute(sql + " GROUP BY status", tuple(args)).fetchall()}

    # ---- audit --------------------------------------------------------------
    def audit(self, actor: str, event: str, details: dict[str, Any] | None = None) -> None:
        with self._lock, self._conn() as c:
            c.execute("INSERT INTO audit (ts, actor, event, details) VALUES (?,?,?,?)",
                      (_now().isoformat(), actor, event, json.dumps(details or {}, default=str)))

    def audit_many(self, entries: list[dict[str, Any]]) -> None:
        with self._lock, self._conn() as c:
            c.executemany("INSERT INTO audit (ts, actor, event, details) VALUES (?,?,?,?)",
                          [(e.get("ts"), e.get("agent"), e.get("event"),
                            json.dumps({k: v for k, v in e.items() if k not in ("ts", "agent", "event")}, default=str))
                           for e in entries])

    def recent_audit(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT ts, actor, event, details FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"ts": r[0], "actor": r[1], "event": r[2], "details": json.loads(r[3])} for r in rows]

    # ---- maintenance --------------------------------------------------------
    def prune(self, *, closed_findings_days: int = 400, webhook_days: int = 60, audit_days: int = 400,
              snapshot_days: int = 800, source_runs_days: int = 30, automation_days: int = 30) -> dict[str, int]:
        now = _now()
        out = {}
        with self._lock, self._conn() as c:
            out["findings"] = c.execute("DELETE FROM findings WHERE resolved_at IS NOT NULL AND resolved_at < ?",
                                        ((now - timedelta(days=closed_findings_days)).isoformat(),)).rowcount
            out["webhook_items"] = c.execute("DELETE FROM webhook_items WHERE received_at < ?",
                                             ((now - timedelta(days=webhook_days)).isoformat(),)).rowcount
            out["audit"] = c.execute("DELETE FROM audit WHERE ts < ?", ((now - timedelta(days=audit_days)).isoformat(),)).rowcount
            out["snapshots"] = c.execute("DELETE FROM snapshots WHERE date < ?",
                                         ((now - timedelta(days=snapshot_days)).date().isoformat(),)).rowcount
            out["source_runs"] = c.execute("DELETE FROM source_runs WHERE at < ?",
                                           ((now - timedelta(days=source_runs_days)).isoformat(),)).rowcount
            out["automation_jobs"] = c.execute("DELETE FROM automation_jobs WHERE status IN ('done', 'skipped', 'blocked') "
                                               "AND updated < ?",
                                               ((now - timedelta(days=automation_days)).isoformat(),)).rowcount
        return out

    def backup(self, dest: Path | str) -> Path:
        """Consistent online backup (safe while the API and scheduler are running). SQLite only: PostgreSQL is
        backed up by the managed service (point-in-time restore) or pg_dump."""
        if self.pg:
            raise StoreError("PostgreSQL is backed up by the database service (point-in-time restore) or pg_dump, "
                             "not by `lodestar backup`")
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        src, dst = sqlite3.connect(self.path, timeout=30), sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        return dest

    def ping(self) -> bool:
        with self._conn() as c:
            return c.execute("SELECT 1").fetchone()[0] == 1
