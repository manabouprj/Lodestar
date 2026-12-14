import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
AS_OF = datetime(2026, 10, 1, 2, 0, tzinfo=timezone.utc)

# Run the whole suite against PostgreSQL: LODESTAR_TEST_DATABASE_URL=postgresql://user@host:5432/db pytest
# Every SQLite path a test opens becomes its own PostgreSQL schema, so tests stay isolated.
PG_TEST_URL = os.environ.get("LODESTAR_TEST_DATABASE_URL", "")
if PG_TEST_URL:
    import psycopg

    from lodestar import store as _store

    _orig_init = _store.Store.__init__

    def _pg_init(self, path, keep_runs=5):
        if not _store.is_postgres_url(path):
            schema = "t_" + hashlib.sha1(str(Path(path).resolve()).encode()).hexdigest()[:20]
            with psycopg.connect(PG_TEST_URL, autocommit=True) as c:
                c.execute(f"CREATE SCHEMA IF NOT EXISTS {schema}")
            path = f"{PG_TEST_URL}{'&' if '?' in PG_TEST_URL else '?'}options=-csearch_path%3D{schema}"
        _orig_init(self, path, keep_runs)

    _store.Store.__init__ = _pg_init

sqlite_only = pytest.mark.skipif(bool(PG_TEST_URL), reason="opens the SQLite file directly")


@pytest.fixture(scope="session")
def demo_dir(tmp_path_factory):
    from lodestar.demo.generator import generate
    d = tmp_path_factory.mktemp("demo")
    for v in ("banking", "power_utilities"):
        generate(v, d, AS_OF, history_days=45)
    return d


@pytest.fixture(scope="session")
def banking_result(demo_dir, tmp_path_factory):
    from lodestar.config import load_settings
    from lodestar.orchestrator import Orchestrator
    from lodestar.store import Store
    s = load_settings(overrides={"mode": "demo", "demo": {"dataset": str(demo_dir / "banking.json")}})
    store = Store(tmp_path_factory.mktemp("db") / "t.db")
    return Orchestrator(s, store=store).run()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("LODESTAR_API_KEYS", "LODESTAR_WEBHOOK_SECRET", "LODESTAR_H1_WEBHOOK_SECRET", "ANTHROPIC_API_KEY",
              "LODESTAR_DATABASE_URL", "LODESTAR_LLM_PROVIDER", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_FOUNDRY_RESOURCE",
              "ANTHROPIC_FOUNDRY_BASE_URL", "AWS_BEARER_TOKEN_BEDROCK", "LODESTAR_LLM_MODEL", "LODESTAR_DB_HOST",
              "LODESTAR_DB_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LODESTAR_FILE_SETTLE_SECONDS", "0")
    monkeypatch.setenv("LODESTAR_SESSION_SECRET", "test-session-secret-0123456789abcdef")      # tests write exports and read them at once


from test_api_and_config import client  # noqa: E402,F401  (shared API fixture)
