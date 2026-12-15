"""The limited application login (lodestar db-migrate) on a real PostgreSQL server.

Needs an administrator URL: LODESTAR_TEST_DATABASE_ADMIN_URL=postgresql://admin:pw@127.0.0.1:5432/postgres
(CI's `cloud` job and scripts/real-services.sh set it). Each test works in its own throw-away database.
"""
from __future__ import annotations

import os
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

ADMIN = os.environ.get("LODESTAR_TEST_DATABASE_ADMIN_URL", "")
pytestmark = pytest.mark.skipif(not ADMIN, reason="set LODESTAR_TEST_DATABASE_ADMIN_URL to a PostgreSQL administrator")


def _with(url: str, *, user: str | None = None, password: str | None = None, db: str | None = None) -> str:
    u = urlsplit(url)
    netloc = u.netloc.split("@", 1)[-1]
    if user is not None:
        netloc = f"{user}:{password}@{netloc}"
    else:
        netloc = u.netloc
    return urlunsplit((u.scheme, netloc, f"/{db}" if db else u.path, u.query, u.fragment))


@pytest.fixture
def db(monkeypatch):
    import psycopg
    name = "lodestar_login_" + uuid.uuid4().hex[:8]
    app_user = "lodestar_app_" + uuid.uuid4().hex[:6]
    with psycopg.connect(ADMIN, autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{name}"')
    admin = _with(ADMIN, db=name)
    yield {"admin": admin, "app_user": app_user, "app": _with(admin, user=app_user, password="app-secret-1")}
    from lodestar.store import close_pools
    close_pools()
    with psycopg.connect(ADMIN, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        c.execute(f'DROP ROLE IF EXISTS "{app_user}"')


def test_migrate_then_the_app_runs_with_dml_only(db, tmp_path, monkeypatch):
    import psycopg

    from lodestar.config import load_settings
    from lodestar.dbsetup import login_privileges, migrate
    from lodestar.demo.generator import generate
    from lodestar.orchestrator import Orchestrator
    from lodestar.store import Store
    res = migrate(db["admin"], db["app_user"], "app-secret-1")
    assert res.created and res.schema_version >= 3

    # the whole pipeline, saved and read back, under the limited login
    from conftest import AS_OF
    generate("banking", tmp_path, AS_OF, history_days=10)
    s = load_settings(overrides={"mode": "demo", "demo": {"dataset": str(tmp_path / "banking.json")}})
    store = Store(db["app"])
    out = Orchestrator(s, store=store).run()
    assert store.latest_result(out.org_name) is not None and store.open_findings(out.org_name)
    priv = login_privileges(db["app"])
    assert priv["limited"], priv

    with psycopg.connect(db["app"], autocommit=True) as c:
        for stmt in ("CREATE TABLE x (a int)", "DROP TABLE findings", "ALTER TABLE findings ADD COLUMN y int",
                     "CREATE ROLE intruder", "TRUNCATE audit"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(stmt)

    # the administrator is reported as more than the app needs
    admin = login_privileges(db["admin"])
    assert not admin["limited"] and any("owns" in e for e in admin["extra"])


def test_rerun_is_idempotent_and_rotates_the_password(db):
    import psycopg

    from lodestar.dbsetup import migrate
    migrate(db["admin"], db["app_user"], "app-secret-1")
    again = migrate(db["admin"], db["app_user"], "rotated-secret-2")
    assert not again.created
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(db["app"]).close()                         # old password no longer works
    psycopg.connect(_with(db["app"], user=db["app_user"], password="rotated-secret-2")).close()


def test_app_login_refuses_to_run_on_an_old_schema(db):
    import psycopg

    from lodestar.dbsetup import migrate
    from lodestar.store import Store, StoreError, close_pools
    migrate(db["admin"], db["app_user"], "app-secret-1")
    close_pools()
    with psycopg.connect(db["admin"], autocommit=True) as c:      # pretend a newer release added a migration
        c.execute("DELETE FROM schema_version WHERE version = (SELECT MAX(version) FROM schema_version)")
    with pytest.raises(StoreError, match="db-migrate"):
        Store(db["app"])
    close_pools()
    migrate(db["admin"], db["app_user"], "app-secret-1")          # the job brings it up to date
    Store(db["app"]).ping()


def test_same_login_for_both_is_refused(db):
    from lodestar.config import ConfigError
    from lodestar.dbsetup import migrate
    admin_user = urlsplit(db["admin"]).username
    with pytest.raises(ConfigError, match="its own login"):
        migrate(db["admin"], admin_user, "x")


def test_cli_reads_the_same_settings_as_the_templates(db, monkeypatch, capsys):
    from lodestar.cli import main
    u = urlsplit(db["admin"])
    monkeypatch.setenv("LODESTAR_DB_HOST", u.hostname)
    monkeypatch.setenv("LODESTAR_DB_PORT", str(u.port or 5432))
    monkeypatch.setenv("LODESTAR_DB_NAME", u.path.lstrip("/"))
    monkeypatch.setenv("LODESTAR_DB_SSLMODE", "disable")
    monkeypatch.setenv("LODESTAR_DB_ADMIN_USER", u.username)
    monkeypatch.setenv("LODESTAR_DB_ADMIN_PASSWORD", u.password or "")
    monkeypatch.setenv("LODESTAR_DB_USER", db["app_user"])
    monkeypatch.setenv("LODESTAR_DB_PASSWORD", "app-secret-1")
    assert main(["db-migrate"]) == 0
    assert "SELECT, INSERT, UPDATE, DELETE only" in capsys.readouterr().out
    monkeypatch.delenv("LODESTAR_DB_PASSWORD")
    assert main(["db-migrate"]) == 2                               # no application password: refused, nothing changed



def test_tasks_starting_together_all_succeed(db):
    """Two ECS tasks or Helm retries can run db-migrate at the same moment: none of them may fail."""
    import subprocess
    import sys

    from lodestar.dbsetup import login_privileges
    env = {**os.environ, "LODESTAR_DATABASE_ADMIN_URL": db["admin"], "LODESTAR_DB_USER": db["app_user"],
           "LODESTAR_DB_PASSWORD": "app-secret-1", "LODESTAR_NO_DOTENV": "1"}
    procs = [subprocess.Popen([sys.executable, "-m", "lodestar", "db-migrate"], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) for _ in range(4)]
    outs = [p.communicate(timeout=120)[0] for p in procs]
    assert [p.returncode for p in procs] == [0, 0, 0, 0], outs
    assert sum("created" in o for o in outs) == 1 and sum("updated" in o for o in outs) == 3
    assert login_privileges(db["app"])["limited"]


def _subprocess_migrate(admin_url: str, app_user: str, password: str):
    import subprocess
    import sys
    env = dict(os.environ, LODESTAR_DATABASE_ADMIN_URL=admin_url, LODESTAR_DB_USER=app_user,
               LODESTAR_DB_PASSWORD=password, LODESTAR_NO_DOTENV="1")
    return subprocess.run([sys.executable, "-m", "lodestar", "db-migrate"], env=env, capture_output=True, text=True)


def test_managed_cloud_administrator_that_is_not_a_superuser():
    """RDS, Azure Flexible Server and Cloud SQL give you an administrator with CREATEROLE, not a superuser.
    db-migrate must work for it on every deployment, not only the first, and must explain a login it cannot change."""
    import psycopg
    tag = uuid.uuid4().hex[:6]
    name, adm, app, other = f"lodestar_mc_{tag}", f"mc_admin_{tag}", f"mc_app_{tag}", f"mc_other_{tag}"
    with psycopg.connect(ADMIN, autocommit=True) as c:
        c.execute(f"CREATE ROLE {adm} LOGIN CREATEROLE PASSWORD 'admin-pw'")
        c.execute(f'CREATE DATABASE "{name}" OWNER {adm}')
        c.execute(f"CREATE ROLE {other} LOGIN PASSWORD 'x'")          # made by someone else, like a cloud API
    admin = _with(ADMIN, user=adm, password="admin-pw", db=name)
    try:
        first = _subprocess_migrate(admin, app, "app-pw-1")
        assert first.returncode == 0, first.stderr
        assert "created" in first.stdout
        second = _subprocess_migrate(admin, app, "app-pw-2")      # every later deployment
        assert second.returncode == 0, second.stderr
        assert "updated" in second.stdout
        with psycopg.connect(_with(admin, user=app, password="app-pw-2"), autocommit=True) as c:
            assert c.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetchone()[0] > 0
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute("CREATE TABLE nope (x int)")
        refused = _subprocess_migrate(admin, other, "y")
        assert refused.returncode == 2
        assert "WITH ADMIN OPTION" in refused.stderr and "LODESTAR_DB_USER" in refused.stderr
    finally:
        from lodestar.store import close_pools
        close_pools()
        with psycopg.connect(ADMIN, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
            for r in (app, other, adm):
                c.execute(f"DROP ROLE IF EXISTS {r}")
