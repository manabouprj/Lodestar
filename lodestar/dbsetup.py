"""PostgreSQL with two logins: an administrator that owns and migrates the schema, and a limited application login.

    lodestar db-migrate          run as a one-off job (Compose service, Kubernetes Job, ECS / Container Apps /
                                 Cloud Run job) with the administrator login, before the API and scheduler start

What it does, every time (it is idempotent, and safe to run on every deployment):

1. applies LODESTAR's schema migrations as the administrator, so the administrator owns every table;
2. creates the application login if it does not exist, or resets its password to the one the application uses
   (so rotating the secret and re-running the job is the whole rotation);
3. gives the application login exactly what the running app needs: CONNECT on the database, USAGE on the schema,
   SELECT / INSERT / UPDATE / DELETE on the tables and USAGE / SELECT on the sequences. Nothing else: it cannot
   create, alter or drop tables, create roles or databases, or read any other database on the server.

The API and scheduler then connect as the application login. If they find the schema older than the release, they
stop with a message that says to run this job, instead of trying (and failing) to change the schema themselves.

Settings (environment, the same names the cloud templates and Helm chart set):

  administrator   LODESTAR_DATABASE_ADMIN_URL=postgresql://admin:pw@host:5432/lodestar?sslmode=require
                  or LODESTAR_DB_ADMIN_USER + LODESTAR_DB_ADMIN_PASSWORD with LODESTAR_DB_HOST / _PORT / _NAME / _SSLMODE
  application     LODESTAR_DB_USER (default lodestar_app) + LODESTAR_DB_PASSWORD, or the user and password in
                  LODESTAR_DATABASE_URL
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from .config import ConfigError

DEFAULT_APP_USER = "lodestar_app"
_ROLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _from_parts(user: str, password: str) -> str:
    env = os.environ.get
    if not env("LODESTAR_DB_HOST"):
        raise ConfigError("set LODESTAR_DB_HOST (or a full LODESTAR_DATABASE_ADMIN_URL)")
    auth = quote(user, safe="") + (":" + quote(password, safe="") if password else "")
    return (f"postgresql://{auth}@{env('LODESTAR_DB_HOST')}:{env('LODESTAR_DB_PORT', '5432')}/"
            f"{quote(env('LODESTAR_DB_NAME', 'lodestar'), safe='')}?sslmode={env('LODESTAR_DB_SSLMODE', 'require')}")


def admin_url() -> str:
    url = os.environ.get("LODESTAR_DATABASE_ADMIN_URL", "").strip()
    if url:
        return url
    user = os.environ.get("LODESTAR_DB_ADMIN_USER", "").strip()
    if not user:
        raise ConfigError("db-migrate needs the administrator login: LODESTAR_DATABASE_ADMIN_URL, or "
                          "LODESTAR_DB_ADMIN_USER and LODESTAR_DB_ADMIN_PASSWORD with LODESTAR_DB_HOST")
    return _from_parts(user, os.environ.get("LODESTAR_DB_ADMIN_PASSWORD", ""))


def app_login() -> tuple[str, str]:
    """(user, password) the application connects with."""
    user = os.environ.get("LODESTAR_DB_USER", "").strip()
    password = os.environ.get("LODESTAR_DB_PASSWORD", "")
    url = os.environ.get("LODESTAR_DATABASE_URL", "").strip()
    if url and not (user and password):
        u = urlsplit(url)
        user = user or unquote(u.username or "")
        password = password or unquote(u.password or "")
    user = user or DEFAULT_APP_USER
    if not _ROLE_RE.match(user):
        raise ConfigError(f"application login '{user}': use lower-case letters, digits and _ (max 63)")
    if not password:
        raise ConfigError("set LODESTAR_DB_PASSWORD (the application login's password) before running db-migrate")
    return user, password


@dataclass
class MigrateResult:
    admin_user: str
    app_user: str
    created: bool
    schema_version: int
    notes: list[str] = field(default_factory=list)


MIGRATE_LOCK = 0x10D357A3          # pg_advisory_lock key for the login set-up (the schema migration uses ...A2)


def migrate(admin: str, app_user: str, app_password: str) -> MigrateResult:
    """Migrate the schema as `admin` and grant `app_user` the run-time privileges only."""
    import psycopg
    from psycopg import sql

    from .store import Store, close_pools
    store = Store(admin)                               # applies every pending migration as the administrator
    version = store.schema_version()
    close_pools()
    notes: list[str] = []
    with psycopg.connect(admin, autocommit=True) as c:
        # several tasks or pods may start at once: one sets the login up, the others wait and then repeat it
        c.execute("SELECT pg_advisory_lock(%s)", (MIGRATE_LOCK,))
        try:
            return _grant(c, sql, psycopg, app_user, app_password, version, notes)
        finally:
            c.execute("SELECT pg_advisory_unlock(%s)", (MIGRATE_LOCK,))


def _grant(c, sql, psycopg, app_user: str, app_password: str, version: int, notes: list[str]) -> MigrateResult:
    """Create or update the application login and give it run-time rights only (caller holds MIGRATE_LOCK)."""
    me, db, schema = c.execute("SELECT current_user, current_database(), current_schema()").fetchone()
    if me == app_user:
        raise ConfigError(f"the administrator and application logins are both '{me}': give the application "
                          f"its own login (LODESTAR_DB_USER, default {DEFAULT_APP_USER})")
    role = sql.Identifier(app_user)
    exists = c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (app_user,)).fetchone() is not None
    if exists:
        # Only LOGIN and PASSWORD here: on managed PostgreSQL the administrator is not a superuser, and PostgreSQL
        # refuses NOSUPERUSER / NOCREATEDB / NOREPLICATION from a non-superuser even when nothing would change.
        try:
            c.execute(sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(role, sql.Literal(app_password)))
        except psycopg.errors.InsufficientPrivilege as exc:
            raise ConfigError(
                f"login '{me}' is not allowed to change the existing login '{app_user}' (PostgreSQL 16 and later "
                f"only let a role's creator, or a role granted it WITH ADMIN OPTION, change it). Either run "
                f"GRANT {app_user} TO {me} WITH ADMIN OPTION as the role that created it, or set LODESTAR_DB_USER "
                f"to a new name so db-migrate creates a fresh login") from exc
        attrs = c.execute("""SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
                             FROM pg_roles WHERE rolname = %s""", (app_user,)).fetchone()
        for on, attr in zip(attrs, ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS"), strict=True):
            if on:
                try:
                    c.execute(sql.SQL("ALTER ROLE {} WITH " + attr).format(role))
                    notes.append(f"set {attr} on {app_user}")
                except psycopg.Error as exc:
                    notes.append(f"could not set {attr} on {app_user} ({exc.sqlstate}): do it as a superuser")
    else:
        c.execute(sql.SQL("CREATE ROLE {} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}")
                  .format(role, sql.Literal(app_password)))
    # Cloud SQL puts users created through its API in cloudsqlsuperuser; RDS can add rds_superuser. Drop any
    # such membership the administrator is able to drop, and report the ones it cannot.
    for (granted,) in c.execute("""SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
                                   JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = %s""", (app_user,)).fetchall():
        try:
            c.execute(sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(granted), role))
            notes.append(f"removed {app_user} from role {granted}")
        except psycopg.Error as exc:
            notes.append(f"could not remove {app_user} from role {granted} ({exc.sqlstate}): do it as a superuser")
    s = sql.Identifier(schema)
    for stmt in (
        sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(db)),
        sql.SQL("REVOKE CREATE ON SCHEMA {} FROM PUBLIC").format(s),
        sql.SQL("GRANT CONNECT, TEMPORARY ON DATABASE {} TO {}").format(sql.Identifier(db), role),
        sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(s, role),
        sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(s, role),
        sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {} TO {}").format(s, role),
        sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {} TO {}").format(s, role),
        sql.SQL("ALTER DEFAULT PRIVILEGES IN SCHEMA {} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {}").format(s, role),
        sql.SQL("ALTER DEFAULT PRIVILEGES IN SCHEMA {} GRANT USAGE, SELECT ON SEQUENCES TO {}").format(s, role),
    ):
        c.execute(stmt)
    owned = [t for (t,) in c.execute("SELECT tablename FROM pg_tables WHERE schemaname = %s AND tableowner = %s",
                                     (schema, app_user)).fetchall()]
    if owned:          # set up by the v2.5 least-privilege.sql, where the application owned its tables
        try:
            for t in owned:
                c.execute(sql.SQL("ALTER TABLE {}.{} OWNER TO {}").format(s, sql.Identifier(t), sql.Identifier(me)))
            notes.append(f"moved {len(owned)} table(s) from {app_user} to {me}")
        except psycopg.Error as exc:
            notes.append(f"{len(owned)} table(s) still owned by {app_user} ({exc.sqlstate}): run "
                         f"REASSIGN OWNED BY {app_user} TO {me} as a superuser")
    return MigrateResult(admin_user=me, app_user=app_user, created=not exists, schema_version=version, notes=notes)


def login_privileges(url: str) -> dict[str, Any]:
    """What the login in `url` can do beyond running LODESTAR (for doctor): administrator-like attributes and
    ownership of the schema's tables."""
    import psycopg
    with psycopg.connect(url, autocommit=True) as c:
        row = c.execute("""SELECT current_user, rolsuper, rolcreaterole, rolcreatedb,
                                  has_schema_privilege(current_schema(), 'CREATE'),
                                  (SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                                     AND tableowner = current_user)
                           FROM pg_roles WHERE rolname = current_user""").fetchone()
        member = [r for (r,) in c.execute("""SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
                     JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = current_user""").fetchall()]
    user, sup, createrole, createdb, create_schema, owns = row
    extra = [name for name, on in (("superuser", sup), ("create roles", createrole), ("create databases", createdb),
                                   ("create tables", create_schema), (f"owns {owns} table(s)", owns)) if on]
    extra += [f"member of {m}" for m in member]
    return {"user": user, "extra": extra, "limited": not extra}
