"""Platform configuration loader.

* YAML file (default config/lodestar.yaml, override with LODESTAR_CONFIG)
* `${ENV_VAR}` references are resolved at load time
* Secrets must NEVER be literal in YAML: any key containing secret/password/
  token/api_key/client_secret must be an env reference, otherwise load fails.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import Domain
from .scoring import ScoringConfig

ROOT = Path(__file__).resolve().parent.parent
ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")
SECRET_KEY_RE = re.compile(r"(secret|password|token|api_key|apikey|access_key|private_key|webhook_url|workflow_url|database_url)",
                           re.I)

NOT_SECRET_RE = re.compile(r"(max_tokens|_tokens_|token_url|token_endpoint)", re.I)   # counts and public endpoints


class ConfigError(ValueError):
    pass


def _resolve_env(value: Any, path: str = "") -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            child = f"{path}.{k}" if path else str(k)
            if SECRET_KEY_RE.search(str(k)) and not NOT_SECRET_RE.search(str(k)) and isinstance(v, str) and v \
                    and not ENV_RE.fullmatch(v.strip()):
                raise ConfigError(
                    f"Literal secret found at '{child}'. Use an environment reference like ${{MY_SECRET}}."
                )
            out[k] = _resolve_env(v, child)
        return out
    if isinstance(value, list):
        return [_resolve_env(v, path) for v in value]
    if isinstance(value, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    return value


def _minutes(v: Any, where: str) -> int | None:
    if v is None or v == "":
        return None
    try:
        n = int(v)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"connectors.{where}.interval_minutes must be a whole number of minutes") from exc
    if n < 0:
        raise ConfigError(f"connectors.{where}.interval_minutes must be >= 0")
    return n


@dataclass
class ConnectorConfig:
    domain: Domain
    enabled: bool = True
    adapter: str = "mock"
    product: str = ""
    settings: dict[str, Any] = field(default_factory=dict)
    # several sources for one domain (e.g. threat_intel: TAXII + MISP + CSAF + mailbox)
    sources: list[dict[str, Any]] = field(default_factory=list)
    # minimum minutes between fetches; None = the domain's default cadence under the scheduler
    # (DEFAULT_CADENCE_MINUTES), 0 = every pipeline run
    interval_minutes: int | None = None
    expect: dict[str, Any] = field(default_factory=dict)   # ingestion sanity expectations (docs/INGESTION_OPERATIONS.md)


@dataclass
class Settings:
    org_name: str
    vertical: str
    mode: str
    deployment_phase: int
    sqlite_path: Path
    demo_dataset: Path | None
    assets_path: Path | None
    reports_dir: Path
    connectors: dict[Domain, ConnectorConfig]
    scoring: ScoringConfig
    llm: dict[str, Any]
    itsm: dict[str, Any]
    raw: dict[str, Any]
    chatops: dict[str, Any] = field(default_factory=dict)
    database_url: str | None = None      # PostgreSQL (cloud); None = the SQLite file at sqlite_path
    reports_publish_url: str | None = None   # s3:// az:// gs:// (or a folder): every written report is copied there

    def path(self, p: str | Path) -> Path:
        p = Path(p)
        return p if p.is_absolute() else ROOT / p

    @property
    def org_key(self) -> str:
        """URL-safe tenant key (?org=...), derived from org.name."""
        return slugify(self.org_name)


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")


def deep_merge(base: dict[str, Any], over: dict[str, Any], replace: tuple[str, ...] = ()) -> dict[str, Any]:
    out = dict(base)
    for k, v in (over or {}).items():
        if k in replace or not (isinstance(v, dict) and isinstance(out.get(k), dict)):
            out[k] = v
        else:
            out[k] = deep_merge(out[k], v)
    return out


_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")


def load_secret_files() -> int:
    """Secrets mounted as files instead of environment variables (never overriding a variable already set):

    * NAME_FILE=/path   ->  NAME = contents of that file   (Docker / Compose secrets, Cloud Run secret volumes),
                            for LODESTAR_* names and names that look like secrets (…_TOKEN, …_PASSWORD, …_KEY, …),
                            so unrelated variables such as PIP_CONFIG_FILE are left alone
    * LODESTAR_SECRETS_DIR=/mnt/secrets  ->  every file whose name is an env-var name, e.g. a Kubernetes Secret
      volume or the Secrets Store CSI driver (Azure Key Vault, AWS Secrets Manager, GCP Secret Manager, Vault).

    Keeps secrets out of `docker inspect`, the process environment of sibling containers and crash dumps.
    Returns the number of variables set."""
    n = 0
    for key, ref in list(os.environ.items()):
        if not key.endswith("_FILE") or key == "_FILE":
            continue
        name = key[:-5]
        if not _ENV_NAME_RE.match(name) or os.environ.get(name):
            continue
        if not (name.startswith("LODESTAR_") or SECRET_KEY_RE.search(name) or name.endswith("_KEY")):
            continue
        try:
            os.environ[name] = Path(ref).read_text(encoding="utf-8").strip()
            n += 1
        except OSError as exc:
            raise ConfigError(f"{key} points to {ref}, which cannot be read ({type(exc).__name__})") from exc
    folder = os.environ.get("LODESTAR_SECRETS_DIR")
    if folder and Path(folder).is_dir():
        for f in sorted(Path(folder).iterdir()):
            if f.is_file() and _ENV_NAME_RE.match(f.name) and not os.environ.get(f.name):
                os.environ[f.name] = f.read_text(encoding="utf-8").strip()
                n += 1
    return n


def load_dotenv(path: Path | None = None) -> int:
    """Load KEY=VALUE pairs from .env (repo root) without overriding variables already set.
    Lets Windows / local runs use the same .env file as docker compose. Returns number loaded.
    Mounted secret files (NAME_FILE, LODESTAR_SECRETS_DIR) are loaded first - see load_secret_files()."""
    load_secret_files()
    p = path or (ROOT / ".env")
    if os.environ.get("LODESTAR_NO_DOTENV") or not p.exists():
        return 0
    n = 0
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip().removeprefix("export ").strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        else:                                   # inline comment, as docker compose reads it: "KEY=   # note"
            val = re.split(r"(?:^|\s)#", val, maxsplit=1)[0].strip()
        if key and key not in os.environ and val != "":
            os.environ[key] = val
            n += 1
    return n


def config_path(path: str | Path | None = None) -> Path:
    cfg_path = Path(path or os.environ.get("LODESTAR_CONFIG", ROOT / "config" / "lodestar.yaml"))
    return cfg_path if cfg_path.is_absolute() else ROOT / cfg_path


def read_raw(path: str | Path | None = None) -> dict[str, Any]:
    cfg_path = config_path(path)
    if not cfg_path.exists():
        raise ConfigError(f"Config file not found: {cfg_path}")
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{cfg_path.name} is not valid YAML: {exc}") from exc
    raw["_path"] = str(cfg_path)
    return raw


def load_settings(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> Settings:
    load_dotenv()
    raw = read_raw(path)
    for k, v in (overrides or {}).items():
        raw[k] = v
    return settings_from_raw(raw)


DEPLOYMENT_KEYS = {"mode", "security", "chatops", "storage", "tenants", "ops", "demo"}


def tenant_files(base_raw: dict[str, Any]) -> list[Path]:
    tdir = (base_raw.get("tenants") or {}).get("dir", "config/tenants")
    p = Path(tdir) if Path(tdir).is_absolute() else ROOT / tdir
    return sorted(x for x in p.glob("*.yaml") if not x.name.startswith(("_", "example"))) if p.is_dir() else []


def load_tenants(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> list[Settings]:
    """Every organisation this deployment serves.

    Single organisation: just config/lodestar.yaml.
    Several (group companies, an MSSP, a regulator's sector view): one file per organisation in
    config/tenants/*.yaml. Each file is deep-merged over lodestar.yaml (so shared settings such as
    scoring, chatops and llm are written once) EXCEPT `connectors`, which each tenant declares in full.
    Storage is shared (all tables are org-scoped); use separate deployments if regulation requires
    physical separation."""
    load_dotenv()
    base = read_raw(path)
    for k, v in (overrides or {}).items():
        base[k] = v
    files = tenant_files(base)
    if not files or base.get("mode", "demo") == "demo":
        return [settings_from_raw(base)]
    out, keys = [], set()
    for f in files:
        try:
            over = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"{f.name} is not valid YAML: {exc}") from exc
        if not (over.get("org") or {}).get("name"):
            raise ConfigError(f"{f.name}: org.name is required for a tenant")
        shared = sorted(k for k in over if k in DEPLOYMENT_KEYS)
        if shared:      # access control, storage and chat routing are deployment-wide: a tenant must not weaken them
            raise ConfigError(f"{f.name}: {shared} can only be set in {Path(base['_path']).name}, not in a tenant file")
        raw = deep_merge(base, over, replace=("connectors",))
        raw["_path"], raw["_tenant_file"] = base["_path"], str(f)
        s = settings_from_raw(raw)
        if s.org_key in keys:
            raise ConfigError(f"{f.name}: duplicate tenant key '{s.org_key}'")
        keys.add(s.org_key)
        out.append(s)
    return out


def _database_url(raw: dict[str, Any]) -> str | None:
    """storage.database_url (an ${ENV} reference) or env LODESTAR_DATABASE_URL; must be a PostgreSQL URL."""
    url = str((raw.get("storage") or {}).get("database_url") or os.environ.get("LODESTAR_DATABASE_URL") or "").strip()
    if not url and os.environ.get("LODESTAR_DB_HOST"):
        url = _database_url_from_parts()
    if not url:
        return None
    if url.split("://", 1)[0] not in ("postgres", "postgresql"):
        raise ConfigError("storage.database_url / LODESTAR_DATABASE_URL must be a postgresql:// URL "
                          "(leave it empty to use the SQLite file at storage.sqlite_path)")
    return url


GENERATED_SECRETS = ("LODESTAR_API_KEYS", "LODESTAR_SESSION_SECRET", "LODESTAR_WEBHOOK_SECRET", "LODESTAR_METRICS_TOKEN")


def is_example_secret(value: str | None) -> bool:
    """True for the published placeholders in .env.example ("change-me-..."), which anyone can read."""
    return "change-me" in (value or "").lower()


def example_secrets(env: dict[str, str] | None = None) -> list[str]:
    """Names of LODESTAR's own secrets that still hold a .env.example placeholder."""
    env = os.environ if env is None else env
    return [k for k in GENERATED_SECRETS if is_example_secret(env.get(k))]


def _database_url_from_parts() -> str:
    """Build the URL from LODESTAR_DB_HOST / _PORT / _NAME / _USER / _PASSWORD / _SSLMODE. Cloud secret stores
    (AWS RDS managed master secret, Key Vault) hand out the password on its own, often with characters that
    must be escaped inside a URL."""
    from urllib.parse import quote
    env = os.environ.get
    user, pw = env("LODESTAR_DB_USER", "lodestar_app"), env("LODESTAR_DB_PASSWORD", "")  # see dbsetup
    auth = quote(user, safe="") + (":" + quote(pw, safe="") if pw else "")
    return (f"postgresql://{auth}@{env('LODESTAR_DB_HOST')}:{env('LODESTAR_DB_PORT', '5432')}/"
            f"{quote(env('LODESTAR_DB_NAME', 'lodestar'), safe='')}?sslmode={env('LODESTAR_DB_SSLMODE', 'require')}")


def settings_from_raw(raw: dict[str, Any]) -> Settings:
    raw = _resolve_env(raw)

    org = raw.get("org", {})
    mode = raw.get("mode", "demo")
    if mode not in {"demo", "live"}:
        raise ConfigError("mode must be 'demo' or 'live'")
    phase = int(raw.get("deployment_phase", 1))
    if phase not in range(0, 5):
        raise ConfigError("deployment_phase must be 0-4")

    connectors: dict[Domain, ConnectorConfig] = {}
    for key, c in (raw.get("connectors") or {}).items():
        try:
            d = Domain(key)
        except ValueError as exc:
            raise ConfigError(f"Unknown connector domain '{key}'") from exc
        c = c or {}
        connectors[d] = ConnectorConfig(
            domain=d, enabled=bool(c.get("enabled", True)), adapter=c.get("adapter", "mock"),
            product=c.get("product", ""), settings=c.get("settings") or {},
            sources=[{"adapter": x.get("adapter", "mock"), "product": x.get("product", ""), "settings": x.get("settings") or {},
                      "interval_minutes": _minutes(x.get("interval_minutes", c.get("interval_minutes")), f"{key}.sources"),
                      "expect": {**(c.get("expect") or {}), **(x.get("expect") or {})}}
                     for x in (c.get("sources") or [])],
            interval_minutes=_minutes(c.get("interval_minutes"), key),
            expect=dict(c.get("expect") or {}),
        )

    sc = raw.get("scoring") or {}
    scoring = ScoringConfig(**{k: v for k, v in sc.items() if k in ScoringConfig.__dataclass_fields__})
    scoring.validate()

    def opt_path(v: str | None) -> Path | None:
        if not v:
            return None
        p = Path(v)
        return p if p.is_absolute() else ROOT / p

    return Settings(
        org_name=org.get("name", "Unnamed Org"),
        vertical=org.get("vertical", "_default"),
        mode=mode,
        deployment_phase=phase,
        sqlite_path=opt_path((raw.get("storage") or {}).get("sqlite_path", "data/lodestar.db")),
        database_url=_database_url(raw),
        demo_dataset=opt_path((raw.get("demo") or {}).get("dataset")),
        assets_path=opt_path((raw.get("assets") or {}).get("path")),
        reports_dir=opt_path((raw.get("reporting") or {}).get("output_dir", "reports")),
        reports_publish_url=((raw.get("reporting") or {}).get("publish_url") or None),
        connectors=connectors,
        scoring=scoring,
        llm=raw.get("llm") or {"provider": "none"},
        itsm=raw.get("itsm") or {"provider": "none", "dry_run": True},
        raw=raw,
        chatops=raw.get("chatops") or {},
    )
