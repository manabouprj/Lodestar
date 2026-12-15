"""Cloud portability: object storage (file drops + report publishing), mounted secret files, the Vertex AI
provider and sign-in throttling.

The s3:// / az:// / gs:// round trips run against real emulators when these are set (CI starts MinIO, Azurite
and fake-gcs-server; see .github/workflows/ci.yml and deploy/compose/docker-compose.cloud-sim.yml):
  LODESTAR_TEST_S3_URL=s3://lodestar-test/drops     + LODESTAR_S3_ENDPOINT_URL, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
  LODESTAR_TEST_AZ_URL=az://devstoreaccount1/lodestar-test/drops   + AZURE_STORAGE_CONNECTION_STRING
  LODESTAR_TEST_GS_URL=gs://lodestar-test/drops      + STORAGE_EMULATOR_HOST
"""
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from lodestar import objstore
from lodestar.config import ROOT, ConfigError, load_secret_files, load_settings
from lodestar.models import Domain

CSV = "rule_issue,risk,device,detected\nAny-any rule,4,fw-01,2026-09-01T00:00:00Z\nTelnet open,5,fw-02,2026-09-02T00:00:00Z\n"
FMAP = {"title": "rule_issue", "severity": "risk", "asset_id": "device", "first_seen": "detected"}


class _Ctx:
    settings = load_settings()


# ---------------------------------------------------------------------------------------------- locations
def test_open_location_parses_every_scheme(tmp_path):
    assert isinstance(objstore.open_location(tmp_path), objstore.LocalStore)
    assert objstore.open_location(f"file://{tmp_path}").folder == tmp_path
    rel = objstore.open_location("data/drop/edr", base=ROOT)
    assert rel.folder == ROOT / "data" / "drop" / "edr"
    for bad in ("s3:///nobucket", "gs:///x", "az://acct", "ftp://host/x"):
        with pytest.raises(objstore.ObjectStoreError):
            objstore.open_location(bad)
    assert objstore.is_url("s3://b/p") and objstore.is_url("az://a/c") and objstore.is_url("gs://b")
    assert not objstore.is_url("data/drop/edr") and not objstore.is_url("/srv/drop") and not objstore.is_url(None)


def test_local_store_round_trip_is_atomic(tmp_path):
    st = objstore.open_location(tmp_path / "out")
    assert not st.exists()
    st.write("a.json", b'{"x": 1}')
    assert st.exists() and [o.name for o in st.list(["*.json"])] == ["a.json"]
    assert st.read("a.json") == b'{"x": 1}'
    assert not list((tmp_path / "out").glob("*.part"))


# ---------------------------------------------------------------------------------------------- file drops
class _MemStore(objstore.ObjectStore):
    """Stands in for a bucket: objects with their own upload times."""
    def __init__(self, objs):
        self.url, self.objs = "s3://fake/drops/", objs           # name -> (bytes, modified)

    def list(self, patterns=("*",)):
        return [objstore.Obj(key="drops/" + n, name=n, modified=m, size=len(b))
                for n, (b, m) in self.objs.items() if objstore._match(n, list(patterns))]

    def read(self, key):
        return self.objs[key.split("/", 1)[1]][0]


def test_file_drop_reads_newest_settled_object_from_a_bucket(monkeypatch):
    from lodestar.agents.connectors.adapters import build_adapter, file_drop
    now = datetime.now(timezone.utc)
    old = "rule_issue,risk,device\nStale rule,5,fw-09\n"
    mem = _MemStore({"2026-09-01.csv": (old.encode(), now - timedelta(days=1)),
                     "2026-09-02.csv": (CSV.encode(), now - timedelta(minutes=10)),
                     "2026-09-03.csv": (b"half,writ", now - timedelta(seconds=5)),     # still uploading
                     "notes.txt": (b"ignored", now - timedelta(days=2))})
    seen = {}
    monkeypatch.setattr(file_drop, "open_location", lambda loc, base=None: seen.setdefault("loc", loc) and mem)
    ad = build_adapter("file_drop", Domain.FIREWALL, "PAN", {"path": "s3://fake/drops", "settle_seconds": 60,
                                                              "finding_type": "misconfiguration",
                                                              "field_map": FMAP, "health": {"coverage_pct": 99}})
    res = ad.fetch(_Ctx())
    assert seen["loc"] == "s3://fake/drops"
    assert sorted(f.asset_id for f in res.findings) == ["fw-01", "fw-02"]
    assert any("2026-09-02.csv" in w for w in res.warnings)
    assert res.health.data_freshness_hours < 1


def test_file_drop_corrupt_object_fails_the_pull(monkeypatch):
    from lodestar.agents.connectors.adapters import build_adapter, file_drop
    mem = _MemStore({"x.json": (b'{"items": [', datetime.now(timezone.utc) - timedelta(hours=1))})
    monkeypatch.setattr(file_drop, "open_location", lambda loc, base=None: mem)
    ad = build_adapter("file_drop", Domain.EDR, "EDR", {"path": "gs://fake/drops"})
    with pytest.raises(RuntimeError, match="could not parse export"):
        ad.fetch(_Ctx())


def test_file_drop_missing_bucket_is_no_data(monkeypatch):
    from lodestar.agents.connectors.adapters import build_adapter, file_drop

    class Gone(_MemStore):
        def list(self, patterns=("*",)):
            raise PermissionError("AccessDenied")
    monkeypatch.setattr(file_drop, "open_location", lambda loc, base=None: Gone({}))
    res = build_adapter("file_drop", Domain.EDR, "EDR", {"path": "az://acct/c/drops"}).fetch(_Ctx())
    assert not res.findings and "not found or not readable" in res.warnings[0]


# ---------------------------------------------------------------------------------------------- reports
def test_reports_are_published_to_the_publish_location(tmp_path, banking_result):
    from lodestar.reporting import write_reports
    paths = write_reports(banking_result, tmp_path / "local", ("weekly",), ("md", "json"),
                          publish_url=f"file://{tmp_path / 'bucket'}")
    published = sorted(p.name for p in (tmp_path / "bucket").rglob("*.*"))
    assert published == sorted(p.name for p in paths) and len(published) == 2
    assert (tmp_path / "bucket").rglob("*.json").__next__().read_text() == next(p for p in paths if p.suffix == ".json").read_text()


def test_publish_url_comes_from_config(tmp_path, monkeypatch):
    raw = yaml.safe_load((ROOT / "config" / "lodestar.yaml").read_text())
    raw["reporting"] = {"output_dir": str(tmp_path), "publish_url": "${LODESTAR_REPORTS_URL:-}"}
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(raw))
    assert load_settings(p).reports_publish_url is None
    monkeypatch.setenv("LODESTAR_REPORTS_URL", "s3://reports-bucket/lodestar")
    assert load_settings(p).reports_publish_url == "s3://reports-bucket/lodestar"


# ---------------------------------------------------------------------------------------------- mounted secrets
def test_secret_files_and_secret_dir(tmp_path, monkeypatch):
    (tmp_path / "pw").write_text("from-file\n")
    d = tmp_path / "secrets"
    d.mkdir()
    (d / "LODESTAR_API_KEYS").write_text("ciso:" + "k" * 32)
    (d / "LODESTAR_SESSION_SECRET").write_text("keep-env-value-instead")
    (d / "not a var name").write_text("x")
    for k in ("LODESTAR_DB_PASSWORD", "LODESTAR_API_KEYS", "PIP_CONFIG"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("LODESTAR_DB_PASSWORD_FILE", str(tmp_path / "pw"))
    monkeypatch.setenv("PIP_CONFIG_FILE", str(tmp_path / "pw"))              # not a secret: left alone
    monkeypatch.setenv("LODESTAR_SECRETS_DIR", str(d))
    monkeypatch.setenv("LODESTAR_SESSION_SECRET", "already-set")
    assert load_secret_files() == 2
    assert os.environ["LODESTAR_DB_PASSWORD"] == "from-file"
    assert os.environ["LODESTAR_API_KEYS"] == "ciso:" + "k" * 32
    assert os.environ["LODESTAR_SESSION_SECRET"] == "already-set"
    assert "PIP_CONFIG" not in os.environ
    monkeypatch.delenv("LODESTAR_DB_PASSWORD")
    monkeypatch.delenv("LODESTAR_API_KEYS")


def test_unreadable_secret_file_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.delenv("LODESTAR_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("LODESTAR_WEBHOOK_SECRET_FILE", str(tmp_path / "missing"))
    with pytest.raises(ConfigError, match="LODESTAR_WEBHOOK_SECRET_FILE"):
        load_secret_files()


# ---------------------------------------------------------------------------------------------- Vertex AI
def test_vertex_provider(monkeypatch):
    from lodestar import llm
    pytest.importorskip("anthropic")  # the base test job installs no model SDK
    monkeypatch.delenv("ANTHROPIC_VERTEX_PROJECT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    ok, msg = llm.check({"provider": "vertex"})
    assert not ok and "project_id" in msg
    pytest.importorskip("google.auth")
    ok, msg = llm.check({"provider": "vertex", "vertex": {"project_id": "synthetic-project"}})
    assert ok and msg == "vertex client ready for claude-opus-5-5"
    assert llm.model_of({}, "vertex") == "claude-opus-5-5"


# ---------------------------------------------------------------------------------------------- brute force
@pytest.fixture
def auth_client(tmp_path, monkeypatch, demo_dir, banking_result):
    from lodestar.api import app as appmod
    from lodestar.store import Store
    raw = yaml.safe_load((ROOT / "config" / "lodestar.yaml").read_text())
    raw.update(mode="demo", storage={"sqlite_path": str(tmp_path / "api.db")}, security={"require_auth": True},
               demo={"dataset": str(demo_dir / "banking.json")})
    (tmp_path / "cfg.yaml").write_text(yaml.safe_dump(raw))
    monkeypatch.setenv("LODESTAR_CONFIG", str(tmp_path / "cfg.yaml"))
    monkeypatch.setenv("LODESTAR_API_KEYS", "ciso:" + "c" * 32)
    monkeypatch.setenv("LODESTAR_AUTH_MAX_FAILURES", "3")
    monkeypatch.setenv("LODESTAR_AUTH_WINDOW_SECONDS", "60")
    appmod.reset_caches()
    Store(tmp_path / "api.db").save_result(banking_result)
    yield TestClient(appmod.app)
    appmod.reset_caches()


def test_login_is_throttled_after_repeated_failures(auth_client):
    for _ in range(3):
        assert auth_client.post("/login", data={"key": "wrong"}, follow_redirects=False).status_code == 401
    r = auth_client.post("/login", data={"key": "c" * 32}, follow_redirects=False)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1


def test_api_key_guessing_is_throttled(auth_client):
    good = {"X-API-Key": "c" * 32}
    assert auth_client.get("/api/kris", headers=good).status_code == 200
    for _ in range(3):
        assert auth_client.get("/api/kris", headers={"X-API-Key": uuid.uuid4().hex}).status_code == 401
    assert auth_client.get("/api/kris", headers=good).status_code == 429


def test_throttle_window_slides(monkeypatch):
    from fastapi import HTTPException

    from lodestar.api.throttle import AuthThrottle
    t, clock = AuthThrottle(), [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setenv("LODESTAR_AUTH_MAX_FAILURES", "2")
    monkeypatch.setenv("LODESTAR_AUTH_WINDOW_SECONDS", "10")

    class Req:
        class client:
            host = "203.0.113.7"
    t.fail(Req); t.fail(Req)
    with pytest.raises(HTTPException):
        t.check(Req)
    clock[0] += 11
    t.check(Req)                                 # window passed


# ---------------------------------------------------------------------------------------------- real emulators
_EMU = [(k, os.environ.get(k)) for k in ("LODESTAR_TEST_S3_URL", "LODESTAR_TEST_AZ_URL", "LODESTAR_TEST_GS_URL")]


@pytest.mark.parametrize("var,url", _EMU, ids=[k for k, _ in _EMU])
def test_object_store_emulator_round_trip(var, url):
    if not url:
        pytest.skip(f"{var} not set")
    from lodestar.agents.connectors.adapters import build_adapter
    base = f"{url.rstrip('/')}/{uuid.uuid4().hex[:8]}"
    st = objstore.open_location(base)
    st.write("2026-09-02.csv", CSV.encode(), "text/csv")
    st.write("deeper/ignored.csv", b"x")
    assert [o.name for o in st.list(["*.csv"])] == ["2026-09-02.csv"]
    assert st.read(st.list(["*.csv"])[0].key) == CSV.encode()
    ad = build_adapter("file_drop", Domain.FIREWALL, "PAN", {"path": base, "settle_seconds": 0,
                                                              "finding_type": "misconfiguration", "field_map": FMAP})
    res = ad.fetch(_Ctx())
    assert sorted(f.asset_id for f in res.findings) == ["fw-01", "fw-02"]
