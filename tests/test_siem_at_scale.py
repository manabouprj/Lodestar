"""SIEM intake at scale (docs/SIEM_AT_SCALE.md): OCSF, privacy, grouping, budgets, the sentinel_alerts and
splunk_alerts adapters against an HTTP emulator, and the siem_queue adapter on Kafka (emulated client), Event
Hubs (configuration), Kinesis (moto) and object storage. All data is synthetic (lodestar/siem/synthetic.py)."""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import yaml
from siem_emulator import Emulator

from lodestar.agents.connectors.adapters import build_adapter
from lodestar.config import ROOT, load_settings
from lodestar.models import Domain, Status
from lodestar.siem import synthetic as S
from lodestar.siem.ocsf import to_ocsf
from lodestar.siem.pipeline import process
from lodestar.siem.privacy import PrivacyPolicy
from lodestar.siem.queues import EventHubsSource, KafkaSource, decode, set_kafka_module

NOW = datetime.now(timezone.utc)
EDR = Domain("edr")
IDENTITY = Domain("identity")


@pytest.fixture
def emu(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    with Emulator() as e:
        yield e


def _sentinel(emu, **extra):
    return {"workspace_id": "ws-0001", "tenant_id": "tenant-0001", "client_id": "app-0001",
            "client_secret": emu.state.secret, "endpoint": emu.url, "authority": emu.url, **extra}


def _splunk(emu, **extra):
    return {"base_url": emu.url, "token": emu.state.splunk_token, "web_url": "https://splunk.example", **extra}


# ------------------------------------------------------------------ OCSF normalisation
def test_sentinel_alert_maps_to_ocsf_detection_finding():
    a = S.sentinel_alerts(1, now=NOW)[0]
    ev = to_ocsf(a)
    assert ev["class_uid"] == 2004 and ev["category_uid"] == 2 and ev["severity_id"] in (1, 2, 3, 4)
    fi = ev["finding_info"]
    assert fi["uid"] == a["SystemAlertId"] and fi["title"] == a["AlertName"] and fi["src_url"] == a["AlertLink"]
    assert ev["resources"][0]["name"].startswith("ws") and ev["actor"]["user"]["name"].endswith("@corp.example")
    assert ev["metadata"]["product"]["name"] == a["ProductName"] and ev["metadata"]["version"]


def test_incident_and_notable_and_ocsf_passthrough():
    alerts = S.sentinel_alerts(20, now=NOW)
    inc = to_ocsf(S.sentinel_incidents(alerts, 1, now=NOW)[0])
    assert inc["class_uid"] == 2005 and inc["count"] >= 1
    n = to_ocsf(S.splunk_notables(1, now=NOW)[0], web_url="https://splunk.example")
    assert n["class_uid"] == 2004 and "incident_review" in n["finding_info"]["src_url"]
    again = to_ocsf(n)                      # already OCSF: passes through unchanged in meaning
    assert again["finding_info"]["uid"] == n["finding_info"]["uid"] and again["severity_id"] == n["severity_id"]


def test_raw_logs_are_refused():
    b = process(S.raw_logs(50), domain=EDR, product="x", platform="Microsoft Sentinel", settings={})
    assert not b.findings and b.stats["rejected"] == 50
    assert "does not take raw logs" in b.warnings[0]


# ------------------------------------------------------------------ privacy
def test_privacy_allow_list_truncation_and_links():
    ev = to_ocsf(S.splunk_notables(1, now=NOW)[0], web_url="https://splunk.example")
    out = PrivacyPolicy({"description_chars": 40}).apply(ev)
    assert len(out["finding_info"]["desc"]) <= 41 and "unmapped" not in out
    assert "orig_raw" not in json.dumps(out)        # the raw event text never leaves the SIEM
    assert PrivacyPolicy().link("http://siem.example/x") is None
    assert PrivacyPolicy({"allowed_link_hosts": ["splunk.example"]}).link("https://evil.example/x") is None
    assert PrivacyPolicy({"allowed_link_hosts": ["splunk.example"]}).link("https://splunk.example/x")


def test_pseudonymisation_is_keyed_and_stable():
    with pytest.raises(ValueError):
        PrivacyPolicy({"pseudonymise_users": True})
    p1 = PrivacyPolicy({"pseudonymise_users": True, "pseudonym_key": "k" * 32})
    p2 = PrivacyPolicy({"pseudonymise_users": True, "pseudonym_key": "j" * 32})
    assert p1.user("user001@corp.example") == p1.user("user001@corp.example") != p2.user("user001@corp.example")
    rows = S.aggregate_sentinel(S.sentinel_alerts(500, now=NOW))
    b = process(rows, domain=EDR, product="x", platform="Microsoft Sentinel", fmt="sentinel_alert_group",
                settings={"privacy": {"pseudonymise_users": True, "pseudonym_key": "k" * 32, "drop_ips": True}})
    dump = json.dumps([f.model_dump(mode="json") for f in b.findings])
    assert "user0" not in dump and "192.0.2." not in dump and all(f.user_id.startswith("u-") for f in b.findings)


# ------------------------------------------------------------------ grouping, de-duplication, budget
def test_single_alerts_group_by_rule_asset_user_and_dedup_latest_state():
    alerts = S.sentinel_alerts(3000, now=NOW)
    closed = [dict(a, Status="Resolved", TimeGenerated=S._iso(NOW)) for a in alerts[:200] if a["Status"] == "New"]
    b = process(alerts + closed, domain=EDR, product="x", platform="Microsoft Sentinel", settings={"max_groups": 100000})
    expected = {(a["AlertName"], *S._ent(a)[:2]) for a in alerts}
    assert b.stats["groups"] == len(expected) and b.stats["duplicates"] == len(closed)
    assert sum(f.evidence["alert_count"] for f in b.findings) == 3000      # every alert counted once
    still_open = sum(a["Status"] == "New" for a in alerts) - len(closed)
    assert sum(f.evidence["open_alerts"] for f in b.findings) == still_open


def test_incidents_are_never_merged():
    alerts = S.sentinel_alerts(200, now=NOW)
    incs = S.sentinel_incidents(alerts, 30, now=NOW)
    b = process(incs, domain=EDR, product="x", platform="Microsoft Sentinel", settings={})
    assert b.stats["groups"] == 30 and all(f.finding_type.value == "incident" for f in b.findings)


@pytest.mark.parametrize("budget", [50, 500])
def test_findings_and_tokens_stay_flat_as_alert_volume_grows(budget):
    """1k, 10k and 100k alerts in the window: the SIEM-side aggregation returns grouped rows, LODESTAR keeps at
    most `max_groups`, so what the agents read (findings, bytes, estimated tokens) is bounded by the budget."""
    out = []
    for n in (1_000, 10_000, 100_000):
        rows = S.aggregate_sentinel(S.sentinel_alerts(n, now=NOW, hosts=5000, users=4000), limit=budget + 1)
        b = process(rows, domain=EDR, product="x", platform="Microsoft Sentinel", fmt="sentinel_alert_group",
                    settings={"max_groups": budget})
        out.append(b.stats)
        assert b.stats["groups_emitted"] <= budget
    assert out[-1]["est_tokens"] <= out[0]["est_tokens"] * 1.5           # flat, not 100x
    assert out[-1]["alerts_represented"] > out[0]["alerts_represented"] * 5
    assert out[-1]["reduction_x"] > out[0]["reduction_x"]


def test_budget_keeps_the_highest_ranked_groups():
    rows = S.aggregate_sentinel(S.sentinel_alerts(5000, now=NOW))
    b = process(rows, domain=EDR, product="x", platform="Microsoft Sentinel", fmt="sentinel_alert_group",
                settings={"max_groups": 20})
    assert len(b.findings) == 20 and b.stats["groups_over_budget"] == len(rows) - 20
    sev = [f.severity.value for f in b.findings]
    assert "high" in sev and "info" not in sev and "max_groups" in b.warnings[-1]


# ------------------------------------------------------------------ queue message decoding
def test_decode_message_shapes():
    rec = {"SystemAlertId": "a1"}
    assert decode(json.dumps(rec).encode()) == [rec]
    assert decode(gzip.compress(json.dumps([rec, rec]).encode())) == [rec, rec]
    assert decode(b'{"a": 1}\n{"b": 2}\n') == [{"a": 1}, {"b": 2}]
    assert decode(json.dumps({"records": [rec]}).encode()) == [rec]                 # Azure Monitor export
    assert decode(json.dumps({"result": rec}).encode()) == [rec]                    # Splunk alert action
    assert decode(json.dumps({"event": rec, "sourcetype": "x"}).encode()) == [rec]  # HEC envelope
    with pytest.raises(ValueError):
        decode(b"[1, 2]")


# ------------------------------------------------------------------ Sentinel through the HTTP emulator
def test_sentinel_alerts_adapter_end_to_end(emu):
    emu.state.alerts = S.sentinel_alerts(20_000, now=NOW)
    emu.state.incidents = S.sentinel_incidents(emu.state.alerts, 40, now=NOW)
    emu.state.throttle = 1                                    # first call answered 429: retried
    expected = S.aggregate_sentinel(emu.state.alerts, products=["Microsoft Defender for Endpoint"])
    ad = build_adapter("sentinel_alerts", EDR, "Microsoft Sentinel", _sentinel(emu, max_groups=len(expected) + 5))
    r = ad.fetch(None)
    assert r.complete and len(r.findings) == len(expected)
    assert all(f.finding_id.startswith("edr-siem-") and f.evidence["siem_links"] for f in r.findings)
    products = {p for f in r.findings for p in f.evidence["products"]}
    assert products == {"Microsoft Defender for Endpoint"}            # edr filter applied inside the SIEM
    assert r.health.kpis["ingest_gb_24h"] == 2400.0 and r.health.kpis["alerts_24h"] == 20_000
    assert r.stats["records_in"] == len(expected) and r.stats["alerts_represented"] > 5_000
    kql = emu.state.queries[0]
    assert kql.startswith("SecurityAlert") and f"take {len(expected) + 6}" in kql and "ProductName in (" in kql
    assert emu.state.timespans[0] == "PT24H"


def test_sentinel_cap_and_partial_error_mark_the_pull_incomplete(emu):
    emu.state.alerts = S.sentinel_alerts(5000, now=NOW)
    r = build_adapter("sentinel_alerts", EDR, "S", _sentinel(emu, max_groups=10, summary=False)).fetch(None)
    assert len(r.findings) == 10 and not r.complete and r.stats["capped"]
    emu.state.partial = True
    r = build_adapter("sentinel_alerts", EDR, "S", _sentinel(emu, summary=False)).fetch(None)
    assert not r.complete and any("partial result" in w for w in r.warnings)


def test_sentinel_open_incidents(emu):
    emu.state.alerts = S.sentinel_alerts(500, now=NOW)
    emu.state.incidents = S.sentinel_incidents(emu.state.alerts, 60, now=NOW)
    r = build_adapter("sentinel_alerts", EDR, "S", _sentinel(emu, source="incidents", summary=False)).fetch(None)
    expected = S.open_incidents(emu.state.incidents, emu.state.alerts)
    assert len(r.findings) == len(expected) and all(f.status != Status.RESOLVED for f in r.findings)
    assert emu.state.timespans[0] == "PT720H"


def test_sentinel_refuses_plain_http_and_bad_secret(emu):
    with pytest.raises(ValueError, match="https"):
        build_adapter("sentinel_alerts", EDR, "S", _sentinel(emu, endpoint="http://api.loganalytics.example")).fetch(None)
    bad = _sentinel(emu, client_secret="wrong-secret")
    with pytest.raises(Exception, match="401"):
        build_adapter("sentinel_alerts", EDR, "S", bad).fetch(None)


# ------------------------------------------------------------------ Splunk through the HTTP emulator
def test_splunk_alerts_adapter_end_to_end(emu):
    emu.state.notables = S.splunk_notables(20_000, now=NOW)
    emu.state.throttle = 1                                    # 503 search concurrency limit: retried
    expected = S.aggregate_splunk(emu.state.notables, domains=["identity", "access"])
    r = build_adapter("splunk_alerts", IDENTITY, "Splunk ES", _splunk(emu, max_groups=len(expected))).fetch(None)
    assert r.complete and len(r.findings) == len(expected)
    assert all("incident_review" in f.evidence["siem_links"][0] for f in r.findings)
    rules = {f.title for f in r.findings}
    assert all(any(w in t for w in ("travel", "Brute", "admin", "token")) for t in rules)   # identity + access only
    assert int(r.health.kpis["notables_24h"]) == 20_000
    assert "security_domain IN (" in emu.state.queries[0] and emu.state.timespans[0] == "-24h"


def test_splunk_without_enterprise_security_fails_loudly(emu):
    emu.state.es_installed = False
    with pytest.raises(RuntimeError, match="macro"):
        build_adapter("splunk_alerts", EDR, "Splunk", _splunk(emu)).fetch(None)


# ------------------------------------------------------------------ the whole pipeline, live mode
def _live_cfg(tmp_path, emu, monkeypatch, budget=150):
    monkeypatch.setenv("EMU_SENTINEL_SECRET", emu.state.secret)
    monkeypatch.setenv("EMU_SPLUNK_TOKEN", emu.state.splunk_token)
    raw = yaml.safe_load((ROOT / "config" / "lodestar.yaml").read_text())
    raw.update({"mode": "live", "deployment_phase": 2, "storage": {"sqlite_path": str(tmp_path / "s.db")},
                "assets": {"path": None}, "chatops": {}})
    raw["connectors"] = {
        "edr": {"enabled": True, "sources": [
            {"adapter": "sentinel_alerts", "product": "Microsoft Sentinel", "settings": _sentinel(emu, max_groups=budget, client_secret="${EMU_SENTINEL_SECRET}")}]},
        "identity": {"enabled": True, "sources": [
            {"adapter": "splunk_alerts", "product": "Splunk ES", "settings": _splunk(emu, max_groups=budget, token="${EMU_SPLUNK_TOKEN}")}]},
    }
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(raw))
    return load_settings(p)


def test_pipeline_run_with_both_siems_and_lifecycle(tmp_path, emu, monkeypatch):
    from lodestar.orchestrator import Orchestrator
    from lodestar.store import Store
    emu.state.alerts = S.sentinel_alerts(30_000, now=NOW)
    emu.state.notables = S.splunk_notables(30_000, now=NOW)
    s = _live_cfg(tmp_path, emu, monkeypatch, budget=150)
    store = Store(tmp_path / "capped.db")
    res = Orchestrator(s, store=store).run()
    src = res.data_quality["sources"]
    assert src["edr/sentinel_alerts"]["stats"]["records_in"] == 150 and src["edr/sentinel_alerts"]["status"] == "partial"
    assert src["identity/splunk_alerts"]["stats"]["alerts_represented"] > 1000
    assert 0 < len([f for f in res.findings if "-siem-" in f.finding_id]) <= 300

    # a budget the whole result fits in: complete pulls, so the lifecycle may resolve what disappears
    s = _live_cfg(tmp_path, emu, monkeypatch, budget=10_000)
    store = Store(s.sqlite_path)
    res = Orchestrator(s, store=store).run()
    assert res.data_quality["sources"]["edr/sentinel_alerts"]["status"] == "ok"
    ing = res.data_quality["ingestion"]["sources"]["edr/sentinel_alerts"]
    assert any(c["name"] == "intake" for c in ing["checks"])

    # the SOC closes everything on one rule: those groups leave the SIEM result and LODESTAR resolves them
    rule = "Suspicious PowerShell command line"
    emu.state.alerts = [a for a in emu.state.alerts if a["AlertName"] != rule]
    gone = {f.finding_id for f in res.findings if f.title == rule}
    assert gone
    res2 = Orchestrator(s, store=store).run()                # first complete pull without them: kept, tagged
    assert all("not_seen_last_pull" in f.evidence.get("tags", []) for f in res2.findings if f.finding_id in gone)
    res3 = Orchestrator(s, store=store).run()                # second one (resolve_after_missed: 2): resolved
    assert res3.data_quality["lifecycle"]["resolved_by_lifecycle"] > 0
    assert not gone & set(store.open_findings(s.org_name))

    # MCP: the intake per source, read-only
    from test_mcp import _call

    from lodestar.api.auth import Principal
    from lodestar.mcp_server import Hub, build_server
    _, r = _call(build_server(Hub(lambda: store, default_principal=Principal("t", "analyst"))), "get_siem_intake")
    body = r.structured_content
    assert not r.is_error and set(body["sources"]) == {"edr/sentinel_alerts", "identity/splunk_alerts"}
    assert body["totals"]["alerts_represented"] > body["totals"]["groups_emitted"]


# ------------------------------------------------------------------ the queue path
class _FakeKafka:
    """In-memory stand-in for the confluent_kafka API: one topic, N partitions."""
    OFFSET_BEGINNING, OFFSET_END = -2, -1

    class KafkaError:
        _PARTITION_EOF = -191

    def __init__(self, partitions=3):
        self.logs = {p: [] for p in range(partitions)}
        self.confs = []
        fake = self

        class TopicPartition:
            def __init__(self, topic, partition, offset=-1001):
                self.topic, self.partition, self.offset = topic, partition, offset

        class Msg:
            def __init__(self, p, o, v):
                self._p, self._o, self._v = p, o, v

            def error(self):
                return None

            def value(self):
                return self._v

            def partition(self):
                return self._p

            def offset(self):
                return self._o

        class Consumer:
            def __init__(self, conf):
                fake.confs.append(conf)
                self.pos = {}

            def list_topics(self, topic, timeout=None):
                return SimpleNamespace(topics={topic: SimpleNamespace(error=None, partitions={p: None for p in fake.logs})})

            def assign(self, tps):
                for tp in tps:
                    n = len(fake.logs[tp.partition])
                    self.pos[tp.partition] = 0 if tp.offset == -2 else n if tp.offset == -1 else tp.offset

            def consume(self, num_messages=1, timeout=None):
                out = []
                for p in sorted(self.pos):
                    while len(out) < num_messages and self.pos[p] < len(fake.logs[p]):
                        out.append(Msg(p, self.pos[p], fake.logs[p][self.pos[p]]))
                        self.pos[p] += 1
                return out

            def get_watermark_offsets(self, tp, timeout=None):
                return 0, len(fake.logs[tp.partition])

            def close(self):
                pass

        self.TopicPartition, self.Consumer = TopicPartition, Consumer

    def produce(self, records, per_message=1):
        for i in range(0, len(records), per_message):
            chunk = records[i:i + per_message]
            p = i // per_message % len(self.logs)
            self.logs[p].append(json.dumps(chunk if per_message > 1 else chunk[0]).encode())


@pytest.fixture
def kafka():
    k = _FakeKafka()
    set_kafka_module(k)
    yield k
    set_kafka_module(None)


def _ctx(now=None):
    return SimpleNamespace(now=now or datetime.now(timezone.utc), settings=SimpleNamespace(path=lambda p: ROOT))


def test_kafka_queue_incremental_with_carried_groups_and_expiry(kafka):
    settings = {"backend": "kafka", "bootstrap_servers": "127.0.0.1:9092", "topic": "sentinel-alerts",
                "start_from": "earliest", "max_groups": 1000, "max_open_groups": 10000, "poll_seconds": 0}
    alerts = S.sentinel_alerts(6000, now=NOW)
    kafka.produce(alerts[:4000], per_message=50)
    kafka.logs[0].append(json.dumps(S.raw_logs(5)).encode())        # a raw-log message on the topic: refused
    kafka.logs[1].append(b"\x00not json")                             # a poison message: skipped, not fatal
    ad = build_adapter("siem_queue", EDR, "Microsoft Sentinel", settings)
    r1 = ad.fetch(_ctx())
    assert r1.findings and r1.stats["queue_drained"] and r1.stats["lag_messages"] == 0
    assert r1.stats["messages_rejected"] == 1 and r1.stats["rejected"] == 5
    assert kafka.confs[0]["enable.auto.commit"] is False

    ad.cursor = r1.cursor                                              # the store keeps it after a successful run
    kafka.produce(alerts[4000:], per_message=50)
    r2 = ad.fetch(_ctx())
    touched = {f.finding_id for f in r2.findings}
    assert r2.stats["records_in"] == 2000 and touched
    carried = json.loads(r2.cursor)["groups"]
    total = sum(g["count"] for g in carried.values())
    assert total == 6000                                               # counts accumulate across runs

    ad.cursor = r2.cursor                                              # two days later, nothing new arrived
    r3 = ad.fetch(_ctx(NOW + timedelta(hours=48)))
    assert r3.findings and all(f.status == Status.RESOLVED for f in r3.findings)
    assert json.loads(r3.cursor)["groups"] == {}


def test_kafka_lag_is_reported_and_tls_is_required(kafka):
    kafka.produce(S.splunk_notables(3000, now=NOW), per_message=10)
    settings = {"backend": "kafka", "bootstrap_servers": "127.0.0.1:9092", "topic": "notables",
                "start_from": "earliest", "max_messages": 100, "poll_seconds": 0, "format": "splunk_notable"}
    r = build_adapter("siem_queue", EDR, "Splunk", settings).fetch(_ctx())
    assert r.stats["lag_messages"] == 200 and not r.stats["queue_drained"]
    assert any("still waiting" in w for w in r.warnings)
    from lodestar.ingestion import DEFAULT_EXPECT, intake_checks
    assert intake_checks(r.stats, {**DEFAULT_EXPECT, "max_lag_messages": 50})[0].status == "warn"
    with pytest.raises(ValueError, match="TLS"):
        KafkaSource({"bootstrap_servers": "kafka.corp.example:9092", "topic": "t"})
    with pytest.raises(ValueError, match="TLS verification"):
        KafkaSource({"bootstrap_servers": "kafka.corp.example:9093", "topic": "t",
                     "kafka": {"security.protocol": "SSL", "enable.ssl.certificate.verification": "false"}})


def test_event_hubs_uses_the_kafka_endpoint_with_sasl_ssl():
    src = EventHubsSource({"namespace": "contoso-siem", "event_hub": "sentinel-alerts",
                           "connection_string": "Endpoint=sb://contoso-siem.servicebus.windows.net/;SharedAccessKeyName=listen;SharedAccessKey=x"})
    c = src.conf
    assert c["bootstrap.servers"] == "contoso-siem.servicebus.windows.net:9093" and c["security.protocol"] == "SASL_SSL"
    assert c["sasl.mechanisms"] == "PLAIN" and c["sasl.username"] == "$ConnectionString" and c["group.id"] == "$Default"
    assert src.topic == "sentinel-alerts"


def test_kinesis_queue_with_moto(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "me-central-1"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        k = boto3.client("kinesis", region_name="me-central-1")
        k.create_stream(StreamName="siem-alerts", ShardCount=2)
        notables = S.splunk_notables(1200, now=NOW)
        for i in range(0, len(notables), 20):
            k.put_record(StreamName="siem-alerts", Data=gzip.compress(json.dumps(notables[i:i + 20]).encode()),
                         PartitionKey=str(i))
        settings = {"backend": "kinesis", "stream": "siem-alerts", "region": "me-central-1", "start_from": "earliest",
                    "poll_interval_seconds": 0, "web_url": "https://splunk.example"}
        ad = build_adapter("siem_queue", EDR, "Splunk", settings)
        r1 = ad.fetch(_ctx())
        assert r1.stats["records_in"] == 1200 and r1.findings and r1.stats["queue_drained"]
        ad.cursor = r1.cursor
        r2 = ad.fetch(_ctx())
        assert r2.stats["records_in"] == 0 and any("no new messages" in w for w in r2.warnings)
        k.put_record(StreamName="siem-alerts", Data=json.dumps(S.splunk_notables(5, seed=99, now=NOW)).encode(),
                     PartitionKey="x")
        ad.cursor = r2.cursor
        assert ad.fetch(_ctx()).stats["records_in"] == 5

        # start_from latest: the first run reads nothing but remembers where it started
        fresh = build_adapter("siem_queue", EDR, "Splunk", {**settings, "start_from": "latest"})
        r = fresh.fetch(_ctx())
        assert r.stats["records_in"] == 0 and all(str(v).startswith("ts:") for v in json.loads(r.cursor)["pos"].values())


def test_object_storage_drop_of_exported_alerts(tmp_path):
    for h in range(3):
        d = tmp_path / "y=2026" / "m=12" / "d=15" / f"h={h:02d}"
        d.mkdir(parents=True)
        (d / "PT1H.json.gz").write_bytes(gzip.compress("\n".join(
            json.dumps({"records": S.sentinel_alerts(100, seed=h, now=NOW)})for _ in range(1)).encode()))
    settings = {"backend": "objstore", "path": str(tmp_path), "pattern": "*.json*"}
    ad = build_adapter("siem_queue", EDR, "Microsoft Sentinel", settings)
    r = ad.fetch(_ctx())
    assert r.stats["records_in"] == 300 and json.loads(r.cursor)["pos"]["key"].endswith("h=02/PT1H.json.gz")
    ad.cursor = r.cursor
    assert ad.fetch(_ctx()).stats["records_in"] == 0


def test_siem_queue_rejects_unknown_backend_and_oversized_messages(kafka):
    with pytest.raises(ValueError, match="backend"):
        build_adapter("siem_queue", EDR, "x", {"backend": "carrier-pigeon"})
    kafka.logs[0].append(b"[" + b"1," * 600_000 + b"1]")
    r = build_adapter("siem_queue", EDR, "x", {"backend": "kafka", "bootstrap_servers": "127.0.0.1:9092", "topic": "t",
                                                "start_from": "earliest", "poll_seconds": 0}).fetch(_ctx())
    assert r.stats["messages_rejected"] == 1 and any("over 1000000 bytes" in w for w in r.warnings)
