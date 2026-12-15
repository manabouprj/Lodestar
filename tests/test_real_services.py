"""The SIEM connectors against the real software, not stand-ins: Kafka (SASL_SSL, SCRAM-SHA-512, read-only ACLs)
and Splunk Enterprise (REST export API, token auth, a read-only role, TLS with a private CA).

Start the services with scripts/real-services.sh (see its header); each group of tests is skipped unless the
variables that script prints are set. Splunk starts only if you accept its terms, so the Splunk tests are skipped
otherwise. Microsoft Sentinel has no local edition: its adapter is tested against the emulator in
test_siem_at_scale.py. All data is synthetic (lodestar/siem/synthetic.py).
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from lodestar.agents.connectors.adapters import build_adapter
from lodestar.config import ROOT
from lodestar.models import Domain
from lodestar.siem import synthetic as S

EDR, IDENTITY = Domain("edr"), Domain("identity")
KAFKA = os.environ.get("LODESTAR_TEST_KAFKA_SASL_BOOTSTRAP")
SPLUNK = os.environ.get("LODESTAR_TEST_SPLUNK_URL")


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


def _ctx(now=None):
    return SimpleNamespace(now=now or datetime.now(timezone.utc), settings=SimpleNamespace(path=lambda p: ROOT))


# ------------------------------------------------------------------ Kafka
kafka_only = pytest.mark.skipif(not KAFKA, reason="real Kafka not running (scripts/real-services.sh up)")


@pytest.fixture
def ck():
    return pytest.importorskip("confluent_kafka")


@pytest.fixture
def topic(ck):
    """A fresh 3-partition topic named lodestar-*, created over the broker's local admin listener."""
    from confluent_kafka.admin import AdminClient, NewTopic
    name = f"lodestar-test-{uuid.uuid4().hex[:10]}"
    admin = AdminClient({"bootstrap.servers": os.environ["LODESTAR_TEST_KAFKA_BOOTSTRAP"]})
    admin.create_topics([NewTopic(name, num_partitions=3, replication_factor=1)])[name].result(30)
    yield name
    admin.delete_topics([name])[name].result(30)


def _produce(ck, topic, records, per_message=1, raw=None, conf=None):
    """Write as the admin listener would (the SIEM's side); LODESTAR's own login cannot write."""
    p = ck.Producer(conf or {"bootstrap.servers": os.environ["LODESTAR_TEST_KAFKA_BOOTSTRAP"]})
    for i in range(0, len(records), per_message):
        chunk = records[i:i + per_message]
        p.produce(topic, json.dumps(chunk if per_message > 1 else chunk[0]).encode(), partition=i // per_message % 3)
    for m in raw or []:
        p.produce(topic, m, partition=0)
    assert p.flush(30) == 0


def _sasl(topic, **extra):
    """The settings a customer would write: TLS with their CA, SCRAM credentials, read-only on the topic."""
    return {"backend": "kafka", "bootstrap_servers": KAFKA, "topic": topic, "group_id": f"lodestar-{uuid.uuid4().hex[:6]}",
            "kafka": {"security.protocol": "SASL_SSL", "sasl.mechanisms": "SCRAM-SHA-512",
                      "sasl.username": os.environ["LODESTAR_TEST_KAFKA_USER"],
                      "sasl.password": os.environ["LODESTAR_TEST_KAFKA_PASSWORD"],
                      "ssl.ca.location": os.environ["LODESTAR_TEST_KAFKA_CA"]}, **extra}


@kafka_only
def test_kafka_sasl_ssl_incremental_runs_on_a_real_broker(ck, topic):
    alerts = S.sentinel_alerts(6000, now=datetime.now(timezone.utc))
    _produce(ck, topic, alerts[:4000], per_message=50, raw=[json.dumps(S.raw_logs(5)).encode(), b"\x00not json"])
    # poll_seconds 0 used to end the read at the first empty fetch, before the broker had sent anything
    ad = build_adapter("siem_queue", EDR, "Microsoft Sentinel",
                       _sasl(topic, start_from="earliest", poll_seconds=0, max_groups=1000, max_open_groups=10000))
    r1 = ad.fetch(_ctx())
    assert r1.stats["messages_in"] == 82 and r1.stats["records_in"] - r1.stats["rejected"] == 4000
    assert r1.stats["queue_drained"] and r1.stats["lag_messages"] == 0 and r1.findings
    assert r1.stats["messages_rejected"] == 1 and r1.stats["rejected"] == 5      # poison message, raw logs refused

    ad.cursor = r1.cursor
    _produce(ck, topic, alerts[4000:], per_message=50)
    r2 = ad.fetch(_ctx())
    assert r2.stats["records_in"] == 2000 and r2.stats["queue_drained"]
    assert sum(g["count"] for g in json.loads(r2.cursor)["groups"].values()) == 6000

    ad.cursor = r2.cursor                                   # nothing new: an empty run, not an error
    r3 = ad.fetch(_ctx())
    assert r3.stats.get("messages_in", 0) == 0 and "no new messages" in r3.warnings


@kafka_only
def test_kafka_lag_and_start_from_latest_on_a_real_broker(ck, topic):
    _produce(ck, topic, S.splunk_notables(3000, now=datetime.now(timezone.utc)), per_message=10)
    r = build_adapter("siem_queue", IDENTITY, "Splunk ES", _sasl(topic, start_from="earliest", max_messages=100,
                                                                    poll_seconds=0, format="splunk_notable")).fetch(_ctx())
    assert r.stats["messages_in"] == 100 and r.stats["lag_messages"] == 200 and not r.stats["queue_drained"]
    assert any("still waiting" in w for w in r.warnings)

    ad = build_adapter("siem_queue", IDENTITY, "Splunk ES", _sasl(topic, start_from="latest", format="splunk_notable"))
    first = ad.fetch(_ctx())                                # a new reader starts at the end: the backlog is skipped
    assert first.stats.get("messages_in", 0) == 0
    ad.cursor = first.cursor
    _produce(ck, topic, S.splunk_notables(40, seed=5, now=datetime.now(timezone.utc)), per_message=10)
    second = ad.fetch(_ctx())
    assert second.stats["messages_in"] == 4 and second.stats["records_in"] == 40 and second.stats["queue_drained"]


@kafka_only
def test_kafka_login_is_read_only_and_tls_is_verified(ck, topic):
    s = _sasl(topic)
    with pytest.raises(ck.KafkaException) as exc:           # the read-only login cannot write to the topic
        p = ck.Producer({"bootstrap.servers": KAFKA, **s["kafka"], "message.timeout.ms": 10000})
        p.produce(topic, b"{}", on_delivery=lambda err, _m: (_ for _ in ()).throw(ck.KafkaException(err)) if err else None)
        p.flush(15)
    assert "AUTHORIZATION" in str(exc.value).upper()
    other = f"other-{uuid.uuid4().hex[:8]}"                 # a topic outside lodestar-* is invisible to it
    with pytest.raises(RuntimeError, match="not found or not readable"):
        build_adapter("siem_queue", EDR, "S", _sasl(other, read_timeout_seconds=5)).fetch(_ctx())
    wrong_ca = {**s, "kafka": {**s["kafka"], "ssl.ca.location": str(ROOT / "deploy" / "compose" / "missing-ca.pem")}}
    with pytest.raises(ck.KafkaException):                  # no trusted CA, no connection
        build_adapter("siem_queue", EDR, "S", wrong_ca).fetch(_ctx())


# ------------------------------------------------------------------ Splunk
splunk_only = pytest.mark.skipif(not SPLUNK, reason="real Splunk not running (scripts/real-services.sh up, with "
                                                     "SPLUNK_START_ARGS=--accept-license)")


@pytest.fixture(scope="module")
def splunk():
    from real_services import Splunk
    admin = Splunk(SPLUNK, os.environ["LODESTAR_TEST_SPLUNK_ADMIN_PASSWORD"], os.environ["LODESTAR_TEST_SPLUNK_CA"])
    index = f"notable_{uuid.uuid4().hex[:8]}"               # the read-only role may search notable* only
    admin.use_index(index)
    notables = S.splunk_notables(20_000, now=datetime.now(timezone.utc), hours=23)
    admin.ingest(index, notables)
    admin.wait_indexed(index, len(notables))
    yield SimpleNamespace(admin=admin, index=index, notables=notables)


def _splunk_settings(**extra):
    return {"base_url": SPLUNK, "token": os.environ["LODESTAR_TEST_SPLUNK_TOKEN"], "web_url": "https://splunk.example",
            "ca_bundle": os.environ["LODESTAR_TEST_SPLUNK_CA"], **extra}


@splunk_only
def test_splunk_alerts_runs_lodestar_spl_on_real_splunk(splunk):
    expected = S.aggregate_splunk(splunk.notables, domains=["identity", "access"])
    r = build_adapter("splunk_alerts", IDENTITY, "Splunk ES", _splunk_settings(max_groups=len(expected))).fetch(None)
    assert r.complete and len(r.findings) == len(expected)
    want = {(g["rule_name"], g["asset"], g["user"]): (int(g["alert_count"]), int(g["open_count"])) for g in expected}
    got = sorted((f.evidence["alert_count"], f.evidence["open_alerts"]) for f in r.findings)
    assert got == sorted(want.values())
    assert r.stats["alerts_represented"] == sum(c for c, _ in want.values())
    k = r.health.kpis
    assert int(k["notables_24h"]) == len(splunk.notables)
    assert int(k["notables_open_24h"]) == sum(n["status_end"] != "true" for n in splunk.notables)


@splunk_only
def test_splunk_budget_caps_and_marks_the_pull_incomplete(splunk):
    r = build_adapter("splunk_alerts", EDR, "Splunk ES", _splunk_settings(max_groups=25, summary=False)).fetch(None)
    assert len(r.findings) == 25 and not r.complete and r.stats["capped"]


@splunk_only
def test_splunk_errors_fail_loudly_and_tls_stays_verified(splunk):
    with pytest.raises(RuntimeError, match="(?i)macro"):
        build_adapter("splunk_alerts", EDR, "Splunk", _splunk_settings(
            search="search `no_such_notable_macro` | head {limit}", summary=False)).fetch(None)
    with pytest.raises(Exception, match="(?i)certificate"):  # the system CAs do not know the private CA
        build_adapter("splunk_alerts", EDR, "Splunk", {**_splunk_settings(summary=False), "ca_bundle": None}).fetch(None)
    with pytest.raises(Exception, match="401"):
        build_adapter("splunk_alerts", EDR, "Splunk", _splunk_settings(token="not-a-token", summary=False)).fetch(None)


@splunk_only
def test_splunk_read_only_role_cannot_see_other_indexes(splunk):
    """The token's role searches notable* only: an override that asks for another index gets nothing back."""
    splunk.admin.ingest("main", S.splunk_notables(10, seed=3, now=datetime.now(timezone.utc)))
    splunk.admin.wait_indexed("main", 10)                  # the admin sees them; the token's role must not
    r = build_adapter("splunk_alerts", EDR, "Splunk", _splunk_settings(
        search="search index=main earliest=-24h | head {limit}", summary=False, format="splunk_notable")).fetch(None)
    assert r.stats.get("records_in", 0) == 0 and not r.findings

