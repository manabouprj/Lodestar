"""Read SIEM alerts that the SIEM pushes to a queue: Kafka, Azure Event Hubs, Amazon Kinesis or object storage.

Why a queue: SIEM search APIs are shared and capped (Log Analytics: 200 requests per 30 s per user and
500,000 rows per query; Splunk: a concurrent-search quota per role). Instead of LODESTAR searching every few
minutes, the SIEM pushes each alert or incident once, as it happens, and LODESTAR reads the queue on its own
schedule. Nothing is searched, the SIEM sends only alerts (never raw logs), and a LODESTAR outage loses nothing:
the queue keeps the messages for its retention period.

Typical producers
  Sentinel   a data export rule for the SecurityAlert / SecurityIncident tables to an Event Hub, or an
             automation rule + Logic App that posts each new incident to the Event Hub
  Splunk     an ES adaptive-response action or a saved search with a webhook / HEC forwarder to Kafka, or a
             scheduled saved search that writes its results to object storage
  Any SIEM   OCSF Detection / Incident Findings written to Kafka, Kinesis or a bucket (e.g. Security Lake)

Positions (Kafka offsets, Kinesis sequence numbers, the last object key) live in LODESTAR's connector cursor and
are stored only after the run succeeded, so a failed run re-reads the same messages (at-least-once, and the
grouping engine de-duplicates by record id). LODESTAR never commits offsets to the broker and never writes to
the queue: it needs read (Listen / Describe + Read / GetRecords) permission only.
"""
from __future__ import annotations

import gzip
import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

MAX_MESSAGE_BYTES = 1_000_000


@dataclass
class QueueRead:
    payloads: list[bytes] = field(default_factory=list)
    positions: dict[str, Any] = field(default_factory=dict)
    lag_messages: int | None = None          # Kafka / Event Hubs: messages still waiting after this read
    lag_seconds: float | None = None         # Kinesis: how far behind the newest record this read ended
    complete: bool = True                    # False when max_messages stopped the read before the queue was drained


def decode(payload: bytes) -> list[dict[str, Any]]:
    """One message -> records. Accepts JSON objects, JSON arrays, JSON lines, gzip, Azure Monitor export
    envelopes {"records": [...]}, Splunk search results {"result": {...}} and HEC envelopes {"event": {...}}."""
    if payload[:2] == b"\x1f\x8b":
        payload = gzip.decompress(payload)
    text = payload.decode("utf-8-sig").strip()
    if not text:
        return []
    try:
        objs = [json.loads(text)]
    except ValueError:
        objs = [json.loads(line) for line in text.splitlines() if line.strip()]    # JSON lines
    out: list[dict[str, Any]] = []
    for obj in objs:
        items = obj if isinstance(obj, list) else [obj]
        for it in items:
            if not isinstance(it, dict):
                raise ValueError("message is not a JSON object")
            if isinstance(it.get("records"), list):
                out.extend(r for r in it["records"] if isinstance(r, dict))
            elif isinstance(it.get("result"), dict):
                out.append(it["result"])
            elif isinstance(it.get("event"), dict):
                out.append(it["event"])
            else:
                out.append(it)
    return out


def _loopback(host: str) -> bool:
    return host.split(":")[0] in ("127.0.0.1", "localhost", "::1")


# ------------------------------------------------------------------ Kafka and Event Hubs (Kafka endpoint)
_KAFKA_MODULE: Any = None            # tests inject a module with the confluent_kafka API


def set_kafka_module(module: Any) -> None:
    global _KAFKA_MODULE
    _KAFKA_MODULE = module


def _kafka() -> Any:
    if _KAFKA_MODULE is not None:
        return _KAFKA_MODULE
    try:
        import confluent_kafka
    except ImportError as exc:
        raise RuntimeError("Kafka / Event Hubs sources need confluent-kafka: pip install 'lodestar-security[siem]'") from exc
    return confluent_kafka


FORBIDDEN_KAFKA = {"enable.ssl.certificate.verification": "false", "ssl.endpoint.identification.algorithm": "none"}


def _watermarks(k: Any, consumer: Any, tp: Any, attempts: int = 5) -> tuple[int, int]:
    """Low and high offsets of one partition. Right after connecting, librdkafka can drop its bootstrap
    connection while it switches to the partition leader and report _DESTROY_BROKER or a transport error for
    this call (seen on GitHub's runners); those are retried, anything else is raised."""
    errors = getattr(k, "KafkaError", None)
    transient = {getattr(errors, n, None) for n in ("_DESTROY_BROKER", "_TRANSPORT", "_TIMED_OUT",
                                                            "_ALL_BROKERS_DOWN", "LEADER_NOT_AVAILABLE",
                                                            "NOT_LEADER_FOR_PARTITION")} - {None}
    for attempt in range(attempts):
        try:
            return consumer.get_watermark_offsets(tp, timeout=10)
        except getattr(k, "KafkaException", RuntimeError) as exc:
            err = exc.args[0] if exc.args else None
            code = err.code() if hasattr(err, "code") else None
            if code not in transient or attempt == attempts - 1:
                raise
            time.sleep(0.5 * (attempt + 1))
    raise AssertionError("unreachable")


class KafkaSource:
    """settings: bootstrap_servers, topic, start_from (latest | earliest, first run only), group_id (lodestar),
    read_timeout_seconds (30: how long one run keeps fetching while messages it saw on the broker are still unread),
    kafka: {extra librdkafka settings, e.g. security.protocol: SASL_SSL, sasl.mechanisms: SCRAM-SHA-512,
    sasl.username, sasl.password}. TLS is required unless the broker is on this machine (local tests)."""

    def __init__(self, settings: dict[str, Any]):
        self.settings = settings
        self.topic = str(settings.get("topic") or "")
        if not self.topic or not settings.get("bootstrap_servers"):
            raise ValueError("kafka source needs bootstrap_servers and topic")
        self.conf = self.config()

    def config(self) -> dict[str, Any]:
        s = self.settings
        conf = {"bootstrap.servers": s["bootstrap_servers"], "group.id": s.get("group_id", "lodestar"),
                "enable.auto.commit": False, "enable.auto.offset.store": False,
                "auto.offset.reset": "earliest" if s.get("start_from") == "earliest" else "latest",
                "client.id": "lodestar-siem-intake"}
        extra = {str(k): v for k, v in (s.get("kafka") or {}).items()}
        for k, bad in FORBIDDEN_KAFKA.items():
            if str(extra.get(k, "")).lower() == bad:
                raise ValueError(f"kafka.{k}={bad} is not allowed: TLS verification cannot be switched off")
        conf.update(extra)
        proto = str(conf.get("security.protocol", "PLAINTEXT")).upper()
        hosts = [h.strip() for h in str(conf["bootstrap.servers"]).split(",")]
        if proto not in ("SSL", "SASL_SSL") and not all(_loopback(h) for h in hosts):
            raise ValueError("kafka source must use TLS: set kafka.security.protocol to SSL or SASL_SSL")
        return conf

    def read(self, positions: dict[str, Any], max_messages: int, poll_timeout: float = 2.0) -> QueueRead:
        k = _kafka()
        consumer = k.Consumer(self.conf)
        out = QueueRead(positions=dict(positions))
        try:
            md = consumer.list_topics(self.topic, timeout=15)
            tmd = md.topics.get(self.topic)
            if tmd is None or getattr(tmd, "error", None) is not None or not tmd.partitions:
                raise RuntimeError(f"topic '{self.topic}' not found or not readable: {getattr(tmd, 'error', None)}")
            start = k.OFFSET_BEGINNING if self.settings.get("start_from") == "earliest" else k.OFFSET_END
            parts = sorted(tmd.partitions)
            consumer.assign([k.TopicPartition(self.topic, p, int(positions.get(f"{self.topic}:{p}", start))) for p in parts])
            # Where each partition ends now. A real broker can answer the first fetches empty while the consumer
            # connects to the partition leaders, so an empty batch ends the read only once every partition has been
            # read to this mark (or the read deadline passed), not at the first empty poll.
            ends: dict[int, int] = {}
            for p in parts:
                low, high = _watermarks(k, consumer, k.TopicPartition(self.topic, p))
                pos = positions.get(f"{self.topic}:{p}")
                first = low if self.settings.get("start_from") == "earliest" else high
                if int(high) > int(first if pos is None else pos):
                    ends[p] = int(high)
            deadline = time.monotonic() + float(self.settings.get("read_timeout_seconds", 30))
            while len(out.payloads) < max_messages:
                batch = consumer.consume(num_messages=min(500, max_messages - len(out.payloads)),
                                         timeout=max(float(poll_timeout), 0.5))
                if not batch:
                    behind = [p for p, end in ends.items() if int(out.positions.get(f"{self.topic}:{p}", -1)) < end]
                    if not behind or time.monotonic() > deadline:
                        break
                    continue
                for m in batch:
                    err = m.error()
                    if err is not None:
                        if err.code() == k.KafkaError._PARTITION_EOF:
                            continue
                        if err.code() == k.KafkaError.GROUP_AUTHORIZATION_FAILED:
                            # LODESTAR keeps its own positions and commits nothing, so it never needs the consumer
                            # group; the client still looks the group up. A read-only login without group rights works.
                            continue
                        raise RuntimeError(f"Kafka error: {err}")
                    out.payloads.append(m.value() or b"")
                    out.positions[f"{self.topic}:{m.partition()}"] = m.offset() + 1
            lag = 0
            for p in parts:
                low, high = _watermarks(k, consumer, k.TopicPartition(self.topic, p))
                pos = out.positions.get(f"{self.topic}:{p}")
                if pos is None:            # nothing read from this partition yet
                    pos = low if self.settings.get("start_from") == "earliest" else high
                    out.positions[f"{self.topic}:{p}"] = pos
                lag += max(0, int(high) - int(pos))
            out.lag_messages = lag
            out.complete = lag == 0
        finally:
            consumer.close()
        return out


class EventHubsSource(KafkaSource):
    """Azure Event Hubs through its Kafka endpoint (Standard tier or above).
    settings: namespace (name or FQDN), event_hub, connection_string (a SAS policy with Listen only), group_id
    (the Event Hub consumer group, default $Default; create a dedicated 'lodestar' group)."""

    def __init__(self, settings: dict[str, Any]):
        ns = str(settings.get("namespace") or "")
        if not ns or not settings.get("event_hub") or not settings.get("connection_string"):
            raise ValueError("eventhubs source needs namespace, event_hub and connection_string")
        host = ns if "." in ns else f"{ns}.servicebus.windows.net"
        merged = {**settings, "bootstrap_servers": host if ":" in host else f"{host}:9093", "topic": settings["event_hub"],
                  "group_id": settings.get("group_id", "$Default"),
                  "kafka": {"security.protocol": "SASL_SSL", "sasl.mechanisms": "PLAIN", "sasl.username": "$ConnectionString",
                            "sasl.password": settings["connection_string"], **(settings.get("kafka") or {})}}
        super().__init__(merged)


# ------------------------------------------------------------------ Amazon Kinesis Data Streams
class KinesisSource:
    """settings: stream (name), region, start_from (latest | earliest), endpoint_url (LocalStack / tests only),
    poll_interval_seconds (0.2: Kinesis allows 5 GetRecords calls per second per shard).
    Credentials: the AWS default chain (task role, IRSA, instance profile). Needs kinesis:ListShards,
    kinesis:GetShardIterator and kinesis:GetRecords on the stream only."""

    def __init__(self, settings: dict[str, Any]):
        self.settings = settings
        if not settings.get("stream"):
            raise ValueError("kinesis source needs stream")
        ep = settings.get("endpoint_url")
        if ep and urlparse(ep).scheme != "https" and not _loopback(urlparse(ep).netloc):
            raise ValueError("kinesis endpoint_url must be https")

    def _client(self):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("Kinesis sources need boto3: pip install 'lodestar-security[siem]'") from exc
        kw = {"region_name": self.settings.get("region")}
        if self.settings.get("endpoint_url"):
            kw["endpoint_url"] = self.settings["endpoint_url"]
        return boto3.client("kinesis", **kw)

    def read(self, positions: dict[str, Any], max_messages: int, poll_timeout: float = 2.0) -> QueueRead:
        c = self._client()
        stream = self.settings["stream"]
        out = QueueRead(positions=dict(positions))
        shards, token = [], None
        while True:
            r = c.list_shards(NextToken=token) if token else c.list_shards(StreamName=stream)
            shards += [s["ShardId"] for s in r.get("Shards", [])]
            token = r.get("NextToken")
            if not token:
                break
        pause = float(self.settings.get("poll_interval_seconds", 0.2))
        behind = 0
        for shard in sorted(shards):
            seq = positions.get(shard)
            kw: dict[str, Any] = {"StreamName": stream, "ShardId": shard}
            if seq and str(seq).startswith("ts:"):          # first run found the shard empty: start from then
                kw.update(ShardIteratorType="AT_TIMESTAMP", Timestamp=float(str(seq)[3:]))
            elif seq:
                kw.update(ShardIteratorType="AFTER_SEQUENCE_NUMBER", StartingSequenceNumber=str(seq))
            elif self.settings.get("start_from") == "earliest":
                kw["ShardIteratorType"] = "TRIM_HORIZON"
            else:                                           # LATEST would lose what arrives before the next run
                seq = f"ts:{time.time():.3f}"
                kw.update(ShardIteratorType="AT_TIMESTAMP", Timestamp=float(seq[3:]))
            if seq and shard not in out.positions:
                out.positions[shard] = seq
            it = c.get_shard_iterator(**kw)["ShardIterator"]
            empty = 0
            while it and len(out.payloads) < max_messages:
                r = c.get_records(ShardIterator=it, Limit=min(1000, max_messages - len(out.payloads)))
                recs = r.get("Records", [])
                for rec in recs:
                    out.payloads.append(rec["Data"])
                    out.positions[shard] = rec["SequenceNumber"]
                ms = int(r.get("MillisBehindLatest") or 0)
                it = r.get("NextShardIterator")
                if not recs:
                    empty += 1
                    if ms == 0 or empty >= 3:
                        behind = max(behind, ms)
                        break
                if pause:
                    time.sleep(pause)
            else:
                if it and len(out.payloads) >= max_messages:
                    out.complete = False
        out.lag_seconds = round(behind / 1000, 1)
        out.complete = out.complete and behind == 0
        return out


# ------------------------------------------------------------------ object storage (scheduled exports)
class ObjectStoreSource:
    """settings: path (s3://, az://, gs:// or a folder), pattern (*.json*), max_objects (200 per run), recursive (true:
    sub-folders too). Objects are read in key order; name
    them so that key order is time order (Sentinel data export and Splunk outputs do: y=/m=/d=/h=)."""

    def __init__(self, settings: dict[str, Any], base=None):
        from ..objstore import open_location
        if not settings.get("path"):
            raise ValueError("objstore source needs path")
        self.store = open_location(settings["path"], base=base)
        self.pattern = settings.get("pattern") or "*.json*"
        self.max_objects = int(settings.get("max_objects", 200))
        self.recursive = bool(settings.get("recursive", True))

    def read(self, positions: dict[str, Any], max_messages: int, poll_timeout: float = 0) -> QueueRead:
        out = QueueRead(positions=dict(positions))
        if not self.store.exists():
            raise RuntimeError(f"location not found or not readable: {self.store.url}")
        last = str(positions.get("key") or "")
        objs = sorted((o for o in self.store.list([self.pattern], recursive=self.recursive) if o.key > last),
                      key=lambda o: o.key)
        cap = self.max_objects
        for o in objs[:cap]:
            out.payloads.append(self.store.read(o.key))
            out.positions["key"] = o.key
        out.lag_messages = max(0, len(objs) - cap)
        out.complete = out.lag_messages == 0
        return out


BACKENDS = {"kafka": KafkaSource, "eventhubs": EventHubsSource, "kinesis": KinesisSource, "objstore": ObjectStoreSource}
