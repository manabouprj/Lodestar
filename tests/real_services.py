"""Set up the real services in deploy/compose/docker-compose.real-services.yml for LODESTAR's connector tests, and
put FICTIONAL data into them. Used by scripts/real-services.sh (setup) and tests/test_real_services.py (data).

Splunk: Enterprise Security is a paid app that a test container cannot have, so this creates the two things the
splunk_alerts adapter relies on from ES: a `notable` search macro and an index holding notable events with ES's
field names. Everything else is the real product: the REST export API, token authentication, a role that can
search only that index, the SPL engine running LODESTAR's own queries, and TLS with a private CA.

Kafka: a SCRAM-SHA-512 user `lodestar` with Describe and Read on topics named lodestar-* and nothing else, so the
tests also show the siem_queue adapter works with the read-only permissions the documentation asks for.
"""
from __future__ import annotations

import json
import subprocess
import time
from typing import Any

import httpx

SPLUNK_ROLE = "lodestar_reader"
SPLUNK_USER = "lodestar_svc"
SPLUNK_SOURCETYPE = "lodestar:notable"
KAFKA_USER = "lodestar"
KAFKA_TOPIC_PREFIX = "lodestar-"


# ------------------------------------------------------------------ Splunk
class Splunk:
    def __init__(self, url: str, admin_password: str, ca: str):
        self.url = url.rstrip("/")
        self.c = httpx.Client(auth=("admin", admin_password), verify=ca, timeout=120, trust_env=False)

    def _post(self, path: str, data: Any = None, ok: tuple[int, ...] = (200, 201), params: dict | None = None,
              **kw) -> httpx.Response:
        r = self.c.post(f"{self.url}{path}", params={"output_mode": "json", **(params or {})}, data=data, **kw)
        if r.status_code not in ok:
            raise RuntimeError(f"Splunk {path}: HTTP {r.status_code} {r.text[:300]}")
        return r

    def _exists(self, path: str) -> bool:
        return self.c.get(f"{self.url}{path}", params={"output_mode": "json"}).status_code == 200

    def setup(self, index: str = "notable") -> str:
        """Index, sourcetype, `notable` macro, read-only role and user; returns a token for that user."""
        self.use_index(index)
        if not self._exists(f"/servicesNS/nobody/search/configs/conf-props/{SPLUNK_SOURCETYPE}"):
            self._post("/servicesNS/nobody/search/configs/conf-props",
                       {"name": SPLUNK_SOURCETYPE, "KV_MODE": "json", "SHOULD_LINEMERGE": "false",
                        "TIME_PREFIX": '"time":\\s*', "TIME_FORMAT": "%s.%3N", "MAX_TIMESTAMP_LOOKAHEAD": "20"})
            self._post(f"/servicesNS/nobody/search/configs/conf-props/{SPLUNK_SOURCETYPE}/acl",
                       {"sharing": "global", "owner": "nobody", "perms.read": "*", "perms.write": "admin"})
        role = {"srchIndexesAllowed": "notable*", "srchIndexesDefault": "notable", "capabilities": "search"}
        if self._exists(f"/services/authorization/roles/{SPLUNK_ROLE}"):
            self._post(f"/services/authorization/roles/{SPLUNK_ROLE}", role)
        else:
            self._post("/services/authorization/roles", {"name": SPLUNK_ROLE, **role})
        if not self._exists(f"/services/authentication/users/{SPLUNK_USER}"):
            self._post("/services/authentication/users", {"name": SPLUNK_USER, "roles": SPLUNK_ROLE,
                                                           "password": "Unused-" + str(time.time_ns())})
        self._post("/services/admin/token-auth/tokens_auth", {"disabled": "false"})
        r = self._post("/services/authorization/tokens", {"name": SPLUNK_USER, "audience": "lodestar-tests",
                                                          "expires_on": "+1d"})
        return r.json()["entry"][0]["content"]["token"]

    def use_index(self, index: str) -> None:
        """Create `index` if needed and point the `notable` macro at it (one fresh index per test run)."""
        if not self._exists(f"/services/data/indexes/{index}"):
            self._post("/services/data/indexes", {"name": index})
        macro = {"definition": f"index={index}"}
        if self._exists("/servicesNS/nobody/search/admin/macros/notable"):
            self._post("/servicesNS/nobody/search/admin/macros/notable", macro)
        else:
            self._post("/servicesNS/nobody/search/admin/macros", {"name": "notable", **macro})
            self._post("/servicesNS/nobody/search/admin/macros/notable/acl",
                       {"sharing": "global", "owner": "nobody", "perms.read": "*", "perms.write": "admin"})

    def ingest(self, index: str, notables: list[dict[str, Any]], batch: int = 2000) -> None:
        for i in range(0, len(notables), batch):
            lines = []
            for n in notables[i:i + batch]:
                ev = {k: v for k, v in n.items() if k != "_time"}
                lines.append(json.dumps({"time": f"{float(n['_time']):.3f}", **ev}))
            self._post("/services/receivers/simple", "\n".join(lines).encode(),
                       params={"index": index, "sourcetype": SPLUNK_SOURCETYPE, "source": "lodestar-tests",
                               "host": "lodestar-tests"})

    def count(self, index: str) -> int:
        r = self._post("/services/search/jobs/export", {"search": f"search index={index} | stats count",
                                                        "earliest_time": "-30d", "latest_time": "+1d"})
        for line in r.text.splitlines():
            obj = json.loads(line) if line.strip() else {}
            if obj.get("result") and not obj.get("preview"):
                return int(obj["result"]["count"])
        return 0

    def wait_indexed(self, index: str, n: int, timeout: float = 180) -> None:
        deadline = time.time() + timeout
        while (have := self.count(index)) < n:
            if time.time() > deadline:
                raise RuntimeError(f"Splunk indexed {have} of {n} events in {timeout:.0f} s")
            time.sleep(2)


# ------------------------------------------------------------------ Kafka
def kafka_setup(container: str, password: str) -> None:
    """SCRAM user `lodestar` and its read-only ACLs, through the broker's own admin tools."""
    def kafka(*args: str) -> None:
        subprocess.run(["docker", "exec", container, *args], check=True, capture_output=True, timeout=120)
    bs = ("--bootstrap-server", "localhost:9092")
    kafka("/opt/kafka/bin/kafka-configs.sh", *bs, "--alter", "--entity-type", "users", "--entity-name", KAFKA_USER,
          "--add-config", f"SCRAM-SHA-512=[iterations=8192,password={password}]")
    kafka("/opt/kafka/bin/kafka-acls.sh", *bs, "--add", "--allow-principal", f"User:{KAFKA_USER}",
          "--operation", "Read", "--operation", "Describe", "--topic", KAFKA_TOPIC_PREFIX,
          "--resource-pattern-type", "prefixed")


if __name__ == "__main__":        # python tests/real_services.py splunk|kafka ...  (called by scripts/real-services.sh)
    import sys
    what = sys.argv[1]
    if what == "splunk":
        url, password, ca = sys.argv[2:5]
        deadline = time.time() + 600
        while True:
            try:
                print(Splunk(url, password, ca).setup())
                break
            except (httpx.HTTPError, RuntimeError) as exc:    # splunkd still restarting after provisioning
                if time.time() > deadline:
                    raise SystemExit(f"Splunk setup failed: {exc}") from exc
                time.sleep(5)
    elif what == "kafka":
        kafka_setup(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("usage: real_services.py splunk URL ADMIN_PASSWORD CA | kafka CONTAINER PASSWORD")
