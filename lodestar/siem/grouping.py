"""Group and de-duplicate SIEM alerts before any agent ranks them.

One incident shows up as many alerts: the same rule fires every five minutes on one host, three tools raise the
same detection, a status update re-sends an alert. Ranking each copy would flood the focus queue and make AI
token cost grow with log volume. So LODESTAR ranks *groups*:

  group key   = class (alert or incident) + analytic rule + asset + user        (settings: group_by)
  one group   = one Finding, with the alert count, first and last seen, the worst severity, the open state,
                the products and MITRE ATT&CK tactics involved, a few sample record ids and links to the SIEM.

The number of groups depends on how many distinct (rule, asset, user) combinations are active, not on how many
alerts or log lines there are, so a 100x busier day produces about the same number of findings.

* De-duplication: records with the same uid are counted once (the latest state wins), within a batch and,
  for queue sources, across runs through the open groups carried in the cursor.
* Pre-aggregated rows (the SIEM already ran `summarize count() by ...`) carry `count`; they merge the same way.
* Incidents are already the SOC's grouping: group_by [uid] keeps one finding per incident.
* A budget (`max_groups`, default 500) keeps the worst groups (severity, then open, then count, then recency)
  and reports how many were left out, so one noisy day cannot push thousands of rows into the agents.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from ..models import Domain, Finding, FindingType, Severity, Status
from .ocsf import INCIDENT_FINDING, OPEN_STATUS, SEVERITY_NAME

DEFAULT_GROUP_BY = ("analytic", "asset", "user")
MAX_UIDS = 64           # alert ids remembered per carried group (queue sources, as 12-hex hashes), to drop re-deliveries


def _ms_to_dt(ms: int | None) -> datetime | None:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc) if ms else None


def _part(ev: dict[str, Any], name: str) -> str:
    fi = ev.get("finding_info") or {}
    if name == "analytic":
        return str((fi.get("analytic") or {}).get("name") or fi.get("title") or "")
    if name == "asset":
        r = (ev.get("resources") or [{}])[0] if ev.get("resources") else {}
        return str(r.get("name") or r.get("ip") or "")
    if name == "user":
        return str(((ev.get("actor") or {}).get("user") or {}).get("name") or "")
    if name == "uid":
        return str(fi.get("uid") or "")
    if name == "product":
        return str(((ev.get("metadata") or {}).get("product") or {}).get("name") or "")
    raise ValueError(f"unknown group_by field '{name}' - use analytic, asset, user, uid or product")


def group_id(ev: dict[str, Any], by: Iterable[str]) -> str:
    by = tuple(by)
    if by == DEFAULT_GROUP_BY and int(ev.get("class_uid") or 0) == INCIDENT_FINDING:
        by = ("uid",)                       # an incident is already the SOC's own grouping: never merge two
    key = "|".join([str(ev.get("class_uid"))] + [_part(ev, b).lower() for b in by])
    return hashlib.sha1(key.encode()).hexdigest()[:16]


@dataclass
class AlertGroup:
    gid: str
    class_uid: int
    title: str
    asset: str | None = None
    ip: str | None = None
    user: str | None = None
    count: int = 0
    open_count: int = 0
    severity_id: int = 0
    first_ms: int | None = None
    last_ms: int | None = None
    status_id: int = 1
    desc: str = ""
    products: list[str] = field(default_factory=list)
    attacks: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)
    uids: list[str] = field(default_factory=list)
    touched: bool = False                       # changed in this run (emitted); carried-only groups are not

    @classmethod
    def new(cls, gid: str, ev: dict[str, Any]) -> "AlertGroup":
        fi = ev.get("finding_info") or {}
        r = (ev.get("resources") or [{}])[0] if ev.get("resources") else {}
        return cls(gid=gid, class_uid=int(ev.get("class_uid") or 2004),
                   title=str((fi.get("analytic") or {}).get("name") or fi.get("title") or "Untitled alert"),
                   asset=r.get("name") or None, ip=r.get("ip") or None,
                   user=((ev.get("actor") or {}).get("user") or {}).get("name") or None, desc=str(fi.get("desc") or ""))

    def add(self, ev: dict[str, Any]) -> bool:
        """Merge one record. Returns False when it was a duplicate (same uid already counted)."""
        fi = ev.get("finding_info") or {}
        uid = str(fi.get("uid") or "")
        n = max(1, int(ev.get("count") or 1))
        key = hashlib.sha1(uid.encode()).hexdigest()[:12] if uid else ""
        dup = bool(key) and n == 1 and key in self.uids
        st = int(ev.get("status_id") or 1)
        oc = ev.get("open_count")
        if not dup:
            self.count += n
            self.open_count += int(oc) if oc is not None else (n if st in OPEN_STATUS else 0)
            if key and n == 1:
                self.uids = (self.uids + [key])[-MAX_UIDS:]
        elif st not in OPEN_STATUS and self.open_count > 0:       # a status update to an alert already counted
            self.open_count -= 1
        self.touched = True
        self.severity_id = max(self.severity_id, int(ev.get("severity_id") or 0))
        f, last = fi.get("first_seen_time") or ev.get("time"), fi.get("last_seen_time") or ev.get("time")
        if f:
            self.first_ms = min(self.first_ms or f, f)
        if last:
            if self.last_ms is None or last >= self.last_ms:
                self.status_id = st if self.class_uid == INCIDENT_FINDING else self.status_id
            self.last_ms = max(self.last_ms or last, last)
        if self.class_uid != INCIDENT_FINDING:
            self.status_id = 1 if self.open_count > 0 else (3 if st == 3 else 4)
        prod = ((ev.get("metadata") or {}).get("product") or {}).get("name")
        for p in ([prod] if prod else []):
            for one in str(p).split(", "):
                if one and one not in self.products:
                    self.products.append(one)
        for a in fi.get("attacks") or []:
            name = (a.get("tactic") or {}).get("name") or (a.get("technique") or {}).get("uid")
            if name and name not in self.attacks:
                self.attacks.append(name)
        link = fi.get("src_url")
        if link and link not in self.links and len(self.links) < 3:
            self.links.append(link)
        for s in (ev.get("sample_ids") or ([uid] if uid and n == 1 else [])):
            if s not in self.samples and len(self.samples) < 5:
                self.samples.append(s)
        if not self.asset:
            r = (ev.get("resources") or [{}])[0] if ev.get("resources") else {}
            self.asset, self.ip = r.get("name") or self.asset, r.get("ip") or self.ip
        return not dup

    # carried in a queue source's cursor between runs
    def to_state(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in ("gid", "class_uid", "title", "asset", "ip", "user", "count", "open_count",
                                           "severity_id", "first_ms", "last_ms", "status_id", "desc", "products",
                                           "attacks", "links", "samples", "uids")}
        return d

    @classmethod
    def from_state(cls, d: dict[str, Any]) -> "AlertGroup":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__ and k != "touched"})

    def to_finding(self, domain: Domain, product: str, platform: str, open_override: bool | None = None) -> Finding:
        sev = Severity(SEVERITY_NAME.get(self.severity_id, "medium"))
        if self.class_uid == INCIDENT_FINDING:
            status = Status.OPEN if self.status_id == 1 else Status.IN_PROGRESS if self.status_id in (2, 3) else Status.RESOLVED
            ftype = FindingType.INCIDENT
        else:
            is_open = self.open_count > 0 if open_override is None else open_override
            status = Status.OPEN if is_open else (Status.FALSE_POSITIVE if self.status_id == 3 else Status.RESOLVED)
            ftype = FindingType.DETECTION
        first, last = _ms_to_dt(self.first_ms), _ms_to_dt(self.last_ms)
        where = self.asset or self.ip
        noun = "alert" if self.count == 1 else "alerts"
        desc = f"{self.count} {noun} from {', '.join(self.products[:3]) or platform}"
        if self.class_uid != INCIDENT_FINDING:
            desc += f", {self.open_count} still open"
        if self.desc:
            desc += f". {self.desc}"
        evidence: dict[str, Any] = {"alert_count": self.count, "open_alerts": self.open_count, "siem": platform,
                                    "siem_links": self.links, "sample_record_ids": self.samples, "group_id": self.gid}
        if self.products:
            evidence["products"] = self.products[:5]
        if self.attacks:
            evidence["mitre"] = self.attacks[:10]
        if self.ip:
            evidence["ip"] = self.ip
        kw: dict[str, Any] = {}
        if first:
            kw["first_seen"] = first
        if last:
            kw["last_seen"] = last
        return Finding(finding_id=f"{domain.value}-siem-{self.gid}", domain=domain, source=product, finding_type=ftype,
                       title=self.title[:300], description=desc[:2000], severity=sev, status=status, asset_id=where,
                       user_id=self.user, entity_keys=[self.ip] if self.ip and self.ip != where else [],
                       evidence=evidence, **kw)


def latest_by_uid(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Keep the newest state of each single alert (Sentinel writes a new SecurityAlert row on every status change)."""
    best: dict[str, dict[str, Any]] = {}
    rest: list[dict[str, Any]] = []
    for ev in events:
        uid = str((ev.get("finding_info") or {}).get("uid") or "")
        if not uid or int(ev.get("count") or 1) > 1:
            rest.append(ev)
            continue
        cur = best.get(uid)
        if cur is None or (ev.get("time") or 0) >= (cur.get("time") or 0):
            best[uid] = ev
    out = rest + list(best.values())
    return out, len(events) - len(out)


def group_events(events: list[dict[str, Any]], by: Iterable[str] = DEFAULT_GROUP_BY,
                 prior: dict[str, AlertGroup] | None = None) -> tuple[dict[str, AlertGroup], int]:
    by = tuple(by)
    groups = dict(prior or {})
    dups = 0
    for ev in events:
        gid = group_id(ev, by)
        g = groups.get(gid)
        if g is None:
            g = groups[gid] = AlertGroup.new(gid, ev)
        if not g.add(ev):
            dups += 1
    return groups, dups


def rank_key(g: AlertGroup) -> tuple:
    return (g.severity_id, g.open_count > 0 or g.status_id in OPEN_STATUS, g.count, g.last_ms or 0)


def select(groups: list[AlertGroup], max_groups: int) -> tuple[list[AlertGroup], list[AlertGroup]]:
    ordered = sorted(groups, key=rank_key, reverse=True)
    return ordered[:max_groups], ordered[max_groups:]
