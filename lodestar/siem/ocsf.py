"""Normalise SIEM alerts and incidents to OCSF (Open Cybersecurity Schema Framework, schema 1.3).

Each SIEM names the same thing differently: Sentinel says `AlertSeverity` and `CompromisedEntity`, Splunk ES
says `urgency` and `dest`. Before LODESTAR groups or ranks anything, every record is mapped to the same two
OCSF classes, so the grouping engine and the agents compare like with like:

  Detection Finding (class_uid 2004)   one alert raised by an analytic rule, or a group of them (`count`)
  Incident Finding  (class_uid 2005)   one SOC incident / notable event that a person works on

Only the OCSF attributes LODESTAR uses are filled. Each mapper takes one record in the vendor's own shape
(a Log Analytics row, a Splunk search result, a message from a queue) and returns a plain dict:

  class_uid, category_uid (2 = Findings), activity_id, type_uid, time (epoch ms), severity_id, status_id,
  count (alerts the record stands for: 1 for a single alert, N for a row the SIEM already aggregated),
  finding_info {uid, title, desc, types, analytic {name, uid}, first_seen_time, last_seen_time,
                attacks [{tactic {name}}, {technique {uid}}], src_url}
  resources [{type, name, ip}]   actor {user {name}}   metadata {version, product {name, vendor_name}, uid}
  unmapped {...}                 vendor fields kept for debugging; the privacy filter drops them

`src_url` is the link back to the record in the SIEM: the evidence stays in the SIEM, LODESTAR keeps the link.
Reference: https://schema.ocsf.io/1.3.0/classes/detection_finding and .../incident_finding
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote

OCSF_VERSION = "1.3.0"
DETECTION_FINDING = 2004
INCIDENT_FINDING = 2005
FINDINGS_CATEGORY = 2

# severity_id: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal
SEVERITY_ID = {"informational": 1, "info": 1, "low": 2, "medium": 3, "moderate": 3, "high": 4, "critical": 5, "fatal": 6}
SEVERITY_NAME = {0: "medium", 1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical", 6: "critical"}
# status_id (shared meaning across the two classes): 1 New, 2 In Progress, 3 Suppressed / On Hold, 4 Resolved, 5 Closed
STATUS_ID = {"new": 1, "open": 1, "active": 2, "inprogress": 2, "in progress": 2, "in_progress": 2, "pending": 2,
             "suppressed": 3, "dismissed": 3, "benign": 3, "false positive": 3, "falsepositive": 3,
             "resolved": 4, "closed": 5}
OPEN_STATUS = (1, 2)
# Splunk ES urgency rank and Sentinel severity rank used by the SIEM-side aggregation queries
RANK_TO_SEVERITY_ID = {5: 5, 4: 4, 3: 3, 2: 2, 1: 1, 0: 0}


def parse_dt(value: Any) -> datetime | None:
    # local import: the connector adapters import this package
    from ..agents.connectors.adapters.file_drop import parse_dt as _parse
    return _parse(value)


def epoch_ms(value: Any) -> int | None:
    d = parse_dt(value)
    return int(d.timestamp() * 1000) if d else None


def severity_id(value: Any) -> int:
    if value in (None, ""):
        return 0
    s = str(value).strip().lower()
    if s in SEVERITY_ID:
        return SEVERITY_ID[s]
    try:
        n = float(s)
    except ValueError:
        return 0
    return int(max(0, min(6, n)))


def status_id(value: Any) -> int:
    if value in (None, ""):
        return 1
    return STATUS_ID.get(str(value).strip().lower(), 1)


def _list(value: Any) -> list[Any]:
    """Log Analytics returns dynamic columns as JSON strings; Splunk returns multivalue fields as lists."""
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.startswith("["):
            try:
                out = json.loads(s)
                return out if isinstance(out, list) else [out]
            except ValueError:
                pass
        return [p.strip() for p in s.split(",") if p.strip()]
    return [value]


def _clean(v: Any) -> str | None:
    if v in (None, "", "-", "unknown", "N/A"):
        return None
    return str(v)


def attacks(tactics: Any = None, techniques: Any = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for t in _list(tactics):
        for part in _list(t) if isinstance(t, str) else [t]:
            if part and {"tactic": {"name": str(part)}} not in out:
                out.append({"tactic": {"name": str(part)}})
    for t in _list(techniques):
        for m in re.findall(r"T\d{4}(?:\.\d{3})?", str(t)):
            if {"technique": {"uid": m}} not in out:
                out.append({"technique": {"uid": m}})
    return out[:20]


def event(*, class_uid: int, uid: str, title: str, sev: int, status: int, first: Any, last: Any, product: str,
          vendor: str, analytic: str | None = None, desc: str = "", host: str | None = None, ip: str | None = None,
          user: str | None = None, link: str | None = None, count: int = 1, tactics: Any = None,
          techniques: Any = None, unmapped: dict[str, Any] | None = None, open_count: int | None = None) -> dict[str, Any]:
    f_ms, l_ms = epoch_ms(first), epoch_ms(last)
    f_ms = f_ms or l_ms
    l_ms = l_ms or f_ms
    ev: dict[str, Any] = {
        "class_uid": class_uid, "category_uid": FINDINGS_CATEGORY,
        "activity_id": 3 if status in (4, 5) else 1, "severity_id": sev, "status_id": status,
        "time": l_ms, "count": max(1, int(count or 1)),
        "finding_info": {"uid": str(uid), "title": str(title or "Untitled alert")[:300], "desc": str(desc or "")[:2000],
                         "types": ["Incident" if class_uid == INCIDENT_FINDING else "Alert"],
                         "analytic": {"name": str(analytic or title or "")[:300]},
                         "first_seen_time": f_ms, "last_seen_time": l_ms,
                         "attacks": attacks(tactics, techniques), "src_url": link},
        "resources": [r for r in ([{"type": "host", "name": host, "ip": ip}] if (host or ip) else [])],
        "actor": {"user": {"name": user}} if user else {},
        "metadata": {"version": OCSF_VERSION, "product": {"name": product, "vendor_name": vendor}, "uid": str(uid)},
        "unmapped": unmapped or {},
    }
    ev["type_uid"] = class_uid * 100 + ev["activity_id"]
    if open_count is not None:
        ev["open_count"] = int(open_count)
    return ev


# ------------------------------------------------------------------ Microsoft Sentinel
def sentinel_entities(raw: Any) -> dict[str, str | None]:
    """The SecurityAlert `Entities` column: [{"Type": "host", "HostName": ...}, {"Type": "account", "Name": ...,
    "UPNSuffix": ...}, {"Type": "ip", "Address": ...}]. Entities given only as {"$ref": n} are skipped."""
    out: dict[str, str | None] = {"host": None, "user": None, "ip": None}
    for e in _list(raw):
        if not isinstance(e, dict):
            continue
        t = str(e.get("Type", "")).lower()
        if t == "host" and not out["host"]:
            out["host"] = _clean(e.get("HostName")) or _clean(e.get("NetBiosName"))
        elif t == "account" and not out["user"]:
            name, suffix = _clean(e.get("Name")), _clean(e.get("UPNSuffix"))
            out["user"] = f"{name}@{suffix}" if name and suffix else name
        elif t == "ip" and not out["ip"]:
            out["ip"] = _clean(e.get("Address"))
    return out


def sentinel_alert(row: dict[str, Any]) -> dict[str, Any]:
    """One SecurityAlert row (Log Analytics query, or a Sentinel data-export / Logic App message)."""
    ent = sentinel_entities(row.get("Entities"))
    host = ent["host"] or _clean(row.get("CompromisedEntity"))
    return event(class_uid=DETECTION_FINDING, uid=row.get("SystemAlertId") or row.get("VendorOriginalId") or "",
                 title=row.get("AlertName") or row.get("DisplayName"), analytic=row.get("AlertName"),
                 sev=severity_id(row.get("AlertSeverity")), status=status_id(row.get("Status")),
                 first=row.get("StartTime") or row.get("TimeGenerated"), last=row.get("EndTime") or row.get("TimeGenerated"),
                 product=row.get("ProductName") or "Microsoft Sentinel", vendor="Microsoft", desc=row.get("Description", ""),
                 host=host, ip=ent["ip"], user=ent["user"], link=_clean(row.get("AlertLink")),
                 tactics=row.get("Tactics"), techniques=row.get("Techniques"),
                 unmapped={k: row.get(k) for k in ("ProviderName", "VendorName", "Type") if row.get(k)})


def sentinel_alert_group(row: dict[str, Any]) -> dict[str, Any]:
    """One row of the SIEM-side aggregation (`summarize ... by AlertName, Asset, Account`): it already stands for
    `AlertCount` alerts, so LODESTAR never sees the individual alerts."""
    rank = int(float(row.get("SevRank") or 0))
    open_n = int(float(row.get("OpenCount") or 0))
    products = _list(row.get("Products"))
    ids = _list(row.get("SampleIds"))
    uid = f"{row.get('AlertName')}|{row.get('Asset')}|{row.get('Account')}"
    return event(class_uid=DETECTION_FINDING, uid=uid, title=row.get("AlertName"), analytic=row.get("AlertName"),
                 sev={4: 4, 3: 3, 2: 2, 1: 1}.get(rank, 0), status=1 if open_n else 4, open_count=open_n,
                 first=row.get("FirstSeen"), last=row.get("LastSeen"), product=", ".join(map(str, products[:3])) or "Microsoft Sentinel",
                 vendor="Microsoft", host=_clean(row.get("Asset")), ip=_clean(row.get("Ip")), user=_clean(row.get("Account")),
                 link=_clean(row.get("Link")), count=int(float(row.get("AlertCount") or 1)), tactics=row.get("Tactics"),
                 techniques=row.get("Techniques"), unmapped={"sample_ids": [str(i) for i in ids[:5]]})


def sentinel_incident(row: dict[str, Any]) -> dict[str, Any]:
    """One SecurityIncident row: the SOC's own case. Hosts and accounts come from the incident's alerts when the
    query joins them in (`Asset`, `Account` columns); otherwise the incident has no entity."""
    extra = row.get("AdditionalData")
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            extra = {}
    extra = extra if isinstance(extra, dict) else {}
    num = row.get("IncidentNumber")
    alerts = row.get("AlertCount") or extra.get("alertsCount") or len(_list(row.get("AlertIds"))) or 1
    return event(class_uid=INCIDENT_FINDING, uid=str(num if num not in (None, "") else row.get("IncidentName", "")),
                 title=row.get("Title"), analytic=row.get("Title"), sev=severity_id(row.get("Severity")),
                 status=status_id("resolved" if str(row.get("Status", "")).lower() == "closed" else row.get("Status")),
                 first=row.get("FirstActivityTime") or row.get("CreatedTime"),
                 last=row.get("LastActivityTime") or row.get("LastModifiedTime") or row.get("TimeGenerated"),
                 product=row.get("ProviderName") or "Microsoft Sentinel", vendor="Microsoft", desc=row.get("Description", ""),
                 host=_clean(row.get("Asset")), user=_clean(row.get("Account")), link=_clean(row.get("IncidentUrl")),
                 count=int(float(alerts)), tactics=row.get("Tactics") or extra.get("tactics"),
                 techniques=row.get("Techniques") or extra.get("techniques"),
                 unmapped={"classification": row.get("Classification")} if row.get("Classification") else {})


# ------------------------------------------------------------------ Splunk Enterprise Security
def splunk_link(web_url: str | None, event_id: Any = None, rule: Any = None) -> str | None:
    """Incident Review deep link. `web_url` is Splunk Web (https://splunk.example), not the 8089 API port."""
    if not web_url:
        return None
    base = f"{web_url.rstrip('/')}/en-US/app/SplunkEnterpriseSecuritySuite/incident_review"
    if event_id:
        return f"{base}?search=" + quote(f"event_id={event_id}")
    if rule:
        return f"{base}?search=" + quote('rule_name="' + str(rule) + '"')
    return base


def _splunk_status(row: dict[str, Any]) -> int:
    if str(row.get("status_end", "")).lower() in ("true", "1"):
        return 4
    return status_id(row.get("status_label") or row.get("status") or "new")


def splunk_notable(row: dict[str, Any], web_url: str | None = None) -> dict[str, Any]:
    """One Splunk ES notable event (search result, alert action, or HEC message forwarded to a queue)."""
    rule = row.get("rule_name") or row.get("search_name") or row.get("rule_title")
    host = _clean(row.get("dest")) or _clean(row.get("dest_host")) or _clean(row.get("src")) or _clean(row.get("orig_host"))
    ip = _clean(row.get("dest_ip")) or _clean(row.get("src_ip"))
    mitre = row.get("annotations.mitre_attack") or row.get("mitre_technique_id")
    return event(class_uid=DETECTION_FINDING, uid=row.get("event_id") or row.get("orig_sid") or "",
                 title=row.get("rule_title") or rule, analytic=rule, sev=severity_id(row.get("urgency") or row.get("severity")),
                 status=_splunk_status(row), first=row.get("_time"), last=row.get("_time"), product="Splunk Enterprise Security",
                 vendor="Splunk", desc=row.get("rule_description", ""), host=host, ip=ip, user=_clean(row.get("user")),
                 link=splunk_link(web_url, row.get("event_id")), tactics=row.get("annotations.mitre_attack.mitre_tactic"),
                 techniques=mitre, unmapped={k: row.get(k) for k in ("security_domain", "owner") if row.get(k)})


def splunk_notable_group(row: dict[str, Any], web_url: str | None = None) -> dict[str, Any]:
    """One row of the SIEM-side aggregation (`stats count ... by rule_name, asset, user`)."""
    rank = int(float(row.get("urg_rank") or 0))
    open_n = int(float(row.get("open_count") or 0))
    rule = row.get("rule_name")
    uid = f"{rule}|{row.get('asset')}|{row.get('user')}"
    return event(class_uid=DETECTION_FINDING, uid=uid, title=rule, analytic=rule, sev=RANK_TO_SEVERITY_ID.get(rank, 0),
                 status=1 if open_n else 4, open_count=open_n, first=row.get("first_seen"), last=row.get("last_seen"),
                 product="Splunk Enterprise Security", vendor="Splunk", host=_clean(row.get("asset")),
                 user=_clean(row.get("user")), link=splunk_link(web_url, row.get("sample_event_id"), rule),
                 count=int(float(row.get("alert_count") or 1)), techniques=row.get("mitre"),
                 unmapped={"sample_ids": [str(row["sample_event_id"])] if row.get("sample_event_id") else [],
                           "security_domain": row.get("domains")})


# ------------------------------------------------------------------ OCSF passthrough and detection
def ocsf(row: dict[str, Any]) -> dict[str, Any]:
    """A record that is already OCSF (Detection or Incident Finding), e.g. from a security data lake (Amazon
    Security Lake, Sentinel data lake) or a SIEM that exports OCSF. Fields LODESTAR does not use are ignored."""
    if int(row.get("class_uid") or 0) not in (DETECTION_FINDING, INCIDENT_FINDING):
        raise ValueError(f"OCSF class {row.get('class_uid')} is not a Detection or Incident Finding")
    fi = row.get("finding_info") or {}
    res = (row.get("resources") or [{}])[0] if row.get("resources") else {}
    dev = row.get("device") or {}
    user = ((row.get("actor") or {}).get("user") or {}).get("name")
    prod = ((row.get("metadata") or {}).get("product") or {})
    return event(class_uid=int(row["class_uid"]), uid=fi.get("uid") or (row.get("metadata") or {}).get("uid") or "",
                 title=fi.get("title"), analytic=(fi.get("analytic") or {}).get("name"), sev=int(row.get("severity_id") or 0),
                 status=int(row.get("status_id") or 1), first=fi.get("first_seen_time") or row.get("time"),
                 last=fi.get("last_seen_time") or row.get("time"), product=prod.get("name") or "OCSF source",
                 vendor=prod.get("vendor_name") or "", desc=fi.get("desc", ""), host=res.get("name") or dev.get("hostname"),
                 ip=res.get("ip") or dev.get("ip"), user=user, link=fi.get("src_url") or row.get("src_url"),
                 count=int(row.get("count") or 1),
                 tactics=[(a.get("tactic") or {}).get("name") for a in fi.get("attacks") or [] if a.get("tactic")],
                 techniques=[(a.get("technique") or {}).get("uid") for a in fi.get("attacks") or [] if a.get("technique")])


MAPPERS: dict[str, Callable[..., dict[str, Any]]] = {
    "sentinel_alert": sentinel_alert, "sentinel_alert_group": sentinel_alert_group, "sentinel_incident": sentinel_incident,
    "splunk_notable": splunk_notable, "splunk_notable_group": splunk_notable_group, "ocsf": ocsf,
}
TAKES_WEB_URL = ("splunk_notable", "splunk_notable_group")


def detect_format(rec: dict[str, Any]) -> str | None:
    """Recognise a record by its shape. None = not an alert or incident (e.g. a raw log line)."""
    if "class_uid" in rec and "finding_info" in rec:
        return "ocsf"
    if "AlertCount" in rec and "AlertName" in rec:
        return "sentinel_alert_group"
    if "SystemAlertId" in rec or rec.get("Type") == "SecurityAlert":
        return "sentinel_alert"
    if "IncidentNumber" in rec or rec.get("Type") == "SecurityIncident":
        return "sentinel_incident"
    if "alert_count" in rec and "rule_name" in rec:
        return "splunk_notable_group"
    if "rule_name" in rec and ("urgency" in rec or "event_id" in rec or "status_label" in rec):
        return "splunk_notable"
    return None


def to_ocsf(rec: dict[str, Any], fmt: str = "auto", web_url: str | None = None) -> dict[str, Any]:
    kind = detect_format(rec) if fmt == "auto" else fmt
    if kind is None:
        raise ValueError("not an alert or incident record (LODESTAR does not take raw logs)")
    if kind not in MAPPERS:
        raise ValueError(f"unknown format '{kind}' - use one of {sorted(MAPPERS)} or auto")
    fn = MAPPERS[kind]
    return fn(rec, web_url) if kind in TAKES_WEB_URL else fn(rec)


def seen_at(ev: dict[str, Any]) -> datetime | None:
    return parse_dt((ev.get("finding_info") or {}).get("last_seen_time") or ev.get("time"))
