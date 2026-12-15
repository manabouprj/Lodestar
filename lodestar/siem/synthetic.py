"""Synthetic SIEM data for tests, demos and sizing (`lodestar siem-simulate`). Everything here is made up.

The shape follows what a large SOC sees: a few noisy detection rules fire on a few hosts all day (long tail,
Zipf-like), most alerts close themselves or are closed by the SOC, and a handful of incidents stay open.
Hosts, accounts and IPs use reserved names (*.example, 192.0.2.0/24, 198.51.100.0/24) so nothing is real.

  sentinel_alerts(n)     SecurityAlert rows as Log Analytics returns them (Entities as a JSON string)
  sentinel_incidents(n)  SecurityIncident rows, AlertIds pointing at the alerts
  splunk_notables(n)     Splunk ES notable events (search result or HEC payload shape)
  raw_logs(n)            raw log lines, which LODESTAR must refuse
  aggregate_sentinel / aggregate_splunk   the same grouping the default KQL / SPL do inside the SIEM, in Python:
                         used by the emulator in tests and by `siem-simulate` to show what crosses the network
"""
from __future__ import annotations

import json
import random
from bisect import bisect
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import accumulate
from typing import Any

RULES = [  # (rule, severity, product, tactic, technique, splunk security_domain)
    ("Suspicious PowerShell command line", "High", "Microsoft Defender for Endpoint", "Execution", "T1059.001", "endpoint"),
    ("Impossible travel activity", "Medium", "Microsoft Entra ID Protection", "InitialAccess", "T1078", "identity"),
    ("Brute force against a cloud account", "Medium", "Microsoft Entra ID Protection", "CredentialAccess", "T1110", "access"),
    ("Ransomware behaviour detected", "High", "Microsoft Defender for Endpoint", "Impact", "T1486", "endpoint"),
    ("Phishing link clicked", "Medium", "Microsoft Defender for Office 365", "InitialAccess", "T1566.002", "email"),
    ("Outbound traffic to a known C2 address", "High", "Microsoft Defender for Endpoint", "CommandAndControl", "T1071", "network"),
    ("Mass download by a single user", "Low", "Microsoft Defender for Cloud Apps", "Exfiltration", "T1567", "network"),
    ("New admin account created", "Low", "Microsoft Entra ID Protection", "Persistence", "T1136", "identity"),
    ("Credential dumping tool", "High", "Microsoft Defender for Endpoint", "CredentialAccess", "T1003", "endpoint"),
    ("Anomalous token use", "Informational", "Microsoft Entra ID Protection", "DefenseEvasion", "T1550", "identity"),
]
URGENCY = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "informational"}
RANK = {"High": 4, "Medium": 3, "Low": 2, "Informational": 1}
SPLUNK_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2}


@lru_cache(maxsize=32)
def _cum_weights(n: int, s: float) -> list[float]:
    return list(accumulate(1 / (i + 1) ** s for i in range(n)))


def _zipf(rng: random.Random, n: int, s: float = 1.2) -> int:
    cum = _cum_weights(n, s)
    return min(n - 1, bisect(cum, rng.random() * cum[-1]))


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sentinel_alerts(n: int, *, seed: int = 7, now: datetime | None = None, hours: float = 24, hosts: int = 400,
                    users: int = 300, open_share: float = 0.25) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    now = now or datetime.now(timezone.utc)
    out = []
    for i in range(n):
        rule, sev, product, tactic, tech, _ = RULES[_zipf(rng, len(RULES))]
        h, u = _zipf(rng, hosts), _zipf(rng, users)
        t = now - timedelta(seconds=rng.uniform(0, hours * 3600))
        ent = [{"$id": "2", "Type": "host", "HostName": f"ws{h:04d}", "DnsDomain": "corp.example"},
               {"$id": "3", "Type": "account", "Name": f"user{u:03d}", "UPNSuffix": "corp.example"},
               {"$id": "4", "Type": "ip", "Address": f"192.0.2.{h % 250 + 1}"}]
        aid = f"{seed:02d}{i:08d}-5e7c-4a1b-9c3d-alert{i % 1000:04d}"
        out.append({
            "TimeGenerated": _iso(t), "SystemAlertId": aid, "AlertName": rule, "DisplayName": rule, "AlertSeverity": sev,
            "Status": "New" if rng.random() < open_share else "Resolved", "ProductName": product, "VendorName": "Microsoft",
            "ProviderName": "MDATP", "StartTime": _iso(t - timedelta(minutes=2)), "EndTime": _iso(t),
            "CompromisedEntity": f"ws{h:04d}.corp.example", "Tactics": tactic, "Techniques": json.dumps([tech]),
            "Entities": json.dumps(ent), "AlertLink": f"https://security.microsoft.example/alerts/{aid}",
            "Description": f"Synthetic alert {i}: {rule} on ws{h:04d} by user{u:03d}. Command line and file hashes are "
                           "in the raw event, which stays in the SIEM. " + "x" * rng.randint(100, 600),
            "Type": "SecurityAlert",
        })
    return out


def sentinel_incidents(alerts: list[dict[str, Any]], n: int, *, seed: int = 7, now: datetime | None = None,
                       open_share: float = 0.4) -> list[dict[str, Any]]:
    rng = random.Random(seed + 1)
    now = now or datetime.now(timezone.utc)
    out = []
    for i in range(n):
        picked = rng.sample(alerts, k=min(len(alerts), rng.randint(1, 6))) if alerts else []
        first = picked[0] if picked else {"AlertName": "Synthetic incident", "AlertSeverity": "Medium"}
        t = now - timedelta(hours=rng.uniform(0, 72))
        status = "New" if rng.random() < open_share else rng.choice(["Active", "Closed", "Closed"])
        out.append({
            "TimeGenerated": _iso(t), "IncidentNumber": 1000 + i, "IncidentName": f"inc-{seed}-{i}",
            "Title": f"Multi-stage incident involving {first['AlertName']}", "Severity": first["AlertSeverity"],
            "Status": status, "CreatedTime": _iso(t - timedelta(hours=1)), "LastModifiedTime": _iso(t),
            "FirstActivityTime": _iso(t - timedelta(hours=2)), "LastActivityTime": _iso(t),
            "AlertIds": json.dumps([a["SystemAlertId"] for a in picked]), "ProviderName": "Azure Sentinel",
            "IncidentUrl": f"https://portal.azure.example/#/incident/{1000 + i}",
            "AdditionalData": json.dumps({"alertsCount": len(picked), "tactics": [a["Tactics"] for a in picked[:2]]}),
            "Type": "SecurityIncident",
        })
    return out


def splunk_notables(n: int, *, seed: int = 11, now: datetime | None = None, hours: float = 24, hosts: int = 400,
                    users: int = 300, open_share: float = 0.25) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    now = now or datetime.now(timezone.utc)
    out = []
    for i in range(n):
        rule, sev, _, tactic, tech, dom = RULES[_zipf(rng, len(RULES))]
        h, u = _zipf(rng, hosts), _zipf(rng, users)
        t = now - timedelta(seconds=rng.uniform(0, hours * 3600))
        is_open = rng.random() < open_share
        out.append({
            "_time": f"{t.timestamp():.3f}", "event_id": f"{seed:02d}{i:08d}@@notable@@{i % 997:03d}",
            "rule_name": f"ESCU - {rule} - Rule", "rule_title": rule, "security_domain": dom,
            "urgency": URGENCY[sev] if sev != "High" or rng.random() > 0.2 else "critical",
            "status_label": "New" if is_open else "Resolved", "status_end": "false" if is_open else "true",
            "dest": f"ws{h:04d}.corp.example", "dest_ip": f"198.51.100.{h % 250 + 1}", "user": f"user{u:03d}@corp.example",
            "annotations.mitre_attack": tech, "annotations.mitre_attack.mitre_tactic": tactic,
            "rule_description": f"Synthetic notable {i}: {rule}. " + "y" * rng.randint(100, 600),
            "orig_raw": "<raw event text stays in Splunk>",
        })
    return out


def raw_logs(n: int, *, seed: int = 3) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    return [{"TimeGenerated": _iso(datetime.now(timezone.utc)), "Computer": f"ws{rng.randint(0, 999):04d}",
             "EventID": 4624, "Account": f"user{rng.randint(0, 299):03d}", "LogonType": 3,
             "SourceIp": f"192.0.2.{rng.randint(1, 250)}", "_raw": "An account was successfully logged on."} for _ in range(n)]


# ------------------------------------------------------------------ the SIEM-side aggregation, in Python
def _ent(alert: dict[str, Any]) -> tuple[str, str, str | None]:
    host = acct = ip = None
    for e in json.loads(alert.get("Entities") or "[]"):
        t = str(e.get("Type", "")).lower()
        if t == "host" and host is None:
            host = e.get("HostName")
        elif t == "account" and acct is None:
            acct = e.get("Name")
        elif t == "ip" and ip is None:
            ip = e.get("Address")
    return host or alert.get("CompromisedEntity") or ip or "-", acct or "-", ip


def aggregate_sentinel(alerts: list[dict[str, Any]], *, products: list[str] | None = None, since: datetime | None = None,
                       limit: int | None = None) -> list[dict[str, Any]]:
    """What SENTINEL_ALERT_GROUPS returns: arg_max by SystemAlertId, then summarize by AlertName, Asset, Account."""
    latest: dict[str, dict[str, Any]] = {}
    for a in alerts:
        if since and a["TimeGenerated"] <= _iso(since):
            continue
        if products and a.get("ProductName") not in products:
            continue
        cur = latest.get(a["SystemAlertId"])
        if cur is None or a["TimeGenerated"] >= cur["TimeGenerated"]:
            latest[a["SystemAlertId"]] = a
    groups: dict[tuple, dict[str, Any]] = {}
    for a in latest.values():
        asset, acct, ip = _ent(a)
        g = groups.setdefault((a["AlertName"], asset, acct), {
            "AlertName": a["AlertName"], "Asset": asset, "Account": acct, "AlertCount": 0, "OpenCount": 0,
            "FirstSeen": a["StartTime"], "LastSeen": a["EndTime"], "SevRank": 0, "Products": [], "Tactics": [],
            "Techniques": [], "SampleIds": [], "Link": a.get("AlertLink"), "Ip": ip})
        g["AlertCount"] += 1
        g["OpenCount"] += a["Status"] in ("New", "InProgress")
        g["FirstSeen"], g["LastSeen"] = min(g["FirstSeen"], a["StartTime"]), max(g["LastSeen"], a["EndTime"])
        g["SevRank"] = max(g["SevRank"], RANK.get(a["AlertSeverity"], 1))
        for col, val, cap in (("Products", a["ProductName"], 5), ("Tactics", a["Tactics"], 10),
                              ("Techniques", a["Techniques"], 10), ("SampleIds", a["SystemAlertId"], 5)):
            if val not in g[col] and len(g[col]) < cap:
                g[col].append(val)
    rows = sorted(groups.values(), key=lambda g: (-g["SevRank"], -g["OpenCount"], -g["AlertCount"]))
    return rows[:limit] if limit else rows


def open_incidents(incidents: list[dict[str, Any]], alerts: list[dict[str, Any]], limit: int | None = None) -> list[dict[str, Any]]:
    """What SENTINEL_OPEN_INCIDENTS returns: latest state per incident, open only, with asset and account."""
    by_id = {a["SystemAlertId"]: a for a in alerts}
    latest: dict[Any, dict[str, Any]] = {}
    for inc in incidents:
        cur = latest.get(inc["IncidentNumber"])
        if cur is None or inc["LastModifiedTime"] >= cur["LastModifiedTime"]:
            latest[inc["IncidentNumber"]] = inc
    rows = []
    for inc in latest.values():
        if inc["Status"] == "Closed":
            continue
        ids = json.loads(inc["AlertIds"])
        ents = [_ent(by_id[i]) for i in ids if i in by_id]
        extra = json.loads(inc["AdditionalData"])
        rows.append({k: inc[k] for k in ("IncidentNumber", "Title", "Severity", "Status", "CreatedTime", "FirstActivityTime",
                                         "LastActivityTime", "LastModifiedTime", "IncidentUrl", "ProviderName")} |
                    {"AlertCount": len(set(ids)), "Asset": ents[0][0] if ents else None,
                     "Account": ents[0][1] if ents else None, "Tactics": json.dumps(extra.get("tactics", [])),
                     "Techniques": "", "SevRank": RANK.get(inc["Severity"], 1)})
    rows.sort(key=lambda r: (-r["SevRank"], r["LastModifiedTime"]), reverse=False)
    return rows[:limit] if limit else rows


def sentinel_summary(alerts: list[dict[str, Any]], incidents: list[dict[str, Any]], ingest_gb: float = 2400.0,
                     silent_tables: int = 0) -> dict[str, Any]:
    latest: dict[Any, str] = {}
    for inc in sorted(incidents, key=lambda i: i["LastModifiedTime"]):
        latest[inc["IncidentNumber"]] = inc["Status"]
    return {"ingest_gb_24h": ingest_gb, "alerts_24h": len({a["SystemAlertId"] for a in alerts}),
            "incidents_open": sum(s != "Closed" for s in latest.values()), "silent_tables_24h": silent_tables}


def aggregate_splunk(notables: list[dict[str, Any]], *, domains: list[str] | None = None,
                     limit: int | None = None) -> list[dict[str, Any]]:
    """What SPLUNK_NOTABLE_GROUPS returns (values come back as strings, as Splunk's JSON export does)."""
    groups: dict[tuple, dict[str, Any]] = {}
    for n in notables:
        if domains and n.get("security_domain") not in domains:
            continue
        asset = n.get("dest") or n.get("dest_host") or n.get("src") or "-"
        user = n.get("user") or "-"
        g = groups.setdefault((n["rule_name"], asset, user), {
            "rule_name": n["rule_name"], "asset": asset, "user": user, "alert_count": 0, "open_count": 0,
            "first_seen": float(n["_time"]), "last_seen": float(n["_time"]), "urg_rank": 1,
            "sample_event_id": n["event_id"], "mitre": [], "domains": []})
        g["alert_count"] += 1
        g["open_count"] += 0 if n.get("status_end") == "true" else 1
        g["first_seen"], g["last_seen"] = min(g["first_seen"], float(n["_time"])), max(g["last_seen"], float(n["_time"]))
        g["urg_rank"] = max(g["urg_rank"], SPLUNK_RANK.get(n.get("urgency"), 1))
        for col, val in (("mitre", n.get("annotations.mitre_attack")), ("domains", n.get("security_domain"))):
            if val and val not in g[col]:
                g[col].append(val)
    rows = sorted(groups.values(), key=lambda g: (-g["urg_rank"], -g["open_count"], -g["alert_count"]))
    rows = rows[:limit] if limit else rows
    return [{k: (v if isinstance(v, list) else str(v)) for k, v in r.items()} for r in rows]


def splunk_summary(notables: list[dict[str, Any]], events_24h: int = 4_000_000_000) -> dict[str, Any]:
    return {"events_24h": str(events_24h), "notables_24h": str(len(notables)),
            "notables_open_24h": str(sum(n.get("status_end") != "true" for n in notables)), "silent_sourcetypes_24h": "0"}
