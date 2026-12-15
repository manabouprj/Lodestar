"""Default SIEM-side queries for the sentinel_alerts and splunk_alerts adapters.

The principle: the SIEM does the heavy lifting where the data already is. Each query reads only the alert and
incident tables (never the raw log tables), groups alerts by rule, asset and user inside the SIEM, and returns at
most `max_groups` + 1 rows. What crosses the network is a few hundred grouped rows, whatever the log volume.

Placeholders: {window_hours} (activity window, default 24), {incident_days} (how far back open incidents are
looked up, default 30), {limit} (max_groups + 1, so LODESTAR can tell when the result was capped),
{product_filter} / {domain_filter} (per-domain filters, from `products:` / `security_domains:`).

These queries follow the documented table schemas (Sentinel SecurityAlert / SecurityIncident / Usage, Splunk ES
`notable` macro). They are exercised against emulators in tests/test_siem_at_scale.py, not against a live
workspace: run `lodestar test-connector <domain> --show 5` on your own SIEM in the first week.
"""
from __future__ import annotations

from typing import Any

# ------------------------------------------------------------------ Microsoft Sentinel (KQL)
SENTINEL_ALERT_GROUPS = """SecurityAlert
| where TimeGenerated > ago({window_hours}h)
{product_filter}| summarize arg_max(TimeGenerated, *) by SystemAlertId
| extend E = parse_json(Entities)
| mv-apply e = E on (summarize Host = take_anyif(tostring(e.HostName), tostring(e.Type) == "host"),
                              Account = take_anyif(tostring(e.Name), tostring(e.Type) == "account"),
                              Ip = take_anyif(tostring(e.Address), tostring(e.Type) == "ip"))
| extend Asset = coalesce(Host, CompromisedEntity, Ip, "-"), Account = coalesce(Account, "-"),
         SevRank = case(AlertSeverity == "High", 4, AlertSeverity == "Medium", 3, AlertSeverity == "Low", 2, 1)
| summarize AlertCount = count(), OpenCount = countif(Status in ("New", "InProgress")),
            FirstSeen = min(coalesce(StartTime, TimeGenerated)), LastSeen = max(coalesce(EndTime, TimeGenerated)),
            SevRank = max(SevRank), Products = make_set(ProductName, 5), Tactics = make_set(Tactics, 10),
            Techniques = make_set(Techniques, 10), SampleIds = make_set(SystemAlertId, 5),
            Link = take_any(AlertLink), Ip = take_any(Ip)
            by AlertName, Asset, Account
| order by SevRank desc, OpenCount desc, AlertCount desc
| take {limit}"""

SENTINEL_OPEN_INCIDENTS = """let window = ago({incident_days}d);
SecurityIncident
| where TimeGenerated > window
| summarize arg_max(LastModifiedTime, *) by IncidentNumber
| where Status != "Closed"
| extend Tactics = tostring(AdditionalData.tactics), Techniques = tostring(AdditionalData.techniques)
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=leftouter (
    SecurityAlert
    | where TimeGenerated > window
    | summarize arg_max(TimeGenerated, CompromisedEntity, Entities) by SystemAlertId
    | extend E = parse_json(Entities)
    | mv-apply e = E on (summarize Host = take_anyif(tostring(e.HostName), tostring(e.Type) == "host"),
                                  Account = take_anyif(tostring(e.Name), tostring(e.Type) == "account"))
    | project SystemAlertId, Asset = coalesce(Host, CompromisedEntity), Account
  ) on $left.AlertId == $right.SystemAlertId
| summarize AlertCount = dcount(AlertId), Asset = take_anyif(Asset, isnotempty(Asset)),
            Account = take_anyif(Account, isnotempty(Account)),
            arg_max(LastModifiedTime, Title, Severity, Status, CreatedTime, FirstActivityTime, LastActivityTime,
                    IncidentUrl, ProviderName, Tactics, Techniques)
            by IncidentNumber
| extend SevRank = case(Severity == "High", 4, Severity == "Medium", 3, Severity == "Low", 2, 1)
| order by SevRank desc, LastModifiedTime desc
| take {limit}"""

SENTINEL_SUMMARY = """union isfuzzy=true
    (Usage | where TimeGenerated > ago(24h) and IsBillable == true
           | summarize ingest_gb_24h = round(sum(Quantity) / 1024.0, 1)),
    (SecurityAlert | where TimeGenerated > ago(24h) | summarize alerts_24h = dcount(SystemAlertId)),
    (SecurityIncident | where TimeGenerated > ago(30d) | summarize arg_max(TimeGenerated, Status) by IncidentNumber
                      | summarize incidents_open = countif(Status != "Closed")),
    (Usage | where TimeGenerated > ago(7d) | summarize last_seen = max(TimeGenerated) by DataType
           | summarize silent_tables_24h = countif(last_seen < ago(24h)))
| summarize ingest_gb_24h = max(ingest_gb_24h), alerts_24h = max(alerts_24h), incidents_open = max(incidents_open),
            silent_tables_24h = max(silent_tables_24h)"""

# ProductName values in SecurityAlert per LODESTAR domain (used when a domain source sets no `products:`)
SENTINEL_PRODUCTS: dict[str, list[str]] = {
    "edr": ["Microsoft Defender Advanced Threat Protection", "Microsoft Defender for Endpoint"],
    "identity": ["Azure Active Directory Identity Protection", "Microsoft Entra ID Protection",
                 "Azure Advanced Threat Protection", "Microsoft Defender for Identity"],
    "email": ["Office 365 Advanced Threat Protection", "Microsoft Defender for Office 365"],
    "cloud": ["Azure Security Center", "Microsoft Defender for Cloud"],
    "web_proxy": ["Microsoft Cloud App Security", "Microsoft Defender for Cloud Apps"],
}

# ------------------------------------------------------------------ Splunk Enterprise Security (SPL)
SPLUNK_NOTABLE_GROUPS = """search `notable` earliest=-{window_hours}h latest=now {domain_filter}
| eval asset=coalesce(dest, dest_host, src, orig_host, "-"), user=coalesce(user, "-")
| eval urg_rank=case(urgency=="critical",5, urgency=="high",4, urgency=="medium",3, urgency=="low",2, true(),1)
| eval is_open=if(status_end=="true" OR status_label=="Resolved" OR status_label=="Closed", 0, 1)
| stats count AS alert_count, sum(is_open) AS open_count, min(_time) AS first_seen, max(_time) AS last_seen,
        max(urg_rank) AS urg_rank, first(event_id) AS sample_event_id, values(annotations.mitre_attack) AS mitre,
        values(security_domain) AS domains BY rule_name, asset, user
| sort 0 - urg_rank - open_count - alert_count
| head {limit}"""

SPLUNK_SUMMARY = """| tstats count AS events_24h WHERE index=* earliest=-24h
| appendcols [search `notable` earliest=-24h | stats count AS notables_24h,
              sum(eval(if(status_end=="true", 0, 1))) AS notables_open_24h]
| appendcols [| metadata type=sourcetypes index=*
              | where lastTime < relative_time(now(), "-24h") AND lastTime > relative_time(now(), "-7d")
              | stats count AS silent_sourcetypes_24h]"""

# security_domain values in Splunk ES notables per LODESTAR domain
SPLUNK_DOMAINS: dict[str, list[str]] = {
    "edr": ["endpoint"], "identity": ["identity", "access"], "firewall": ["network"], "web_proxy": ["network"],
    "threat_intel": ["threat"],
}


def _quote(v: Any) -> str:
    return '"' + str(v).replace("\\", "").replace('"', "") + '"'


def sentinel_product_filter(domain: str, settings: dict[str, Any]) -> str:
    products = settings.get("products")
    if products is None:
        products = SENTINEL_PRODUCTS.get(domain, [])
    if not products:
        return ""
    return f"| where ProductName in ({', '.join(_quote(p) for p in products)})\n"


def splunk_domain_filter(domain: str, settings: dict[str, Any]) -> str:
    doms = settings.get("security_domains")
    if doms is None:
        doms = SPLUNK_DOMAINS.get(domain, [])
    if not doms:
        return ""
    return f"security_domain IN ({', '.join(_quote(d) for d in doms)})"


def fill(template: str, **values: Any) -> str:
    for k, v in values.items():
        template = template.replace("{" + k + "}", str(v))
    return template
