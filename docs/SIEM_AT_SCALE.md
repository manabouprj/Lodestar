# SIEM at scale: alerts in, raw logs stay

A large enterprise SIEM takes in terabytes of logs a day. LODESTAR does not need them and should not hold
them. It needs to know **what the SIEM concluded**: which detections fired, on which assets and accounts,
how often, which are still open, and whether the SIEM itself is healthy. This page describes how LODESTAR
plugs into a high-volume Microsoft Sentinel or Splunk Enterprise Security deployment on those terms.

The principle in one line: **the SIEM keeps the logs; LODESTAR takes alerts, incidents and a periodic
summary, grouped inside the SIEM, and keeps a link back to the raw events.**

Everything here builds on the existing ingestion path (connector agents, sync modes, the LifecycleAgent,
ingestion validation, the MCP server). It adds three adapters, a shared intake pipeline in `lodestar/siem/`,
two diagrams and a sizing command. The per-domain SIEM queries in [SIEM_INTEGRATION.md](SIEM_INTEGRATION.md)
keep working; use them for small SIEMs and the adapters below for large ones.

![SIEM at scale, high-level design](architecture/siem-hld.png)

## Contents

1. [Volume and query cost](#1-volume-and-query-cost)
2. [Two ways in: scheduled pull and queue](#2-two-ways-in-scheduled-pull-and-queue)
3. [SIEM API limits](#3-siem-api-limits)
4. [A common schema: OCSF](#4-a-common-schema-ocsf)
5. [De-duplication and grouping](#5-de-duplication-and-grouping)
6. [Privacy and data residency (UAE NESA, PDPL)](#6-privacy-and-data-residency)
7. [Keeping AI token cost flat](#7-keeping-ai-token-cost-flat)
8. [Configuration](#8-configuration)
9. [Operating it](#9-operating-it)
10. [What is tested, and what is not](#10-what-is-tested-and-what-is-not)

## 1. Volume and query cost

![Data flow: where volume drops and where data stays](architecture/siem-flow.png)

| Layer | Typical volume (large enterprise) | Where it lives |
|---|---|---|
| Raw events | billions a day, TBs | SIEM only |
| Alerts (rule hits) | 10 thousand to 1 million a day | SIEM only |
| Grouped alert rows (rule, asset, user over the window) | a few thousand | SIEM computes them; at most `max_groups` + 1 cross the network |
| Findings in LODESTAR | at most `max_groups` per source (default 500) | LODESTAR |
| What the narrative LLM reads | aggregated facts (counts, scores, top items) | LODESTAR, then the model provider |

Three rules keep query cost low on the SIEM side:

* **Only alert and incident tables are queried**, never raw log tables. On Sentinel that is `SecurityAlert`
  and `SecurityIncident` (plus `Usage` for the summary); on Splunk ES the `notable` index through the
  `notable` macro (plus `tstats` and `metadata` for the summary). These are small next to the log tables,
  so a 24-hour query scans megabytes, not terabytes.
* **The SIEM groups before it answers.** The default queries (`lodestar/siem/queries.py`) end in KQL
  `summarize ... by AlertName, Asset, Account` or SPL `stats ... by rule_name, asset, user`, sort by
  severity, open alerts and count, and stop at `max_groups + 1` rows. However many alerts the window holds,
  the reply is bounded.
* **One summary query per run** gives the SIEM's own health: billable ingest in the last 24 hours, alerts,
  open incidents and data sources that went silent. These become KPIs on the control (`ingest_gb_24h`,
  `alerts_24h`, `incidents_open`, `silent_tables_24h`; on Splunk `events_24h`, `notables_24h`,
  `notables_open_24h`, `silent_sourcetypes_24h`). A silent source raises a health issue.

Measured on synthetic data with `lodestar siem-simulate` (budget 500):

| Alerts in the window | Alert rows in the SIEM (bytes) | Rows returned | Findings | Bytes to LODESTAR's agents | Estimated tokens | Alerts per finding |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 1.4 MB | 501 | 500 | 327 KB | 82k | 1.7 |
| 10,000 | 14 MB | 501 | 500 | 351 KB | 88k | 5.5 |
| 100,000 | 144 MB | 501 | 500 | 395 KB | 99k | 42 |
| 300,000 | 433 MB | 501 | 500 | 396 KB | 99k | 118 |

The alert rows themselves stay in the SIEM; only the 501 grouped rows travel. Your own figures depend on
how concentrated your alerts are: run `lodestar siem-simulate --alerts 50000 500000` for a rough idea, and
look at the real numbers in `get_siem_intake` after the first week.

## 2. Two ways in: scheduled pull and queue

| | **Scheduled pull** (`sentinel_alerts`, `splunk_alerts`) | **Queue** (`siem_queue`) |
|---|---|---|
| How | LODESTAR runs the grouped query every cadence (default 15 minutes for SOC sources) | The SIEM sends each new alert once to Event Hubs, Kafka, Kinesis or object storage; LODESTAR reads what is new |
| Sync mode | snapshot: the reply is the full current set of groups in the window | incremental: only changed groups; the rest are carried forward |
| Resolving | a group missing from 2 complete pulls is resolved (`resolve_after_missed`) | a group with no new alert for `window_hours` is closed |
| Load on the SIEM | one bounded query per cadence | none at read time; the SIEM's own export runs |
| Choose it when | almost always: start here | the query API is throttled or shared with many tools, alerts must arrive within minutes, or the SIEM team already runs an export pipeline |

Both paths share the same pipeline (`lodestar/siem/pipeline.py`):
**vendor record -> OCSF -> privacy filter -> de-duplicate -> group -> rank -> budget -> findings + intake stats.**

### The pull path

* **Sentinel**: Azure Monitor Logs query API (`POST /v1/workspaces/{id}/query`) with an Entra app that has
  *Log Analytics Reader* (or *Microsoft Sentinel Reader*) on the workspace only. `source: alerts` reads the
  grouped `SecurityAlert` table; `source: incidents` reads open `SecurityIncident` rows with the host and
  account of their alerts joined in. Run both as two sources of the SOC domain if you want both.
* **Splunk ES**: REST search export (`POST /services/search/jobs/export`, port 8089) with a token for a role
  that can search the notable index and nothing else. Set `web_url` (Splunk Web) so each finding links to
  Incident Review.
* Per-domain filters come for free: an `edr` source reads only Defender for Endpoint alerts
  (`ProductName in (...)`), an `identity` source only Entra ID Protection and Defender for Identity; on
  Splunk the `security_domain` field does the same. Override with `products:` or `security_domains:`.
  The SOC domain reads everything.
* **A capped reply never resolves anything.** When the query returns `max_groups + 1` rows, LODESTAR keeps the
  top `max_groups`, marks the pull incomplete and warns. A Log Analytics `PartialError` does the same. The
  LifecycleAgent only resolves on complete pulls, so a group never closes just because it dropped below the
  budget line.

### The queue path

| Backend | Sentinel side | Splunk side | LODESTAR reads with |
|---|---|---|---|
| `eventhubs` | Workspace data export rule for `SecurityAlert` (check the current list of tables data export supports), or an automation rule with a Logic App that posts each new alert or incident | a custom alert action or SOAR playbook | the Event Hubs **Kafka endpoint** (Standard tier or above), SAS policy with *Listen* only, its own consumer group |
| `kafka` | Logic App or Function | alert action, SOAR or a Kafka connector | `confluent-kafka`, TLS required (`SSL` or `SASL_SSL`); ACLs: *Read* and *Describe* on the topic, no consumer-group ACL (LODESTAR commits nothing) |
| `kinesis` | (AWS-hosted SIEM pipelines) | alert action or Firehose | `boto3`, `kinesis:ListShards`, `GetShardIterator`, `GetRecords` on the one stream |
| `objstore` | data export to a storage account (`y=/m=/d=/h=` folders) | scheduled export | `az://`, `s3://`, `gs://` or a folder, read in key order |

How the queue path behaves:

* **Where it is in the stream is LODESTAR's own state**, stored with the connector after a successful run
  (`{"pos": ..., "groups": ...}`). LODESTAR commits nothing to the broker: a failed run is simply read again,
  and nothing else's consumer offsets change.
* **Open groups are carried between runs** (up to `max_open_groups`, default 1000, most recent first), so a
  rule that fires 40 times over a day stays one finding with a count of 40, not 40 findings.
* **Re-deliveries are dropped**: the last 64 alert ids of each group are remembered (as short hashes), and a
  status change for an alert already counted (New, then Resolved) lowers the open count instead of adding
  an alert.
* **Messages are checked before they are trusted**: anything over 1 MB, non-JSON or not an alert or incident
  is skipped and counted, never fatal. A raw-log message on the topic is refused with the reason in the
  warnings, so a mis-routed export shows up in ingestion health instead of filling the database.
* **Messages can be** a JSON object, a JSON array, JSON lines, gzip, an Azure Monitor export envelope
  (`{"records": [...]}`), a Splunk result (`{"result": {...}}`) or an HEC envelope (`{"event": {...}}`).
* **Lag is measured**: Kafka and Event Hubs report messages still waiting (high watermark minus position),
  Kinesis reports how far behind the newest record the read ended. Both feed ingestion health (section 9).
* When `start_from: latest` meets an empty Kinesis shard on the first run, LODESTAR remembers the start
  time, so alerts arriving before the next run are not skipped.

## 3. SIEM API limits

The pull path is designed to sit well inside the documented query limits. Check the vendor pages for the
current values; the ones below are the ones the design relies on.

| Limit | Microsoft Sentinel (Azure Monitor Logs query API) | Splunk REST search | How LODESTAR stays inside it |
|---|---|---|---|
| Request rate | throttled per user and client IP (HTTP 429 with `Retry-After`) | concurrent search quota per role, HTTP 503 when reached | one grouped query and one summary query per source per cadence; 429 and 5xx are retried with back-off, honouring `Retry-After` |
| Concurrency | a few concurrent queries per user | role search quota | sources run one after another; give LODESTAR its own app or role so it does not share a quota with analysts |
| Rows and size | capped per query (500,000 rows) | export streams, but search time is bounded | the reply is at most `max_groups + 1` rows, a few hundred KB |
| Query time | long queries time out | `max_time` per role | only alert tables, 24-hour window by default |
| Network | public endpoint or Private Link | Splunk Cloud requires the client IP to be allow-listed for REST | a fixed egress IP (NAT gateway) for LODESTAR |

When the query API is still too contended (many tools, very short cadences), move that source to the
queue path: the read load on the SIEM then drops to zero, and the SIEM pays only for its export.

## 4. A common schema: OCSF

Every record becomes an [OCSF 1.3](https://schema.ocsf.io/1.3.0/) event before anything else happens
(`lodestar/siem/ocsf.py`):

| Source record | OCSF class | Notes |
|---|---|---|
| Sentinel `SecurityAlert` row, grouped alert row, data export or Logic App message | Detection Finding (2004) | host, account and IP from the `Entities` column |
| Sentinel `SecurityIncident` row | Incident Finding (2005) | `Closed` maps to resolved; alert count from `AdditionalData` |
| Splunk ES notable, grouped notable row, HEC event | Detection Finding (2004) | `urgency` to severity, `status_end` to closed, Incident Review link |
| Already OCSF (Amazon Security Lake, a security data lake, another SIEM's OCSF export) | 2004 or 2005 | passed through; other classes are refused |

Fields used: `finding_info` (uid, title, analytic rule, first and last seen, MITRE ATT&CK, `src_url`),
`severity_id`, `status_id`, `count`, `resources[0]` (asset name and IP), `actor.user`, `metadata.product`.
`format: auto` recognises each shape; set `format` explicitly when a queue carries only one kind.

Why OCSF: one grouping and privacy implementation for every SIEM; QRadar, Elastic, Google SecOps or a data
lake can be added as one mapper each; and an organisation that already lands alerts in OCSF needs no
mapping at all. The mapping is deliberately narrow: it takes what the agents need, and section 6 makes sure
nothing else gets in.

## 5. De-duplication and grouping

Order of operations (`lodestar/siem/grouping.py`):

1. **Latest state per alert id.** Sentinel writes a new `SecurityAlert` row on every status change. Only the
   newest row per `SystemAlertId` (or notable `event_id`) counts, so an alert that went New, then
   In progress, then Resolved is one alert, resolved.
2. **Group by rule, asset and user** (`group_by`, default `analytic, asset, user`) over the rolling
   `window_hours` (default 24). Incidents are never merged with each other: an incident is already the SOC's
   own grouping. Other keys: `uid`, `product`.
3. **One finding per group**, carrying: number of alerts, how many are still open, first and last seen,
   the highest severity, products, MITRE tactics and techniques, up to 3 links into the SIEM and up to 5
   sample alert ids. Its title is the rule; its asset and user feed the asset context, correlation and
   prioritisation agents as usual.
4. **Rank and budget.** Groups are ranked by severity, then whether any alert is open, then count, then
   recency. The top `max_groups` become findings; the rest are counted in `groups_over_budget` and named in a
   warning. On the pull path the same ranking already ran inside the SIEM.

A group is open while at least one of its alerts is open. When the SOC closes them all, the group's finding
is resolved on the next pull (Sentinel and Splunk both report the closed state). On the queue path a group
that has had no new alert for `window_hours` is closed as well.

Grouping by time beyond the rolling window is left to the existing CorrelationAgent, which already links
findings on the same asset or account across domains into attack paths.

## 6. Privacy and data residency

The SIEM is where personal data lives: user names, IP addresses, e-mail subjects, command lines, URLs.
LODESTAR's rule is **summaries out, links back**: an analyst who needs the evidence opens the link in the
finding and reads it in the SIEM, under the SIEM's own access control and audit.

What the privacy filter (`lodestar/siem/privacy.py`) does, on every record, before grouping or storage:

* **Allow-list, not deny-list.** Only the OCSF fields listed in section 4 survive. Vendor-specific fields,
  raw event text, command lines and anything a future SIEM version adds are dropped and counted
  (`fields_dropped`).
* **Free text is cut** to `description_chars` (280 by default, 0 to drop it).
* **Users can be pseudonymised** (`pseudonymise_users: true`): HMAC-SHA256 with a key you hold
  (`pseudonym_key`, at least 16 characters, from your secret store). The same person gets the same token in
  every run and every source, so grouping and correlation still work, but the name is not stored. Identity
  correlation with the identities CMDB then needs the CMDB keyed the same way.
* **IP addresses can be dropped** (`drop_ips: true`) when host names are enough.
* **Links are kept only if they are https** (and, with `allowed_link_hosts`, only to your SIEM's hosts).

For the UAE (the NESA / UAE IA Standard controls and the Personal Data Protection Law, Federal Decree-Law
No. 45 of 2021), the design supports these choices; confirm them with your DPO and compliance team, since
free zones (DIFC, ADGM) and sector regulators have their own rules:

| Concern | How the design addresses it |
|---|---|
| Data minimisation | only alert summaries leave the SIEM; raw events never do; allow-list filter; optional pseudonymisation |
| Data residency | run LODESTAR in the same country region as the SIEM (for example Azure UAE North, AWS me-central-1, a UAE Google Cloud region, or on premises). Event Hubs, Kafka, Kinesis and storage for the queue path go in that region too |
| Cross-border transfer | the narrative LLM receives aggregated facts only (no findings, host names or user ids, `narrative.py`); use a model endpoint in-region where available, or the template engine (`llm.provider: none`) |
| Access to evidence | stays with the SIEM's RBAC; LODESTAR stores links, not content |
| Retention | LODESTAR's findings follow its own retention; the evidence follows the SIEM's |
| Accountability | every MCP call (including `get_siem_intake`) is audit-logged; LODESTAR's credentials are read-only and scoped to alert tables |

## 7. Keeping AI token cost flat

Three bounds make the AI cost independent of log volume:

1. **The SIEM returns at most `max_groups + 1` rows** per source per run (section 1).
2. **The agents receive at most `max_groups` findings per source.** `est_tokens` in the intake stats is
   the size of those findings divided by four: an upper bound for an AI client that reads every finding
   through MCP. It stays flat as alerts grow (see the table in section 1 and
   `test_findings_and_tokens_stay_flat_as_alert_volume_grows`).
3. **The narrative LLM reads aggregated facts only** (posture score, counts, top attack paths, weakest
   controls). Its prompt does not grow with the number of findings at all.

To spend less, lower `max_groups` (the lowest-ranked groups are the ones that go), narrow `group_by`, or
use `products:` / `security_domains:` so each domain reads only its own alerts. To spend nothing, keep
`llm.provider: none`: the deterministic templates write the narrative.

## 8. Configuration

All secrets are environment or file references, as everywhere in LODESTAR. Install the optional extras
only for the queue backends you use: `pip install 'lodestar-security[siem]'` (Kafka, Event Hubs, Kinesis).

### Sentinel, pull

```yaml
connectors:
  soc:
    enabled: true
    sources:
      - adapter: sentinel_alerts
        product: Microsoft Sentinel
        interval_minutes: 15
        settings:
          workspace_id: ${SENTINEL_WORKSPACE_ID}
          tenant_id: ${AZURE_TENANT_ID}
          client_id: ${SENTINEL_CLIENT_ID}
          client_secret: ${SENTINEL_CLIENT_SECRET}
          source: alerts             # or incidents
          window_hours: 24
          max_groups: 500
          products: []               # SOC: every product; other domains default to their own products
          privacy: {pseudonymise_users: true, pseudonym_key: ${LODESTAR_PSEUDONYM_KEY}}
      - adapter: sentinel_alerts
        product: Microsoft Sentinel incidents
        settings: {source: incidents, incident_days: 30, workspace_id: ${SENTINEL_WORKSPACE_ID},
                   tenant_id: ${AZURE_TENANT_ID}, client_id: ${SENTINEL_CLIENT_ID},
                   client_secret: ${SENTINEL_CLIENT_SECRET}}
```

Sovereign clouds: set `authority` (for example `https://login.microsoftonline.us`) and `endpoint`. Both must
be https.

### Splunk ES, pull

```yaml
  edr:
    enabled: true
    sources:
      - adapter: splunk_alerts
        product: Splunk Enterprise Security
        settings:
          base_url: https://splunk.example:8089
          token: ${SPLUNK_TOKEN}
          web_url: https://splunk.example          # for Incident Review links
          ca_bundle: /run/secrets/splunk-ca.pem    # if Splunk uses a private CA
          security_domains: [endpoint]             # default for edr
          max_groups: 300
```

If Splunk has no `notable` macro (Enterprise Security not installed), the pull fails with Splunk's own
message instead of quietly returning nothing. Use `search:` with your own grouped query in that case.

### Queue

```yaml
  soc:
    enabled: true
    sources:
      - adapter: siem_queue
        product: Microsoft Sentinel (Event Hubs)
        interval_minutes: 5
        expect: {max_lag_messages: 50000, max_lag_minutes: 30}
        settings:
          backend: eventhubs
          namespace: contoso-siem                  # <namespace>.servicebus.windows.net
          event_hub: sentinel-alerts
          connection_string: ${EVENTHUB_LISTEN_CONNECTION_STRING}
          group_id: lodestar                       # create a dedicated consumer group
          start_from: latest
          max_messages: 20000
          window_hours: 24
          max_groups: 500
```

Other backends: `backend: kafka` with `bootstrap_servers`, `topic` and `kafka: {security.protocol: SASL_SSL,
sasl.mechanisms: SCRAM-SHA-512, sasl.username: ..., sasl.password: ${...}}` (switching off TLS verification
is refused); `backend: kinesis` with `stream` and `region` (credentials from the platform's workload
identity); `backend: objstore` with `path: az://<account>/<container>/<prefix>` and `pattern: "*.json*"`.

Common settings: `format` (`auto`, `sentinel_alert`, `sentinel_incident`, `splunk_notable`, `ocsf`),
`group_by`, `max_groups`, `max_open_groups`, `max_message_bytes`, `privacy`, `web_url`.

## 9. Operating it

* **Ingestion health** gains an `intake` check per SIEM source: records read, findings, reduction; a warning
  when groups went over budget or the queue lags beyond `max_lag_messages` / `max_lag_minutes`. A lasting
  warning puts the source in `degraded`, which appears on the dashboard and in alerts like any other source.
* **`lodestar check-ingestion`** runs the pulls once, now, and prints the same checks without storing
  anything. Run it the day you connect a SIEM.
* **MCP `get_siem_intake`** (analyst role, read-only) returns the intake per SIEM source and totals: records
  in, alerts represented, findings, groups over budget, bytes in and out, estimated tokens, queue lag.
* **`lodestar siem-simulate --alerts 10000 100000`** sizes the intake on synthetic data, contacting nothing.

## 10. What is tested, and what is not

Tested (`tests/test_siem_at_scale.py`, all on synthetic, fictional data from `lodestar/siem/synthetic.py`):

* OCSF mapping of Sentinel alerts, incidents and grouped rows, Splunk notables and grouped rows, OCSF
  passthrough; raw log records refused.
* Privacy filter: allow-list, truncation, keyed pseudonymisation, IP removal, link rules.
* De-duplication by alert id, grouping counts, incidents never merged, budget ranking; findings and
  estimated tokens flat across 1k, 10k and 100k alerts.
* **`sentinel_alerts` and `splunk_alerts` over real HTTP against an emulator** (`tests/siem_emulator.py`):
  Entra token, Log Analytics query, Splunk export; HTTP 429 and 503 retried; capped replies and
  `PartialError` mark the pull incomplete; a missing `notable` macro fails loudly; non-https endpoints and
  bad secrets refused. The emulator answers LODESTAR's queries with a Python implementation of the same
  grouping and refuses any query that touches raw log tables.
* The full pipeline in live mode with both SIEMs: findings, intake stats, ingestion checks, the lifecycle
  resolving groups the SOC closed after two complete pulls, and the MCP tool.
* `siem_queue` on Kafka (an in-memory stand-in for the client library), Event Hubs (connection settings),
  Kinesis (moto, the AWS mock) and object storage: positions, lag, carried groups, closing after the
  window, poison and oversized messages, TLS enforcement.
* **Real services in containers** (`tests/test_real_services.py`, `scripts/real-services.sh`, synthetic data):
  * Kafka 3.9 (KRaft) with `SASL_SSL`, SCRAM-SHA-512, a private CA and ACLs that allow only *Read* and
    *Describe* on `lodestar-*` topics: incremental runs over 3 partitions, lag, `start_from: latest`, a
    poison message, writes refused, a topic outside the ACL reported as not readable, TLS verified. Runs in CI.
  * Splunk Enterprise 9.4 with a `notable` macro over an index standing in for Splunk ES, a token for a role
    that can read only `notable*`, and TLS from a private CA: LODESTAR's own SPL over 20,000 notables gives
    the same groups and counts as the Python reference, the budget cap marks the pull incomplete, and a
    missing macro, an untrusted certificate and a bad token each fail with the reason. **Not in CI**: Splunk
    starts only where someone has accepted the Splunk General Terms (`SPLUNK_START_ARGS=--accept-license`).
  * Found by these runs and fixed: the Kafka reader stopped at the first empty poll on a real broker, and
    failed when the login had no consumer-group ACL; Splunk's reason for a refused search (HTTP 400) was lost.
  * Python 3.13 checks certificates strictly: a private CA needs `keyUsage` and `basicConstraints` marked
    critical, and server certificates need an authority key identifier.

Not tested, and to do in the first week on your own SIEM:

* **The KQL has not run on a real Sentinel workspace**: Sentinel is still tested against the emulator only.
  The SPL has run on real Splunk Enterprise, but not on Splunk ES itself, whose `notable` macro adds
  enrichment the stand-in does not. Run `lodestar check-ingestion` and compare a few findings with the SIEM.
* **No real Event Hubs namespace or Kinesis stream** was used (Event Hubs speaks Kafka; Kinesis uses moto).
* **Sentinel data export coverage** of `SecurityAlert` and `SecurityIncident`, and Splunk's push options,
  depend on your versions and licences.
* **Real alert distributions** differ from the synthetic ones; the reduction you see depends on them.
