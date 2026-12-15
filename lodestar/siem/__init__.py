"""SIEM intake at scale: LODESTAR reads what the SIEM has already found, never the raw logs.

    SIEM (keeps every log) --alerts, incidents, summaries--> LODESTAR (ranks groups, keeps links back)

  ocsf.py       map Sentinel / Splunk ES / OCSF records to two OCSF classes (Detection and Incident Finding)
  privacy.py    allow-list minimisation and optional pseudonymisation; the evidence stays in the SIEM
  grouping.py   de-duplicate and group alerts by rule, asset and user; a budget caps what reaches the agents
  pipeline.py   records -> OCSF -> privacy -> groups -> Findings + intake statistics
  queries.py    SIEM-side aggregation queries (KQL, SPL) for the pull adapters
  queues.py     Kafka, Azure Event Hubs, Amazon Kinesis and object-storage readers for the push path
  synthetic.py  fictional, high-volume Sentinel and Splunk alerts for tests, demos and sizing

Adapters (lodestar/agents/connectors/adapters/siem_alerts.py): sentinel_alerts, splunk_alerts (pull, scheduled)
and siem_queue (push). Design: docs/SIEM_AT_SCALE.md.
"""
