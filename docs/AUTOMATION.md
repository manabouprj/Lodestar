# Workflow automation

LODESTAR's agents find, rank and prepare. Workflow automation is the layer that moves that work to the
right people and systems without anyone pushing it: alerts when a human is needed, reminders when a
decision waits, tickets when a decision is approved, notices when a risk clears, briefs and reports on
the calendar, and an early run when a detection tool pushes something urgent.

Code: `lodestar/automation.py`. Queue: the `automation_jobs` table (schema version 4). Worker: `lodestar schedule`.

## The model

```
trigger  ->  event  ->  workflow (on + when)  ->  steps, one queued job each  ->  outcome, next step
```

| Concept | Meaning |
|---|---|
| **Trigger** | Something that happened: a stored pipeline run, a calendar boundary, a human verdict, a webhook push, a step that gave up |
| **Event** | A typed record of it, with data and a stable key. The same key never fires twice |
| **Workflow** | `on` one or more events, an optional `when` filter on the event data, and ordered `steps` |
| **Step** | One action from a fixed allow-list. Each step is a job in the queue, retried on failure |
| **Worker** | The scheduler. It drains the queue after every tick and every `--poll-seconds` (default 30) between ticks |

## Where events come from

| Trigger | Events | Raised by |
|---|---|---|
| A pipeline run is stored (scheduler, `lodestar run`, `POST /api/run`, the `run_pipeline` step) | `run.completed`, `decision.raised`, `decision.overdue`, `decision.cleared`, `attack_path.new`, `finding.new_today`, `source.alerting`, `source.recovered` | The orchestrator compares the run with the previous stored run of the organisation and queues the matching workflows |
| A scheduled run fails | `run.failed` (at most once an hour per organisation) | The scheduler |
| The calendar, local time | `schedule.daily` (from `chatops.daily_brief_hour`), `schedule.weekly` (Monday), `schedule.monthly` (the 1st), `schedule.quarterly` (1 Jan, Apr, Jul, Oct) | The scheduler, once per tick; the key is the date, so each fires once a day whatever the tick |
| A human verdict | `decision.decided` (status, choice, role, channel, ticket or ITSM failure) | `lodestar/decisions.py`, for the dashboard, Slack, Teams and the CLI chat |
| A signed webhook push | `ingest.received` (domain, items), one per organisation and domain per 5 minutes | `POST /api/ingest/{domain}` |
| A step gave up | `workflow.dead_letter` (job, workflow, step, attempts, error) | The worker |

On the first run of an organisation only `run.completed` and the decisions that run raised are emitted,
so a new deployment does not flood its channels.

Processes that do not run workflows themselves (the API replicas recording a verdict or accepting a
webhook) queue the event as a dispatch job; the worker expands it into the matching workflows using
that organisation's configuration.

## Built-in workflows

| Workflow | On | When | Steps | Replaces or adds |
|---|---|---|---|---|
| `ingestion-alerts` | `run.completed` | | `ingestion_alerts` | Was hard-coded in the scheduler |
| `decision-escalation` | `run.completed` | | `escalate` | Was hard-coded in the scheduler |
| `urgent-decision-alert` | `decision.raised` | `urgency: now` | `alert_decision` | Was hard-coded; off when `chatops.alert_on_new_now_decisions: false` |
| `overdue-decision-alert` | `decision.overdue` | | `notify` | New: one notice when a deadline passes |
| `approved-ticket-retry` | `decision.decided` | `status: approved`, `itsm_failed: true` | `ticket` > `notify` | New: an approval whose ITSM hand-off failed is retried until the ticket exists |
| `verdict-notice` | `decision.decided` | | `notify` | New: the channel learns what was decided |
| `risk-cleared-notice` | `decision.cleared` | `has_ticket: true` | `notify` | New: the risk behind a ticketed decision is gone, so the ticket can be verified and closed |
| `daily-brief` | `schedule.daily` | | `brief` | Was hard-coded, in memory (a restart or `--once` could send it again) |
| `scheduled-reports` | `schedule.weekly`, `schedule.monthly`, `schedule.quarterly` | | `reports` > `notify` | Was hard-coded, in memory; now also tells the channel |
| `run-failure-alert` | `run.failed` | | `notify` | New: a failed scheduled run reaches the channel, not only the log |
| `dead-letter-alert` | `workflow.dead_letter` | | `notify` | New: a step that kept failing needs an operator |
| `urgent-intake-run` | `ingest.received` | `domain` in `automation.urgent_intake_domains` | `run_pipeline` | New: a push from a detection tool is triaged now, not at the next tick |

`lodestar automation list` prints the workflows in force for each organisation.

## Steps

The allow-list is fixed in code. Configuration chooses and orders these steps; it cannot add new ones.

| Step | Does | Parameters (`with`) |
|---|---|---|
| `notify` | Posts a message to the enabled Slack / Teams channels | `text`, `lines` (templates), `channel` (Slack channel override) |
| `webhook` | POSTs the event as JSON to an on-call, SOAR or ticketing endpoint. HTTPS only (localhost excepted) | `url`, `signing_env` (name of an env var holding an HMAC key) |
| `ticket` | Opens the ITSM ticket for an approved decision, de-duplicated per action | none |
| `alert_decision` | Posts a decision that needs a human now, with a one-tap button | none |
| `brief` | Posts the focus brief (and per-team queues) | none |
| `escalate` | Re-posts decisions still waiting after `chatops.escalation_hours` | none |
| `ingestion_alerts` | Alerts failing / stale / volume-drop sources and their recovery | none (uses `ingestion.alerts`) |
| `reports` | Writes the weekly / monthly / quarterly reports and publishes them to `reporting.publish_url` | `periods` (default: the event's period) |
| `run_pipeline` | Runs the pipeline for the organisation now (a run already in progress covers it) | none |
| `audit` | Writes the event to the audit log, nothing else | `event` (audit event name) |

### Templates

`text` and `lines` take `{field}` placeholders filled from the event data, the organisation (`{org}`),
the event type (`{event}`) and the outputs of earlier steps (for example `{ticket}` after `ticket`).
Only plain names are substituted; attribute and index access are not, and a missing field becomes empty.

### Webhook signing

With `signing_env: NAME`, the request carries `X-Lodestar-Timestamp` and
`X-Lodestar-Signature: sha256=<hex>`, the HMAC-SHA256 of `"<timestamp>.<body>"` with the value of the
environment variable `NAME`. This is the same scheme `/api/ingest` verifies, so a LODESTAR instance can
receive another's events. The body is:

```json
{"source": "lodestar", "org": "Acme Bank", "event": "attack_path.new", "key": "...", "at": "...",
 "workflow": "page-on-call", "data": {"title": "...", "entity": "...", "score": 91.2}}
```

## Conditions (`when`)

All conditions must hold. A field that the event does not carry never matches a comparison.

| Form | Meaning |
|---|---|
| `field: value` | equal |
| `field: [a, b]` or `field_in: [a, b]` | one of |
| `field_not: value` or `field_not: [a, b]` | not equal / none of |
| `field_gte: n`, `field_lte: n` | numeric comparison |

Event data fields: `lodestar automation list` prints the events; the data of each is in
`lodestar/automation.py` (`run_events`, `calendar_events`, `decision_data`). Common ones:
`decision.*` carry `decision_id, title, type, urgency, deadline_hours, due_at, hours_left, deciders,
regulatory, score, action_id, has_action`; `attack_path.new` carries `correlation_id, rule_id, title,
entity, score, severity, findings, recommended_action`; `run.completed` carries `posture, posture_delta,
today, week, attack_paths, decisions_pending, provisional`.

## Configuration

```yaml
automation:
  enabled: true                  # false: nothing is queued; the scheduler only runs the pipeline
  max_attempts: 5                # then the step is dead and workflow.dead_letter fires
  retry_base_seconds: 60         # back-off 1, 2, 4, 8 ... minutes
  retry_max_seconds: 3600
  urgent_intake_domains: [soc, edr, identity, email, fraud, threat_intel]
  disable: [verdict-notice]      # switch off built-in workflows by name
  workflows:                     # add your own; the same name as a built-in replaces it
    - name: page-on-call-for-attack-path
      on: attack_path.new
      when: {score_gte: 80}
      steps:
        - webhook: {url: "${ONCALL_EVENTS_URL}", signing_env: ONCALL_SIGNING_SECRET}
        - notify: {text: "Attack path on {entity}: {title}", channel: "#soc"}
    - name: regulator-clock-to-legal
      on: decision.raised
      when: {regulatory: true}
      steps:
        - notify: {text: "Regulatory clock started: {title}", lines: ["Due {due_at}, decides {deciders}"], channel: "#legal"}
    - name: posture-drop
      on: run.completed
      when: {posture_delta_lte: -5}
      steps:
        - notify: {text: "Posture fell by {posture_delta} to {posture} - {org}"}
```

Steps can be written as `- notify: {...}`, `- {do: notify, with: {...}}` or, without parameters, `- brief`.
`lodestar validate` checks every workflow (unknown events, unknown steps, non-HTTPS webhooks, unknown
names in `disable`).

## Delivery guarantees

* **Idempotent.** Job ids are derived from the workflow, the step and the event key. Queuing the same
  event again, from a restart, a second replica, a retried run or `schedule --once` under cron, is a no-op.
* **Ordered.** The next step of a workflow is queued only when the previous one completed. A skipped step
  (no chat channel enabled, ITSM in `dry_run`, decision no longer pending) ends that workflow run.
* **Retried.** An unexpected error, a network error, HTTP 408 / 425 / 429 or 5xx is retried with
  exponential back-off. Other HTTP 4xx answers go straight to the dead letter.
* **Recovered.** A job left `running` for 30 minutes (the worker died mid-step) is picked up again.
* **Single worker.** Any process may queue; one drains at a time (lease lock `automation:drain`), so two
  schedulers on PostgreSQL do not run the same step twice.
* **Chat delivery.** Chat steps count as delivered when at least one channel accepted the message; when
  none did, the step is retried. Escalation stages and ingestion alerts keep their own records, so a
  retry never repeats what already went out.

Job states: `queued` > `running` > `done` | `skipped` | `blocked` | `retry` (> `running` ...) | `dead`.

## Human in the loop

Automation follows [HUMAN_IN_THE_LOOP.md](HUMAN_IN_THE_LOOP.md):

* No step isolates a host, resets an account, changes a firewall, WAF, PAM, IdP or cloud policy, takes
  down a domain, contacts customers, moves money or notifies a regulator. None can be configured.
* `ticket` refuses any event other than `decision.decided` with status `approved` and a linked action,
  and re-reads the stored verdict before submitting; a verdict changed since is `blocked`, not submitted.
  ITSM `dry_run` still applies.
* Every executed step is in the audit log as `automation:<workflow>` with `step_done`, `step_skipped`,
  `step_blocked` or `step_dead`.
* TLP:RED findings keep their redacted titles in events (`safe_title`), as in chat and reports.

## Operating it

| Task | How |
|---|---|
| See the workflows, events and steps | `lodestar automation list` |
| See the queue | `lodestar automation status [--status dead] [--org key]`, or `GET /api/automation` (analyst) |
| Run the queue now (no scheduler running, or tests) | `lodestar automation drain` |
| Retry a dead or blocked job after fixing its cause | `lodestar automation retry JOB-...`, or `POST /api/automation/jobs/{id}/retry` (ciso) |
| Drain more or less often | `lodestar schedule --poll-seconds 15` |
| Cron-style scheduling (Cloud Scheduler, Kubernetes CronJob) | `lodestar schedule --once`: one tick and one drain; the queue keeps everything between invocations |
| Housekeeping | The nightly maintenance prunes finished jobs after `ops.retention.automation_days` (default 30); open and dead jobs are kept |

Deployment: no new service. The scheduler container in every template (`docker-compose.yml`, Helm,
Azure, AWS, Google Cloud) already runs `lodestar schedule` and becomes the automation worker after
`lodestar db-migrate` (PostgreSQL) or on start (SQLite) creates the `automation_jobs` table. The
application login needs no new rights.
