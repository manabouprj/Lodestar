"""The SIEM intake pipeline shared by the pull adapters (sentinel_alerts, splunk_alerts) and the queue adapter.

  records (vendor shape) -> OCSF -> privacy filter -> de-duplicate -> group -> budget -> Findings + intake stats

The stats say what the SIEM gave and what LODESTAR kept, so the dashboard, `lodestar check-ingestion` and the
MCP tool `get_siem_intake` can show that volume is under control:
  records_in, rejected, duplicates, groups, groups_emitted, groups_over_budget, reduction_x (records per finding),
  bytes_in (vendor records), bytes_out (findings), est_tokens (bytes_out / 4: what an agent reading every finding
  would spend), fields_dropped (by the privacy filter).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..models import Domain, Finding
from .grouping import DEFAULT_GROUP_BY, AlertGroup, group_events, latest_by_uid, select
from .ocsf import to_ocsf
from .privacy import PrivacyPolicy

DEFAULT_MAX_GROUPS = 500


@dataclass
class SiemBatch:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    groups: dict[str, AlertGroup] = field(default_factory=dict)


def _size(obj: Any) -> int:
    return len(json.dumps(obj, default=str, separators=(",", ":")))


def process(records: list[dict[str, Any]], *, domain: Domain, product: str, platform: str, settings: dict[str, Any],
            fmt: str = "auto", prior: dict[str, AlertGroup] | None = None, emit: str = "all",
            measure: bool = True) -> SiemBatch:
    """emit = all (snapshot sources: every group is the complete current set) or touched (queue sources: only
    groups that changed in this batch; the others are carried forward by the LifecycleAgent)."""
    policy = PrivacyPolicy(settings.get("privacy"))
    web_url = settings.get("web_url")
    events, warnings, rejected = [], [], 0
    reasons: dict[str, int] = {}
    for rec in records:
        try:
            events.append(policy.apply(to_ocsf(rec, fmt, web_url)))
        except (ValueError, TypeError, KeyError) as exc:
            rejected += 1
            r = str(exc)[:120]
            reasons[r] = reasons.get(r, 0) + 1
    for r, n in sorted(reasons.items(), key=lambda kv: -kv[1])[:5]:
        warnings.append(f"rejected {n} record(s): {r}")
    events, dup_rows = latest_by_uid(events)
    by = settings.get("group_by") or DEFAULT_GROUP_BY
    if isinstance(by, str):
        by = [b.strip() for b in by.split(",") if b.strip()]
    for g in (prior or {}).values():
        g.touched = False
    groups, dups = group_events(events, by, prior)
    candidates = [g for g in groups.values() if emit == "all" or g.touched]
    budget = int(settings.get("max_groups", DEFAULT_MAX_GROUPS))
    kept, over = select(candidates, budget)
    if over:
        warnings.append(f"{len(over)} lower-ranked alert group(s) over the max_groups budget of {budget} were not passed "
                        "to the agents (raise max_groups or tighten the query)")
    findings = [g.to_finding(domain, product, platform) for g in kept]
    records_in = len(records)
    alerts = sum(g.count for g in kept) + sum(g.count for g in over)
    stats: dict[str, Any] = {
        "platform": platform, "records_in": records_in, "alerts_represented": alerts, "rejected": rejected,
        "duplicates": dup_rows + dups, "groups": len(groups), "groups_emitted": len(findings),
        "groups_over_budget": len(over), "fields_dropped": policy.dropped_fields,
        "reduction_x": round(alerts / len(findings), 1) if findings else None,
        "pseudonymised_users": policy.pseudonymise,
    }
    if measure:
        b_out = sum(_size(f.model_dump(mode="json", include={"title", "description", "severity", "status", "asset_id",
                                                             "user_id", "evidence", "first_seen", "last_seen"}))
                    for f in findings)
        stats.update({"bytes_in": sum(_size(r) for r in records), "bytes_out": b_out, "est_tokens": b_out // 4})
    return SiemBatch(findings=findings, warnings=warnings, stats=stats, groups=groups)
