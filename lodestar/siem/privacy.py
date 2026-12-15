"""Data minimisation for SIEM records: only what the agents need leaves the SIEM's trust boundary.

Raw logs hold personal data (user names, IP addresses, e-mail subjects, command lines, URLs). LODESTAR's rule
is that the evidence stays in the SIEM and LODESTAR keeps a link to it. This module enforces that on every
OCSF record before it is grouped or stored:

  * allow-list, not deny-list: a field reaches LODESTAR only if it is on ALLOWED below. Vendor fields
    (`unmapped`), command lines, URLs, e-mail content and anything a future SIEM version adds are dropped.
  * free text is cut: the rule description is kept to `description_chars` (default 280, 0 = drop).
  * optional pseudonymisation of user names (`pseudonymise_users: true`): HMAC-SHA256 with a key you hold
    (`pseudonym_key`), so the same person gets the same token in every run and source (grouping and
    correlation still work), but the name itself is not stored. The SOC resolves a token by opening the link.
    Identity-based correlation with the identities CMDB then needs the CMDB keyed the same way.
  * optional `drop_ips: true` removes IP addresses when host names are enough.
  * the link back to the record in the SIEM (`finding_info.src_url`) is always kept.

Settings (per source, under `privacy:`):
  description_chars: 280     pseudonymise_users: false     pseudonym_key: ${LODESTAR_PSEUDONYM_KEY}
  drop_ips: false            allowed_link_hosts: []        (empty = any https link the SIEM produced)
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Any
from urllib.parse import urlparse

ALLOWED_TOP = ("class_uid", "category_uid", "activity_id", "type_uid", "time", "severity_id", "status_id", "count",
               "open_count")
ALLOWED_INFO = ("uid", "title", "desc", "types", "first_seen_time", "last_seen_time", "attacks", "src_url")


def _pseudonym(value: str, key: bytes) -> str:
    return "u-" + hmac.new(key, value.strip().lower().encode(), hashlib.sha256).hexdigest()[:16]


class PrivacyPolicy:
    def __init__(self, settings: dict[str, Any] | None = None):
        s = settings or {}
        self.description_chars = int(s.get("description_chars", 280))
        self.pseudonymise = bool(s.get("pseudonymise_users", False))
        key = str(s.get("pseudonym_key") or "")
        if self.pseudonymise and len(key) < 16:
            raise ValueError("privacy.pseudonymise_users needs privacy.pseudonym_key (16+ characters, from a secret)")
        self.key = key.encode()
        self.drop_ips = bool(s.get("drop_ips", False))
        self.link_hosts = {h.lower() for h in s.get("allowed_link_hosts") or []}
        self.dropped_fields = 0

    def user(self, name: str | None) -> str | None:
        if not name:
            return None
        return _pseudonym(name, self.key) if self.pseudonymise else name

    def link(self, url: Any) -> str | None:
        if not url:
            return None
        u = urlparse(str(url))
        if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost"):
            return None
        if self.link_hosts and (u.hostname or "").lower() not in self.link_hosts:
            return None
        return str(url)[:500]

    def apply(self, ev: dict[str, Any]) -> dict[str, Any]:
        """Return a new record that holds only allowed fields."""
        out = {k: ev[k] for k in ALLOWED_TOP if k in ev}
        fi = ev.get("finding_info") or {}
        info = {k: fi[k] for k in ALLOWED_INFO if k in fi}
        info["desc"] = str(info.get("desc") or "")[: self.description_chars]
        info["src_url"] = self.link(fi.get("src_url"))
        name = (fi.get("analytic") or {}).get("name")
        if name:
            info["analytic"] = {"name": name}
        out["finding_info"] = info
        out["resources"] = [{"type": r.get("type", "host"), "name": r.get("name"),
                             "ip": None if self.drop_ips else r.get("ip")} for r in (ev.get("resources") or [])[:1]]
        user = ((ev.get("actor") or {}).get("user") or {}).get("name")
        out["actor"] = {"user": {"name": self.user(user)}} if user else {}
        meta = ev.get("metadata") or {}
        out["metadata"] = {"version": meta.get("version"), "product": meta.get("product") or {}, "uid": meta.get("uid")}
        samples = (ev.get("unmapped") or {}).get("sample_ids")
        if samples:
            out["sample_ids"] = [str(x)[:120] for x in samples[:5]]       # record ids, not content
        self.dropped_fields += _count_leaves(ev) - _count_leaves(out)
        return out


def _count_leaves(obj: Any) -> int:
    if isinstance(obj, dict):
        return sum(_count_leaves(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(_count_leaves(v) for v in obj)
    return 0 if obj in (None, "") else 1
