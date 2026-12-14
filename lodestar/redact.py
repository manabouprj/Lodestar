"""Scrub secrets out of error text before it is logged, stored or shown on the dashboard.

HTTP client errors quote the full request URL, and for many integrations the URL *is* the secret
(Slack / Teams / Power Automate webhooks) or carries one in the query string (?api_key=, ?sig=, ?code=).
"""
from __future__ import annotations

import re

_URL = re.compile(r"(https?://)([^/\s'\"<>]+)([^\s'\"<>]*)", re.I)
_KV = re.compile(r"(?i)\b(api[_-]?key|apikey|token|access_token|secret|client_secret|password|passwd|sig|signature|code|key)"
                 r"(\s*[=:]\s*)([^\s&'\",;]+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _url(m: re.Match) -> str:
    scheme, host, rest = m.group(1), m.group(2), m.group(3)
    host = host.rpartition("@")[2]                     # drop user:password@
    path = rest.split("?", 1)[0].split("#", 1)[0]
    if path.count("/") > 1 or len(path) > 24:         # webhook-style paths hold the credential
        path = "/" + path.strip("/").split("/", 1)[0] + "/…"
    return f"{scheme}{host}{path}" + ("?…" if "?" in rest else "")


def redact(text: object, limit: int = 300) -> str:
    s = str(text)
    s = _URL.sub(_url, s)
    s = _KV.sub(lambda m: m.group(1) + m.group(2) + "***", s)
    s = _BEARER.sub(lambda m: m.group(1) + " ***", s)
    return s[:limit]
