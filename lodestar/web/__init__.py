"""Dashboard rendering (served by the API or exported as a single static file)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

TEMPLATE = Path(__file__).resolve().parent / "templates" / "dashboard.html"
SKELETON = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
{head}
</head><body>
{body}
</body></html>"""


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def render_dashboard(payloads: list[dict[str, Any]], *, demo: bool = False, api: bool = False,
                     default: str | None = None, full_document: bool = True,
                     nonce: str | None = None) -> str:
    orgs = {slug(p["org"]): p for p in payloads}
    data = {"orgs": orgs, "order": list(orgs), "default": default or (next(iter(orgs)) if orgs else None),
            "demo": demo, "api": api}
    # escape <, >, & so no string from a connector can close the <script> block or open a comment
    blob = (json.dumps(data, separators=(",", ":"), default=str)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
    body = TEMPLATE.read_text(encoding="utf-8").replace("/*__LODESTAR_DATA__*/null", blob)
    if nonce:
        # Served under a CSP without 'unsafe-inline'; the API passes its per-response nonce.
        body = body.replace("<script>", f'<script nonce="{nonce}">', 1)
    if not full_document:
        return body
    head = "\n".join(m.group(0) for m in re.finditer(r"<title>.*?</title>|<link [^>]*>", body.split("<style>", 1)[0]))
    body = re.sub(r"<title>.*?</title>|<link [^>]*>", "", body.split("<style>", 1)[0], count=0) + "<style>" + body.split("<style>", 1)[1]
    return SKELETON.replace("{head}", head).replace("{body}", body)
