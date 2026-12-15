"""Emulated Microsoft Sentinel (Entra ID token + Azure Monitor Logs query API) and Splunk (REST search export),
served over real HTTP on 127.0.0.1 so the adapters run their full network path: TLS aside, the same requests,
retries, throttling and error shapes as the real services.

The emulator does not run KQL or SPL. It recognises LODESTAR's default queries by their shape and answers them
with the Python equivalent in lodestar.siem.synthetic (aggregate_sentinel, open_incidents, aggregate_splunk), and
honours their filters (`ProductName in (...)`, `security_domain IN (...)`) and limits (`take N`, `head N`).
Anything that reads a raw log table is refused, so a test fails if a query ever asks the SIEM for raw logs.
"""
from __future__ import annotations

import json
import re
import socket
import threading
import time
from typing import Any

import uvicorn
from fastapi import FastAPI, Form, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from lodestar.siem import synthetic as S

RAW_TABLES = ("SecurityEvent", "Syslog", "CommonSecurityLog", "DeviceProcessEvents", "SigninLogs", "index=main",
              "index=wineventlog", "sourcetype=")


class SiemState:
    def __init__(self):
        self.secret = "emulator-secret-0000"
        self.token = "emu-token"
        self.splunk_token = "emu-splunk-token"
        self.alerts: list[dict[str, Any]] = []
        self.incidents: list[dict[str, Any]] = []
        self.notables: list[dict[str, Any]] = []
        self.throttle = 0          # answer this many query calls with 429 first
        self.partial = False       # Log Analytics PartialError with data
        self.es_installed = True   # False: Splunk has no `notable` macro (ES not installed)
        self.queries: list[str] = []
        self.timespans: list[str] = []
        self.calls = 0

    def take_throttle(self) -> bool:
        self.calls += 1
        if self.throttle > 0:
            self.throttle -= 1
            return True
        return False


def _in_list(text: str, column: str) -> list[str] | None:
    m = re.search(column + r"\s+(?:in|IN)\s*\(([^)]*)\)", text)
    return re.findall(r'"([^"]*)"', m.group(1)) if m else None


def _limit(text: str, word: str) -> int | None:
    m = re.search(rf"\|\s*{word}\s+(\d+)\s*$", text.strip())
    return int(m.group(1)) if m else None


def _columns(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return [{"name": c, "type": "dynamic" if any(isinstance(r.get(c), list) for r in rows) else "string"} for c in cols]


def _table(rows: list[dict[str, Any]]) -> dict[str, Any]:
    cols = _columns(rows)
    names = [c["name"] for c in cols]
    # dynamic columns come back as JSON strings, as Log Analytics does
    return {"name": "PrimaryResult", "columns": cols,
            "rows": [[json.dumps(r[n]) if isinstance(r.get(n), list) else r.get(n) for n in names] for r in rows]}


def build_app(state: SiemState) -> FastAPI:
    app = FastAPI()

    @app.post("/{tenant}/oauth2/v2.0/token")
    async def token(tenant: str, client_id: str = Form(...), client_secret: str = Form(...), scope: str = Form(...),
                    grant_type: str = Form(...)):
        if client_secret != state.secret or grant_type != "client_credentials":
            return JSONResponse({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret"},
                                status_code=401)
        if scope != "https://api.loganalytics.io/.default":
            return JSONResponse({"error": "invalid_scope"}, status_code=400)
        return {"token_type": "Bearer", "expires_in": 3599, "access_token": state.token}

    @app.post("/v1/workspaces/{ws}/query")
    async def query(ws: str, request: Request, authorization: str = Header("")):
        if authorization != f"Bearer {state.token}":
            return JSONResponse({"error": {"code": "InvalidAuthenticationTokenAudience", "message": "bad token"}},
                                status_code=403)
        if state.take_throttle():
            return JSONResponse({"error": {"code": "ThrottledError", "message": "Too many requests"}}, status_code=429,
                                headers={"Retry-After": "0"})
        body = await request.json()
        kql = body["query"]
        state.queries.append(kql)
        state.timespans.append(body.get("timespan", ""))
        if any(t in kql for t in RAW_TABLES):
            return JSONResponse({"error": {"code": "BadArgumentError", "message": "raw table read by LODESTAR"}},
                                status_code=400)
        if "union isfuzzy" in kql:
            rows = [S.sentinel_summary(state.alerts, state.incidents)]
        elif "IncidentNumber" in kql:
            rows = S.open_incidents(state.incidents, state.alerts, limit=_limit(kql, "take"))
        elif "summarize AlertCount" in kql:
            rows = S.aggregate_sentinel(state.alerts, products=_in_list(kql, "ProductName"), limit=_limit(kql, "take"))
        else:
            return JSONResponse({"error": {"code": "BadArgumentError", "message": "query not understood by emulator"}},
                                status_code=400)
        out: dict[str, Any] = {"tables": [_table(rows)] if rows else []}
        if state.partial:
            out["error"] = {"code": "PartialError", "message": "There were some errors when processing your query.",
                            "details": [{"code": "EngineError", "message": "Query result set exceeded limits"}]}
        return out

    @app.post("/services/search/jobs/export")
    async def export(search: str = Form(...), output_mode: str = Form(...), earliest_time: str = Form("-24h"),
                     latest_time: str = Form("now"), authorization: str = Header("")):
        if authorization != f"Bearer {state.splunk_token}":
            return PlainTextResponse('{"messages":[{"type":"WARN","text":"call not properly authenticated"}]}',
                                     status_code=401)
        if state.take_throttle():
            return PlainTextResponse("Search concurrency limit reached", status_code=503, headers={"Retry-After": "0"})
        state.queries.append(search)
        state.timespans.append(earliest_time)
        if any(t in search for t in RAW_TABLES[-3:]):
            return PlainTextResponse(json.dumps({"messages": [{"type": "FATAL", "text": "raw index read by LODESTAR"}]}))
        if "`notable`" in search and not state.es_installed:
            msg = {"messages": [{"type": "FATAL", "text": "Error in 'SearchParser': The search specifies a macro "
                                                          "'notable' that cannot be found."}]}
            return PlainTextResponse(json.dumps(msg) + "\n")
        if search.lstrip().startswith("| tstats"):
            rows = [S.splunk_summary(state.notables)]
        elif "stats count AS alert_count" in search:
            rows = S.aggregate_splunk(state.notables, domains=_in_list(search, "security_domain"),
                                      limit=_limit(search, "head"))
        else:
            msg = {"messages": [{"type": "ERROR", "text": "search not understood by emulator"}]}
            return PlainTextResponse(json.dumps(msg) + "\n")
        lines = [{"preview": True, "offset": 0, "result": rows[0]}] if rows else []   # previews must be ignored
        lines += [{"preview": False, "offset": i, "lastrow": i == len(rows) - 1, "result": r} for i, r in enumerate(rows)]
        return PlainTextResponse("\n".join(json.dumps(x) for x in lines) + "\n")

    return app


class Emulator:
    """Run the emulator on a free 127.0.0.1 port in a background thread."""

    def __init__(self):
        self.state = SiemState()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        cfg = uvicorn.Config(build_app(self.state), host="127.0.0.1", port=self.port, log_level="warning")
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> Emulator:
        self.thread.start()
        deadline = time.time() + 10
        while not self.server.started:
            if time.time() > deadline:
                raise RuntimeError("SIEM emulator did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
