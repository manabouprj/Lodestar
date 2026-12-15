import hashlib
import hmac
import json
from pathlib import Path

from lodestar.cli import main
from lodestar.config import load_dotenv

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "webhooks" / "waf_findings.json"


def test_dotenv_loader_does_not_override(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text('# c\nLODESTAR_X1="quoted value"\nexport LODESTAR_X2=plain\nLODESTAR_X3=keep\nEMPTY=\n')
    monkeypatch.setenv("LODESTAR_X3", "already-set")
    monkeypatch.delenv("LODESTAR_X1", raising=False)
    monkeypatch.delenv("LODESTAR_X2", raising=False)
    assert load_dotenv(env) == 2
    import os
    assert os.environ["LODESTAR_X1"] == "quoted value" and os.environ["LODESTAR_X2"] == "plain"
    assert os.environ["LODESTAR_X3"] == "already-set"
    monkeypatch.delenv("LODESTAR_X1"); monkeypatch.delenv("LODESTAR_X2")


def test_dotenv_inline_comments_like_docker_compose(tmp_path, monkeypatch):
    """.env.example documents each variable with a trailing comment; an empty value must stay empty."""
    import os
    env = tmp_path / ".env"
    env.write_text('LODESTAR_C1=                 # postgresql://...\nLODESTAR_C2=val # note\n'
                   'LODESTAR_C3="a # b"\nLODESTAR_C4=a#b\n')
    for k in ("LODESTAR_C1", "LODESTAR_C2", "LODESTAR_C3", "LODESTAR_C4"):
        monkeypatch.delenv(k, raising=False)
    assert load_dotenv(env) == 3
    assert "LODESTAR_C1" not in os.environ
    assert (os.environ["LODESTAR_C2"], os.environ["LODESTAR_C3"], os.environ["LODESTAR_C4"]) == ("val", "a # b", "a#b")
    for k in ("LODESTAR_C2", "LODESTAR_C3", "LODESTAR_C4"):
        monkeypatch.delenv(k)


def test_test_connector_cli_demo(demo_dir, capsys):
    rc = main(["test-connector", "edr", "--dataset", str(demo_dir / "banking.json"), "--show", "2"])
    out = capsys.readouterr().out
    assert rc == 0 and "RESULT    : OK" in out and "matched to CMDB" in out
    assert main(["test-connector", "not-a-domain"]) == 2


def test_webhook_with_health_block(client):
    body = SAMPLE.read_bytes()
    sig = "sha256=" + hmac.new(b"s3cret-for-tests", body, hashlib.sha256).hexdigest()
    r = client.post("/api/ingest/waf", content=body, headers={"X-Lodestar-Signature": sig})
    assert r.status_code == 202 and r.json()["accepted"] == 2
    health_only = json.dumps({"health": {"coverage_pct": 77}}).encode()
    sig2 = "sha256=" + hmac.new(b"s3cret-for-tests", health_only, hashlib.sha256).hexdigest()
    assert client.post("/api/ingest/waf", content=health_only, headers={"X-Lodestar-Signature": sig2}).status_code == 202
    from lodestar.api.app import get_store
    _, h = get_store().webhook_health("waf")
    assert h["coverage_pct"] == 77 and h["kpis"]["block_mode_pct"] == 85
