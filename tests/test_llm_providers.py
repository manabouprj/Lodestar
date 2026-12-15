"""Claude through the Anthropic API, Microsoft Foundry, Amazon Bedrock and Vertex AI: request shape, routing and fallbacks."""
import importlib.util
import json

import httpx2
import pytest

from lodestar import llm
from lodestar.agents.core.narrative import summarise

# The provider SDKs are optional extras (requirements-cloud.txt). The base CI job runs without them;
# the cloud job installs them and runs these tests.
needs_sdk = pytest.mark.skipif(importlib.util.find_spec("anthropic") is None,
                               reason="needs the cloud extras: pip install -r requirements-cloud.txt")

FACTS = {"posture_score": 72, "posture_prev": 70, "today": 4, "week": 9, "total_open": 120, "controls": 8,
         "attack_paths": 1, "top_attack_path": "Exposed VPN with stale MFA", "kris": []}


def _reply(text, stop="end_turn", model="m"):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": model, "stop_reason": stop,
            "stop_sequence": None, "content": [{"type": "text", "text": text}] if text else [],
            "usage": {"input_tokens": 10, "output_tokens": 5}}


@pytest.fixture
def capture(monkeypatch):
    seen = []

    def install(responses):
        it = iter(responses)

        def handler(req):
            seen.append({"url": str(req.url), "headers": dict(req.headers), "body": json.loads(req.content or b"{}")})
            return httpx2.Response(200, json=next(it))
        monkeypatch.setattr(llm, "_HTTP_CLIENT", httpx2.Client(transport=httpx2.MockTransport(handler)))
        return seen
    return install


def test_no_provider_means_templates():
    text, engine = summarise(FACTS, "weekly", {"provider": "none"})
    assert engine == "template" and "72/100" in text


@needs_sdk
def test_anthropic_api_uses_current_model_low_effort_and_fallbacks(capture, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    seen = capture([_reply("Posture is 72/100, up from 70, with 4 items due today.")])
    text, engine = summarise(FACTS, "weekly", {"provider": "anthropic", "model": "claude-sonnet-4-5", "max_tokens": 400})
    assert engine == "llm" and "72/100" in text
    req = seen[0]
    assert req["url"].startswith("https://api.anthropic.com/v1/messages")
    assert req["body"]["model"] == "claude-opus-5-5"            # legacy default upgraded
    assert req["body"]["output_config"] == {"effort": "low"} and req["body"]["max_tokens"] == 16000
    assert req["body"]["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in req["headers"]["anthropic-beta"]


@needs_sdk
def test_foundry_routes_to_the_resource_with_the_deployment_name(capture, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_FOUNDRY_API_KEY", "az-test")
    seen = capture([_reply("Posture is 72/100.")])
    out = llm.complete("s", "u", {"provider": "foundry", "model": "lodestar-opus", "foundry": {"resource": "acme-ai"}})
    assert out.text == "Posture is 72/100." and out.provider == "foundry"
    assert seen[0]["url"].startswith("https://acme-ai.services.ai.azure.com/anthropic/v1/messages")
    assert seen[0]["body"]["model"] == "lodestar-opus" and "fallbacks" not in seen[0]["body"]


@needs_sdk
def test_bedrock_routes_to_the_regional_endpoint(capture, monkeypatch):
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-test-key")
    seen = capture([_reply("Posture is 72/100.")])
    out = llm.complete("s", "u", {"provider": "bedrock", "bedrock": {"region": "me-central-1"}})
    assert out.text == "Posture is 72/100."
    assert seen[0]["url"].startswith("https://bedrock-mantle.me-central-1.api.aws/anthropic/v1/messages")
    assert seen[0]["body"]["model"] == "anthropic.claude-opus-5-5"


@needs_sdk
def test_refusal_tries_fallback_model_then_template(capture, monkeypatch):
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-test-key")
    seen = capture([_reply("", stop="refusal"), _reply("", stop="refusal")])
    text, engine = summarise(FACTS, "weekly", {"provider": "bedrock", "bedrock": {"region": "eu-west-1"},
                                               "fallback_model": "anthropic.claude-opus-4-8"})
    assert engine == "template"
    assert [r["body"]["model"] for r in seen] == ["anthropic.claude-opus-5-5", "anthropic.claude-opus-4-8"]


@needs_sdk
def test_ungrounded_numbers_are_discarded(capture, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    capture([_reply("Posture is 95/100 and 37 breaches happened.")])
    _, engine = summarise(FACTS, "weekly", {"provider": "anthropic"})
    assert engine == "template"


@needs_sdk
def test_misconfiguration_falls_back_and_is_reported(monkeypatch):
    _, engine = summarise(FACTS, "weekly", {"provider": "foundry"})
    assert engine == "template"
    ok, detail = llm.check({"provider": "foundry"})
    assert not ok and "resource" in detail
    monkeypatch.setenv("LODESTAR_LLM_PROVIDER", "nonsense")
    ok, detail = llm.check({"provider": "none"})
    assert not ok and "provider" in detail


def test_doctor_runs_with_llm_check(tmp_path, monkeypatch):
    from lodestar.onboarding import doctor
    monkeypatch.setenv("LODESTAR_LLM_PROVIDER", "bedrock")
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    text = doctor(None, online=False).render()
    assert "llm" in text


needs_vertex = pytest.mark.skipif(importlib.util.find_spec("anthropic") is None or importlib.util.find_spec("google.auth") is None,
                                  reason="needs the cloud extras: pip install -r requirements-cloud.txt")


@needs_vertex
def test_vertex_routes_to_the_publisher_model(capture, monkeypatch):
    import anthropic
    monkeypatch.setattr(anthropic.AnthropicVertex, "_ensure_access_token", lambda self: "synthetic-token")
    seen = capture([_reply("Posture improved.", model="claude-opus-5-5")])
    out = llm.complete("s", "u", {"provider": "vertex", "vertex": {"project_id": "synthetic-project"}})
    assert out.text == "Posture improved." and out.provider == "vertex"
    assert ("projects/synthetic-project/locations/global/publishers/anthropic/models/claude-opus-5-5:rawPredict"
            in seen[0]["url"])
    assert seen[0]["headers"]["authorization"] == "Bearer synthetic-token"
    assert seen[0]["body"]["output_config"] == {"effort": "low"} and "fallbacks" not in seen[0]["body"]


@needs_vertex
def test_vertex_refusal_tries_fallback_model(capture, monkeypatch):
    import anthropic
    monkeypatch.setattr(anthropic.AnthropicVertex, "_ensure_access_token", lambda self: "synthetic-token")
    seen = capture([_reply("", stop="refusal"), _reply("Fine.", model="claude-sonnet-5-5")])
    out = llm.complete("s", "u", {"provider": "vertex", "vertex": {"project_id": "p", "region": "us-east5"},
                                  "fallback_model": "claude-sonnet-5-5"})
    assert out.text == "Fine." and "locations/us-east5" in seen[0]["url"] and "claude-sonnet-5-5" in seen[1]["url"]
