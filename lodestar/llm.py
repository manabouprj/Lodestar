"""Claude access for LODESTAR, through the Anthropic API, Microsoft Foundry (Azure), Amazon Bedrock (AWS)
or Vertex AI (Google Cloud).

LODESTAR works without any model: every narrative has a deterministic template, which is also the fallback
whenever a model call fails, is refused, or says something the numeric-grounding guardrail rejects.

llm:
  provider: none | anthropic | foundry | bedrock | vertex   (env LODESTAR_LLM_PROVIDER overrides)
  model: claude-opus-5-5         anthropic: model id; foundry: the *deployment name*;
                                 bedrock: the Bedrock model id (default anthropic.claude-opus-5-5);
                                 vertex: the Vertex model id (default claude-opus-5-5)
  effort: low                    low | medium | high (summaries of aggregated facts need little thinking)
  max_tokens: 16000              output budget, thinking included (the summary itself is capped at ~150 words)
  timeout_seconds: 120
  fallbacks: default             anthropic only: server-side fallback model on a policy refusal (none to disable)
  fallback_model: ""             foundry / bedrock / vertex: a second deployment / model id to try once on a refusal
  foundry:
    resource: my-foundry          or env ANTHROPIC_FOUNDRY_RESOURCE (https://<resource>.services.ai.azure.com)
    base_url: ""                  or env ANTHROPIC_FOUNDRY_BASE_URL (instead of resource)
    auth: entra | api_key         entra (default): managed identity / workload identity via DefaultAzureCredential,
                                  needs role "Cognitive Services User" on the Foundry resource;
                                  api_key: env ANTHROPIC_FOUNDRY_API_KEY
  bedrock:
    region: me-central-1          or env AWS_REGION / AWS_DEFAULT_REGION
                                  credentials: the standard AWS chain (ECS task role, IRSA, instance profile, env),
                                  or a Bedrock API key in env AWS_BEARER_TOKEN_BEDROCK;
                                  IAM action bedrock-mantle:CreateInference on the model
  vertex:
    project_id: my-gcp-project    or env ANTHROPIC_VERTEX_PROJECT_ID / GOOGLE_CLOUD_PROJECT
    region: global                or env CLOUD_ML_REGION (default global)
                                  credentials: Google application default credentials (Cloud Run / GKE workload
                                  identity, gcloud locally); role roles/aiplatform.user on the project

Credentials never live in YAML: only environment variables / workload identity.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any

from .redact import redact

log = logging.getLogger("lodestar.llm")

PROVIDERS = ("none", "anthropic", "foundry", "bedrock", "vertex")
DEFAULT_MODEL = {"anthropic": "claude-opus-5-5", "foundry": "claude-opus-5-5", "bedrock": "anthropic.claude-opus-5-5",
                 "vertex": "claude-opus-5-5"}
LEGACY_DEFAULTS = {"claude-sonnet-4-5"}       # the v2.x config default; upgraded to the current model unless pinned
EXTRAS = {"anthropic": "anthropic", "foundry": "foundry", "bedrock": "bedrock", "vertex": "vertex"}


class LLMUnavailable(RuntimeError):
    pass


_HTTP_CLIENT = None          # tests inject an httpx2 client with a mock transport


def _http_kw() -> dict[str, Any]:
    return {"http_client": _HTTP_CLIENT} if _HTTP_CLIENT is not None else {}


@dataclass
class Completion:
    text: str
    model: str
    provider: str
    stop_reason: str | None


def provider_of(cfg: dict[str, Any] | None) -> str:
    p = (os.environ.get("LODESTAR_LLM_PROVIDER") or (cfg or {}).get("provider") or "none").strip().lower()
    if p not in PROVIDERS:
        raise LLMUnavailable(f"llm.provider must be one of {', '.join(PROVIDERS)} (got {p!r})")
    return p


def model_of(cfg: dict[str, Any], provider: str) -> str:
    m = str(os.environ.get("LODESTAR_LLM_MODEL") or cfg.get("model") or "").strip()
    if not m or (m in LEGACY_DEFAULTS and not cfg.get("pin_model")):
        return DEFAULT_MODEL[provider]
    if provider == "bedrock" and m.startswith("claude-"):
        return "anthropic." + m                     # accept the plain model id in config
    return m


def _client(cfg: dict[str, Any], provider: str):
    timeout = float(cfg.get("timeout_seconds", 120))
    retries = int(cfg.get("max_retries", 2))
    try:
        import anthropic
    except ImportError as exc:
        raise LLMUnavailable(f"llm.provider={provider} needs: pip install 'lodestar-security[{EXTRAS[provider]}]'") from exc

    if provider == "anthropic":
        if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            raise LLMUnavailable("llm.provider=anthropic needs ANTHROPIC_API_KEY")
        return anthropic.Anthropic(timeout=timeout, max_retries=retries, **_http_kw())

    if provider == "foundry":
        f = cfg.get("foundry") or {}
        resource = f.get("resource") or os.environ.get("ANTHROPIC_FOUNDRY_RESOURCE") or None
        base_url = f.get("base_url") or os.environ.get("ANTHROPIC_FOUNDRY_BASE_URL") or None
        if not (resource or base_url):
            raise LLMUnavailable("llm.provider=foundry needs llm.foundry.resource or ANTHROPIC_FOUNDRY_RESOURCE")
        kw: dict[str, Any] = {"base_url": base_url} if base_url else {"resource": resource}
        auth = str(f.get("auth") or ("api_key" if os.environ.get("ANTHROPIC_FOUNDRY_API_KEY") else "entra")).lower()
        if auth == "api_key":
            key = os.environ.get("ANTHROPIC_FOUNDRY_API_KEY")
            if not key:
                raise LLMUnavailable("llm.foundry.auth=api_key needs ANTHROPIC_FOUNDRY_API_KEY")
            kw["api_key"] = key
        else:
            try:
                from azure.identity import DefaultAzureCredential, get_bearer_token_provider
            except ImportError as exc:
                raise LLMUnavailable("Entra ID auth for Foundry needs: pip install 'lodestar-security[foundry]'") from exc
            # DefaultAzureCredential: workload identity, managed identity (AZURE_CLIENT_ID picks a user-assigned one),
            # Azure CLI for local runs
            kw["azure_ad_token_provider"] = get_bearer_token_provider(DefaultAzureCredential(),
                                                                      "https://ai.azure.com/.default")
        return anthropic.AnthropicFoundry(timeout=timeout, max_retries=retries, **kw, **_http_kw())

    if provider == "vertex":
        v = cfg.get("vertex") or {}
        project = v.get("project_id") or os.environ.get("ANTHROPIC_VERTEX_PROJECT_ID") or os.environ.get("GOOGLE_CLOUD_PROJECT")
        if not project:
            raise LLMUnavailable("llm.provider=vertex needs llm.vertex.project_id or ANTHROPIC_VERTEX_PROJECT_ID")
        region = v.get("region") or os.environ.get("CLOUD_ML_REGION") or "global"
        try:
            # google application default credentials: Cloud Run / GKE workload identity, gcloud for local runs
            return anthropic.AnthropicVertex(project_id=project, region=region, timeout=timeout, max_retries=retries,
                                             **_http_kw())
        except Exception as exc:
            raise LLMUnavailable(f"Vertex AI client: {redact(exc)}") from exc

    # bedrock
    b = cfg.get("bedrock") or {}
    region = b.get("region") or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not region:
        raise LLMUnavailable("llm.provider=bedrock needs llm.bedrock.region or AWS_REGION")
    kw = {"aws_region": region}
    if b.get("profile"):
        kw["aws_profile"] = b["profile"]
    if b.get("base_url"):
        kw["base_url"] = b["base_url"]
    try:
        return anthropic.AnthropicBedrockMantle(timeout=timeout, max_retries=retries, **kw, **_http_kw())
    except Exception as exc:          # missing region / credential problems surface here
        raise LLMUnavailable(f"Bedrock client: {redact(exc)}") from exc


def _text(resp) -> str:
    return "".join(getattr(b, "text", "") for b in (resp.content or []) if getattr(b, "type", "") == "text").strip()


def complete(system: str, user: str, cfg: dict[str, Any] | None) -> Completion | None:
    """One request. Returns None when no model is configured; raises LLMUnavailable on configuration
    errors and lets API errors propagate (callers fall back to templates)."""
    cfg = cfg or {}
    provider = provider_of(cfg)
    if provider == "none":
        return None
    client = _client(cfg, provider)
    model = model_of(cfg, provider)
    req: dict[str, Any] = {
        "model": model, "max_tokens": int(cfg.get("max_tokens") or 16000), "system": system,
        "messages": [{"role": "user", "content": user}],
        "output_config": {"effort": str(cfg.get("effort", "low"))},
    }
    if int(req["max_tokens"]) < 2000:
        req["max_tokens"] = 16000          # older configs used 400, which thinking alone can exhaust
    if provider == "anthropic" and str(cfg.get("fallbacks", "default")).lower() != "none":
        resp = client.beta.messages.create(betas=["server-side-fallback-2026-07-01"], fallbacks="default", **req)
    else:
        resp = client.messages.create(**req)
    if resp.stop_reason == "refusal" and provider != "anthropic" and cfg.get("fallback_model"):
        log.info("model %s declined; trying fallback_model", model)
        resp = client.messages.create(**{**req, "model": cfg["fallback_model"]})
    return Completion(text=_text(resp) if resp.stop_reason not in ("refusal",) else "", model=getattr(resp, "model", model),
                      provider=provider, stop_reason=resp.stop_reason)


def check(cfg: dict[str, Any] | None, live: bool = False) -> tuple[bool, str]:
    """Configuration check for `lodestar doctor`. live=True sends one tiny request."""
    try:
        provider = provider_of(cfg)
        if provider == "none":
            return True, "no model configured: narratives use templates"
        c = cfg or {}
        _client(c, provider)
        model = model_of(c, provider)
        if not live:
            return True, f"{provider} client ready for {model}"
        out = complete("Reply with the single word OK.", "Health check.", {**c, "max_tokens": 2000})
        if out is None or out.stop_reason == "refusal":
            return False, f"{provider} {model}: no answer ({out.stop_reason if out else 'none'})"
        return True, f"{provider} {out.model} answered ({out.stop_reason})"
    except LLMUnavailable as exc:
        return False, str(exc)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {redact(exc)}"
