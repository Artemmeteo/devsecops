import json
from pathlib import Path
from typing import cast

import httpx2
import pytest
from pydantic import SecretStr, ValidationError
from pydantic_ai.exceptions import ModelAPIError
from pydantic_ai.messages import ModelRequest, UserPromptPart
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.models.openrouter import OpenRouterModel

from project_review.infrastructure.agents.providers import open_review_models
from project_review.infrastructure.agents.settings import (
    ProviderName,
    ReviewModelSettings,
    ReviewWorkerSettings,
    RoleModelSettings,
    resolve_review_worker_settings,
)

GATEWAY = RoleModelSettings(provider="education_gateway", model_id="bonsai2-27b", prompt_version=1)
ROUTER = RoleModelSettings(
    provider="openrouter",
    model_id="vendor/model",
    prompt_version=2,
    allowed_endpoints=("host/fp8",),
)


async def ask(model: OpenAIChatModel) -> None:
    await model.request(
        [ModelRequest(parts=[UserPromptPart("synthetic")])], None, ModelRequestParameters()
    )


def response(model: str) -> httpx2.Response:
    return httpx2.Response(
        200,
        json={
            "provider": "host",
            "id": "synthetic",
            "created": 1,
            "object": "chat.completion",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop",
                }
            ],
        },
    )


async def test_selected_models_send_only_their_credentials_and_routing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic-gateway")
    received: list[str] = []

    def send(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        received.append(body["model"])
        assert "chat_template_kwargs" not in body
        assert "reasoning" not in body and "reasoning_effort" not in body
        assert body.get("max_completion_tokens", body.get("max_tokens")) == 4096
        if body["model"] == "vendor/model":
            assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer synthetic-router"
            assert body["provider"] == {
                "zdr": True,
                "require_parameters": True,
                "data_collection": "deny",
                "allow_fallbacks": False,
                "only": ["host/fp8"],
            }
        else:
            assert str(request.url) == "https://ftii.llm.actcognitive.org/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer synthetic-gateway"
            assert "provider" not in body
        return response(body["model"])

    settings = ReviewModelSettings(evidence=ROUTER, recommendations=GATEWAY)
    async with open_review_models(
        settings,
        transports={
            "openrouter": httpx2.MockTransport(send),
            "education_gateway": httpx2.MockTransport(send),
        },
    ) as models:
        assert isinstance(models.evidence, OpenRouterModel)
        await ask(models.evidence)
        await ask(models.recommendations)
    assert received == ["vendor/model", "bonsai2-27b"]
    assert models.evidence.client.is_closed() and models.recommendations.client.is_closed()


async def test_context_roles_require_zdr_and_their_own_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    settings = ReviewModelSettings(
        evidence=ROUTER.model_copy(update={"prompt_version": 3}),
        recommendations=ROUTER.model_copy(
            update={"model_id": "vendor/writer", "allowed_endpoints": ("writer-host",)}
        ),
    )
    requests: list[str] = []

    def send(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        role = (settings.evidence, settings.recommendations)[len(requests)]
        assert body["model"] == role.model_id
        assert body["provider"] == {
            "zdr": True,
            "require_parameters": True,
            "data_collection": "deny",
            "allow_fallbacks": False,
            "only": list(role.allowed_endpoints),
        }
        requests.append(role.model_id)
        return response(role.model_id)

    async with open_review_models(
        settings, transports={"openrouter": httpx2.MockTransport(send)}
    ) as models:
        await ask(models.evidence)
        await ask(models.recommendations)
    assert requests == ["vendor/model", "vendor/writer"]


async def test_medium_is_per_role_and_both_share_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    medium = GATEWAY.model_copy(update={"reasoning_effort": "medium", "model_id": "another-model"})
    settings = ReviewModelSettings(evidence=GATEWAY, recommendations=medium)

    def send(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if body["model"] == "another-model":
            assert body["chat_template_kwargs"] == {
                "enable_thinking": True,
                "reasoning_effort": "medium",
            }
        else:
            assert "chat_template_kwargs" not in body
        return response(body["model"])

    async with open_review_models(
        settings, transports={"education_gateway": httpx2.MockTransport(send)}
    ) as models:
        assert models.evidence.client is models.recommendations.client
        await ask(models.evidence)
        await ask(models.recommendations)


@pytest.mark.parametrize("status", [307, 404, 429, 503])
async def test_no_redirect_retry_or_fallback(status: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic")
    calls = 0

    def send(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(
            status, headers={"Location": "https://invalid.example"}, json={"error": "unavailable"}
        )

    settings = ReviewModelSettings(evidence=ROUTER, recommendations=ROUTER)
    async with open_review_models(
        settings, transports={"openrouter": httpx2.MockTransport(send)}
    ) as models:
        with pytest.raises(ModelAPIError):
            await ask(models.evidence)
    assert calls == 1


@pytest.mark.parametrize("role", [GATEWAY, ROUTER])
async def test_missing_selected_key_never_uses_other_credentials(
    role: RoleModelSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("OPENAI_API_KEY", "OPENROUTER_API_KEY", "EDUCATION_GATEWAY_API_KEY"):
        monkeypatch.setenv(key, "synthetic")
    monkeypatch.delenv(f"{role.provider.upper()}_API_KEY")
    with pytest.raises(ValueError, match="api_key_required"):
        async with open_review_models(ReviewModelSettings(evidence=role, recommendations=role)):
            pytest.fail("missing key")


@pytest.mark.parametrize("role", [GATEWAY, ROUTER])
async def test_injected_keys_only_open_the_configured_provider(
    role: RoleModelSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(f"{role.provider.upper()}_API_KEY", "synthetic-environment")
    keys: dict[ProviderName, SecretStr] = {
        "openrouter": SecretStr("synthetic-router"),
        "education_gateway": SecretStr("synthetic-gateway"),
    }

    def send(request: httpx2.Request) -> httpx2.Response:
        assert (
            request.headers["authorization"] == f"Bearer {keys[role.provider].get_secret_value()}"
        )
        return response(role.model_id)

    settings = ReviewModelSettings(evidence=role, recommendations=role)
    async with open_review_models(
        settings, api_keys=keys, transports={role.provider: httpx2.MockTransport(send)}
    ) as models:
        assert models.evidence.client is models.recommendations.client
        await ask(models.evidence)
        await ask(models.recommendations)


@pytest.mark.parametrize(
    "keys",
    [
        {},
        {"openrouter": SecretStr("synthetic-router")},
        {"openrouter": SecretStr("synthetic-router"), "education_gateway": SecretStr("   ")},
    ],
)
async def test_injected_keys_must_cover_both_roles_before_opening_clients(
    keys: dict[ProviderName, SecretStr], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-router")
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic-gateway")
    settings = ReviewModelSettings(evidence=ROUTER, recommendations=GATEWAY)
    with pytest.raises(ValueError, match="api_key_required"):
        async with open_review_models(settings, api_keys=keys, transports={}):
            pytest.fail("missing injected key")


@pytest.mark.parametrize(
    "invalid",
    [
        {"allowed_endpoints": ()},
        {"allowed_endpoints": ("*",)},
        {"model_id": "missing-vendor"},
        {"model_id": "openrouter/auto"},
        {"reasoning_effort": "medium"},
        {"prompt_version": 0},
    ],
)
def test_router_requires_explicit_selection(invalid: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RoleModelSettings.model_validate(ROUTER.model_dump() | invalid)


def test_report_worker_bounds_group_budget() -> None:
    models = ReviewModelSettings(evidence=ROUTER, recommendations=ROUTER)
    settings = ReviewWorkerSettings(models=models)
    assert settings.max_groups == 20
    assert ReviewWorkerSettings(models=models, max_groups=0).max_groups == 0
    for limit in (-1, 21):
        with pytest.raises(ValidationError, match="max_groups"):
            ReviewWorkerSettings(models=models, max_groups=limit)


@pytest.mark.parametrize("evidence,writer", [(ROUTER, GATEWAY), (GATEWAY, ROUTER)])
def test_report_worker_rejects_different_gateways(
    evidence: RoleModelSettings,
    writer: RoleModelSettings,
) -> None:
    models = ReviewModelSettings(evidence=evidence, recommendations=writer)
    with pytest.raises(ValidationError, match="review_worker_provider_mismatch"):
        ReviewWorkerSettings(models=models)
    with pytest.raises(ValidationError, match="review_worker_provider_mismatch"):
        resolve_review_worker_settings(
            json.dumps({"models": models.model_dump(mode="json")}), evidence.provider
        )


type ModelProfiles = dict[ProviderName, dict[str, dict[str, object]]]


@pytest.fixture
def model_profiles() -> ModelProfiles:
    return {
        "openrouter": {
            "evidence": {
                "model_id": "vendor/reader",
                "prompt_version": 3,
                "allowed_endpoints": ["reader-host/fp8"],
            },
            "recommendations": {
                "model_id": "vendor/writer",
                "prompt_version": 2,
                "allowed_endpoints": ["writer-host"],
                "max_output_tokens": 3072,
            },
        },
        "education_gateway": {
            "evidence": {"model_id": "reader-model", "prompt_version": 3},
            "recommendations": {
                "model_id": "writer-model",
                "prompt_version": 2,
                "reasoning_effort": "medium",
                "max_output_tokens": 8192,
            },
        },
    }


@pytest.mark.parametrize("provider", ["openrouter", "education_gateway"])
@pytest.mark.parametrize("profile_count", [1, 2])
def test_resolve_worker_profiles_without_environment(
    provider: ProviderName,
    profile_count: int,
    model_profiles: ModelProfiles,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    for key in (
        "OPENROUTER_API_KEY",
        "EDUCATION_GATEWAY_API_KEY",
        "AGENTICSEC_PROJECT_REVIEW_WORKER",
    ):
        monkeypatch.delenv(key, raising=False)
    selected_profile = model_profiles[provider]
    profiles = {provider: selected_profile} if profile_count == 1 else model_profiles

    settings = resolve_review_worker_settings(
        json.dumps({"max_groups": 0, "providers": profiles}), provider
    )

    assert settings.max_groups == 0
    assert isinstance(settings.models, ReviewModelSettings)
    for role, model in (
        ("evidence", settings.models.evidence),
        ("recommendations", settings.models.recommendations),
    ):
        assert isinstance(model, RoleModelSettings)
        assert model.model_dump(mode="json") == {
            "provider": provider,
            "max_output_tokens": 4096,
            "allowed_endpoints": [],
            "reasoning_effort": None,
            **selected_profile[role],
        }


@pytest.mark.parametrize("role", ["evidence", "recommendations"])
def test_resolve_worker_rejects_incomplete_profile(
    role: str, model_profiles: ModelProfiles
) -> None:
    del model_profiles["openrouter"][role]
    with pytest.raises(ValidationError, match=rf"providers\.openrouter\.{role}"):
        resolve_review_worker_settings(json.dumps({"providers": model_profiles}), "openrouter")


@pytest.mark.parametrize("selector", ["", "unknown", " openrouter "])
def test_resolve_worker_rejects_invalid_selector(
    selector: str, model_profiles: ModelProfiles
) -> None:
    with pytest.raises(ValueError, match="review_worker_invalid_provider"):
        resolve_review_worker_settings(
            json.dumps({"providers": model_profiles}), cast(ProviderName, selector)
        )


def test_resolve_worker_requires_selected_profile(model_profiles: ModelProfiles) -> None:
    del model_profiles["education_gateway"]
    with pytest.raises(ValueError, match="review_worker_provider_profile_missing"):
        resolve_review_worker_settings(
            json.dumps({"providers": model_profiles}), "education_gateway"
        )


@pytest.mark.parametrize("models", [None, {}])
def test_resolve_worker_rejects_conflicting_model_formats(
    models: object, model_profiles: ModelProfiles
) -> None:
    with pytest.raises(ValidationError, match="review_worker_conflicting_model_config"):
        resolve_review_worker_settings(
            json.dumps({"models": models, "providers": model_profiles}), "openrouter"
        )


@pytest.mark.parametrize("provider", ["openrouter", "education_gateway"])
def test_resolve_worker_legacy_models_must_match_selector(
    provider: ProviderName, model_profiles: ModelProfiles
) -> None:
    models = {
        role: fields | {"provider": provider} for role, fields in model_profiles[provider].items()
    }
    raw_json = json.dumps({"models": models})

    settings = resolve_review_worker_settings(raw_json, provider)

    assert settings.max_groups == 20
    assert settings.models == ReviewModelSettings.model_validate_json(json.dumps(models))
    other_provider = "education_gateway" if provider == "openrouter" else "openrouter"
    with pytest.raises(ValueError, match="review_worker_provider_mismatch"):
        resolve_review_worker_settings(raw_json, other_provider)


@pytest.mark.parametrize("max_groups", [-1, 21, True, "20"])
def test_resolve_worker_requires_strict_group_budget(
    max_groups: object, model_profiles: ModelProfiles
) -> None:
    with pytest.raises(ValidationError, match="max_groups"):
        resolve_review_worker_settings(
            json.dumps({"max_groups": max_groups, "providers": model_profiles}), "openrouter"
        )


@pytest.mark.parametrize(
    "provider, field, value, error",
    [
        ("openrouter", "provider", "synthetic-private-input", "extra_forbidden"),
        ("openrouter", "prompt_version", "3", "int_type"),
        ("openrouter", "model_id", "missing-vendor", "explicit_vendor_model_required"),
        ("openrouter", "allowed_endpoints", [], "openrouter_endpoints_required"),
        ("openrouter", "reasoning_effort", "medium", "reasoning_requires_education_gateway"),
        ("education_gateway", "allowed_endpoints", ["host"], "endpoints_require_openrouter"),
    ],
)
def test_resolve_worker_validates_role_with_profile_provider(
    provider: ProviderName, field: str, value: object, error: str, model_profiles: ModelProfiles
) -> None:
    model_profiles[provider]["evidence"][field] = value
    with pytest.raises(ValidationError, match=error) as exc:
        resolve_review_worker_settings(json.dumps({"providers": model_profiles}), provider)
    assert "synthetic-private-input" not in str(exc.value)


@pytest.mark.parametrize(
    "raw_json, error",
    [
        ("", "json_invalid"),
        ("[]", "model_type"),
        ("{}", "review_worker_models_or_providers_required"),
    ],
)
def test_resolve_worker_requires_json_configuration(raw_json: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        resolve_review_worker_settings(raw_json, "openrouter")
