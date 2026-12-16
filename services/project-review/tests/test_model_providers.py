import json

import httpx2
import pytest
from pydantic import ValidationError
from pydantic_ai.exceptions import ModelAPIError
from pydantic_ai.messages import ModelRequest, UserPromptPart
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.models.openrouter import OpenRouterModel

from project_review.infrastructure.agents.providers import open_review_models
from project_review.infrastructure.agents.settings import (
    ReviewModelSettings,
    ReviewWorkerSettings,
    RoleModelSettings,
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
        assert body.get("max_completion_tokens", body.get("max_tokens")) == 2048
        if body["model"] == "vendor/model":
            assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer synthetic-router"
            assert body["provider"] == {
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


def test_report_worker_defaults_to_deny_and_bounds_group_budget() -> None:
    models = ReviewModelSettings(evidence=ROUTER, recommendations=ROUTER)
    settings = ReviewWorkerSettings(models=models)
    assert settings.allowed_projects == frozenset()
    assert settings.max_groups == 20
    assert ReviewWorkerSettings(models=models, max_groups=0).max_groups == 0
    for limit in (-1, 21):
        with pytest.raises(ValidationError, match="max_groups"):
            ReviewWorkerSettings(models=models, max_groups=limit)


@pytest.mark.parametrize("evidence,writer", [(ROUTER, GATEWAY), (GATEWAY, ROUTER)])
def test_report_worker_rejects_gateway_for_either_role(
    evidence: RoleModelSettings,
    writer: RoleModelSettings,
) -> None:
    with pytest.raises(ValidationError, match="review_worker_requires_openrouter"):
        ReviewWorkerSettings(models=ReviewModelSettings(evidence=evidence, recommendations=writer))
