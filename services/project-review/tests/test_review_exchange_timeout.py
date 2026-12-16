import asyncio
import json
from collections.abc import AsyncIterator
from uuid import UUID

import httpx2
import pytest
from pydantic import JsonValue
from test_context_evidence_role import file_finding
from test_model_providers import GATEWAY, ROUTER, ask, response
from test_pydantic_ai_roles import TracingTelemetry

from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetExhausted,
    ReviewBudgetLimits,
)
from project_review.application.errors import TransientRoleError
from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
from project_review.infrastructure.agents.providers import open_review_models
from project_review.infrastructure.agents.settings import ProviderName, ReviewModelSettings

FINDING = file_finding(50, "fixture.py", "before\nsynthetic fixture line\nafter")


class StalledBody(httpx2.AsyncByteStream):
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"{"
        self.started.set()
        await asyncio.Event().wait()
        yield b"}"

    async def aclose(self) -> None:
        self.closed = True


def tool_response(model: str, usage: dict[str, int] | None = None) -> httpx2.Response:
    payload: dict[str, JsonValue] = {
        "id": "fixture",
        "created": 1,
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "tool_fixture",
                            "type": "function",
                            "function": {
                                "name": "submit_evidence_verdict",
                                "arguments": json.dumps(
                                    {
                                        "assessments": [
                                            {
                                                "ref": "f1",
                                                "excerpt_id": "e1",
                                                "verdict": "supported",
                                                "rationale": "Данные согласуются.",
                                            }
                                        ]
                                    }
                                ),
                            },
                        }
                    ],
                },
            }
        ],
    }
    if usage is not None:
        payload["usage"] = {key: value for key, value in usage.items()}
    return httpx2.Response(200, json=payload)


@pytest.mark.parametrize("provider", ["openrouter", "education_gateway"])
@pytest.mark.parametrize("cancel", [False, True])
async def test_read_timeout_or_cancellation_closes_response_and_keeps_reservation(
    provider: ProviderName, cancel: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    role = (ROUTER if provider == "openrouter" else GATEWAY).model_copy(
        update={"prompt_version": 3}
    )
    monkeypatch.setenv(f"{provider.upper()}_API_KEY", "synthetic")
    limits = ReviewBudgetLimits(network_timeout_seconds=0.1, deadline_seconds=2)
    ledger = InMemoryReviewBudgetLedger(UUID(int=50), limits)
    budget = ReviewBudget(ledger, limits)
    stream = StalledBody()
    telemetry = TracingTelemetry()
    calls = 0

    def send(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        payload = json.loads(request.content)
        assert payload.get("max_completion_tokens", payload.get("max_tokens")) == 4096
        return httpx2.Response(200, stream=stream)

    async with open_review_models(
        ReviewModelSettings(evidence=role, recommendations=role),
        transports={provider: httpx2.MockTransport(send)},
    ) as models:
        verifier = PydanticAIContextEvidenceVerifier(models.evidence, role, telemetry=telemetry)
        if cancel:
            async with asyncio.timeout(1):
                task = asyncio.create_task(verifier.verify((FINDING,), budget=budget))
                await stream.started.wait()
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
        else:
            with pytest.raises(TransientRoleError, match=r"^review_role_unavailable$"):
                await verifier.verify((FINDING,), budget=budget)
    assert stream.started.is_set() and stream.closed
    assert calls == ledger.requests_used == 1
    (request,) = telemetry.model_observations
    assert request.input_tokens is request.output_tokens is None
    assert request.charged_tokens == ledger.tokens_used > 4096
    assert request.outcome == ("cancelled" if cancel else "failed")


@pytest.mark.parametrize("review_expires", [False, True])
async def test_gateway_window_wait_uses_review_deadline_and_preserves_exchange_time(
    review_expires: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    role = GATEWAY.model_copy(update={"prompt_version": 3})
    limits = ReviewBudgetLimits(
        network_timeout_seconds=0.02, deadline_seconds=0.04 if review_expires else 2
    )
    ledger = InMemoryReviewBudgetLedger(UUID(int=51), limits)
    calls = 0
    now = 0.0
    waits = 0

    async def wait_for_window(delay: float) -> None:
        nonlocal now, waits
        assert delay == 60
        waits += 1
        if review_expires:
            await asyncio.Event().wait()
        await asyncio.sleep(0.06)
        now += delay

    def send(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if calls <= 20:
            return response(role.model_id)
        return tool_response(role.model_id)

    async with open_review_models(
        ReviewModelSettings(evidence=role, recommendations=role),
        transports={"education_gateway": httpx2.MockTransport(send)},
        clock=lambda: now,
        sleep=wait_for_window,
    ) as models:
        for _ in range(20):
            await ask(models.evidence)
        budget = ReviewBudget(ledger, limits)
        verifier = PydanticAIContextEvidenceVerifier(models.evidence, role)
        if review_expires:
            with pytest.raises(ReviewBudgetExhausted, match=r"^review_deadline_exhausted$"):
                await verifier.verify((FINDING,), budget=budget)
            assert calls == 20
        else:
            await verifier.verify((FINDING,), budget=budget)
            assert calls == 21
    assert waits == ledger.requests_used == 1
    assert ledger.tokens_used > 4096


@pytest.mark.parametrize("measured", [False, True])
async def test_explicit_cap_matches_http_and_usage_replaces_reservation(
    measured: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    role = GATEWAY.model_copy(update={"prompt_version": 3, "max_output_tokens": 700})
    limits = ReviewBudgetLimits()
    telemetry = TracingTelemetry()
    ledger = InMemoryReviewBudgetLedger(UUID(int=52), limits)
    budget = ReviewBudget(ledger, limits)
    reserved: list[int] = []

    def send(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        assert body.get("max_completion_tokens", body.get("max_tokens")) == 700
        reserved.append(ledger.tokens_used)
        usage = {"prompt_tokens": 102, "completion_tokens": 18, "total_tokens": 120}
        return tool_response(role.model_id, usage if measured else None)

    async with open_review_models(
        ReviewModelSettings(evidence=role, recommendations=role),
        transports={"education_gateway": httpx2.MockTransport(send)},
    ) as models:
        verifier = PydanticAIContextEvidenceVerifier(models.evidence, role, telemetry=telemetry)
        (verdict,), _ = await verifier.verify((FINDING,), budget=budget)
    assert verdict.verdict == "supported"
    (initial_charge,) = reserved
    assert initial_charge > 700
    (request,) = telemetry.model_observations
    assert request.charged_tokens == ledger.tokens_used == (120 if measured else initial_charge)
    assert request.input_tokens == (102 if measured else None)
    assert request.output_tokens == (18 if measured else None)
