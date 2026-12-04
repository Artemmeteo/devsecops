import asyncio
import json

import httpx2
import pytest
from pydantic_ai import Agent
from test_model_providers import GATEWAY, ask, response

from project_review.infrastructure.pydantic_ai.education_limits import EducationTransport
from project_review.infrastructure.pydantic_ai.providers import open_review_models
from project_review.infrastructure.pydantic_ai.settings import ReviewModelSettings


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.now += delay


async def test_tool_round_trip_uses_both_roles_rolling_request_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    clock = Clock()
    times: list[float] = []
    settings = ReviewModelSettings(evidence=GATEWAY, recommendations=GATEWAY)

    def ping() -> str:
        return "ok"

    def send(request: httpx2.Request) -> httpx2.Response:
        times.append(clock())
        body = json.loads(request.content)
        reply = response(body["model"]).json()
        if len(times) == 20:
            reply["choices"][0].update(
                finish_reason="tool_calls",
                message={
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "one",
                            "type": "function",
                            "function": {"name": "ping", "arguments": "{}"},
                        }
                    ],
                },
            )
        if len(times) == 21:
            assert body["messages"][-1]["role"] == "tool"
        return httpx2.Response(200, json=reply)

    async with open_review_models(
        settings,
        transports={"education_gateway": httpx2.MockTransport(send)},
        clock=clock,
        sleep=clock.sleep,
    ) as models:
        for _ in range(19):
            await ask(models.evidence)
        clock.now = 59
        await Agent(models.recommendations, tools=[ping]).run("synthetic")
    assert times == [0] * 19 + [59, 60]


@pytest.mark.parametrize(
    "usage,expected",
    [
        (None, 60),
        ({"total_tokens": 20}, 0),
        ({"total_tokens": -1}, 60),
        ({"prompt_tokens": 10, "completion_tokens": 10}, 0),
    ],
)
async def test_missing_or_invalid_usage_keeps_input_and_output_reserve(
    usage: dict[str, int] | None,
    expected: int,
) -> None:
    clock = Clock()
    transport = EducationTransport(
        httpx2.MockTransport(lambda _: httpx2.Response(200, json={"usage": usage})),
        clock=clock,
        sleep=clock.sleep,
    )
    async with httpx2.AsyncClient(transport=transport) as client:
        for _ in range(2):
            await client.post(
                "https://example.invalid", json={"messages": "x" * 45_000, "max_tokens": 6000}
            )
    assert clock() == expected


async def test_usage_over_estimate_blocks_other_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    clock = Clock()

    def send(request: httpx2.Request) -> httpx2.Response:
        reply = response(GATEWAY.model_id).json()
        reply["usage"] = {"prompt_tokens": 99_000, "completion_tokens": 10, "total_tokens": 99_010}
        return httpx2.Response(200, json=reply)

    async with open_review_models(
        ReviewModelSettings(evidence=GATEWAY, recommendations=GATEWAY),
        transports={"education_gateway": httpx2.MockTransport(send)},
        clock=clock,
        sleep=clock.sleep,
    ) as models:
        await ask(models.evidence)
        await ask(models.recommendations)
    assert clock() == 60


async def test_cancelled_request_releases_one_of_two_shared_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EDUCATION_GATEWAY_API_KEY", "synthetic")
    clock = Clock()
    started: asyncio.Queue[None] = asyncio.Queue()
    release = asyncio.Event()
    active = 0

    async def send(request: httpx2.Request) -> httpx2.Response:
        nonlocal active
        active += 1
        assert active <= 2
        started.put_nowait(None)
        try:
            await release.wait()
            return response(GATEWAY.model_id)
        finally:
            active -= 1

    async with open_review_models(
        ReviewModelSettings(evidence=GATEWAY, recommendations=GATEWAY),
        transports={"education_gateway": httpx2.MockTransport(send)},
        clock=clock,
        sleep=clock.sleep,
    ) as models:
        async with asyncio.timeout(2), asyncio.TaskGroup() as tasks:
            first = tasks.create_task(ask(models.evidence))
            tasks.create_task(ask(models.recommendations))
            await started.get()
            await started.get()
            tasks.create_task(ask(models.evidence))
            await asyncio.sleep(0)
            assert started.empty()
            first.cancel()
            await started.get()
            release.set()
        assert first.cancelled() and active == 0


async def test_impossible_reservation_never_reaches_network() -> None:
    def unexpected(request: httpx2.Request) -> httpx2.Response:
        pytest.fail("oversized or unbounded request")

    async with httpx2.AsyncClient(
        transport=EducationTransport(httpx2.MockTransport(unexpected))
    ) as client:
        for body in ({}, {"messages": "x" * 100_000, "max_tokens": 1}):
            with pytest.raises(ValueError, match="education_"):
                await client.post("https://example.invalid", json=body)
