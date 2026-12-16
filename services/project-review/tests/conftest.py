import os
from importlib.util import find_spec
from uuid import UUID

import pytest

from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetLimits,
)


@pytest.fixture
def budget() -> ReviewBudget:
    limits = ReviewBudgetLimits()
    return ReviewBudget(InMemoryReviewBudgetLedger(UUID(int=1), limits), limits)


@pytest.fixture(autouse=True)
def block_real_model_http(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    if (
        request.module.__name__ == "test_education_gateway_live"
        and (
            "1"
            in (
                os.getenv("PROJECT_REVIEW_TEST_EDUCATION_GATEWAY"),
                os.getenv("PROJECT_REVIEW_TEST_EDUCATION_MEDIUM"),
                os.getenv("PROJECT_REVIEW_TEST_OPENROUTER"),
            )
        )
    ) or find_spec("httpx2") is None:
        return

    import httpx2

    async def blocked(self: httpx2.AsyncHTTPTransport, request: httpx2.Request) -> httpx2.Response:
        pytest.fail("Use FunctionModel or MockTransport in unit tests.")

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", blocked)
