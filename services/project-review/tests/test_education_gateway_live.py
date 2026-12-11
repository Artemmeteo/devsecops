"""Opt-in model provider checks using only the embedded synthetic report."""

import asyncio
import json
import os
from typing import Literal
from uuid import UUID

import httpx2
import pytest

from project_review import models as m
from project_review.application.errors import (
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.application.workflow import ReviewWorkflow
from project_review.infrastructure.pydantic_ai.evidence import PydanticAIEvidenceVerifier
from project_review.infrastructure.pydantic_ai.providers import open_review_models
from project_review.infrastructure.pydantic_ai.recommendations import PydanticAIRecommendationWriter
from project_review.infrastructure.pydantic_ai.settings import (
    ReviewModelSettings,
    RoleModelSettings,
)


def _synthetic_review() -> m.ReviewInput:
    execution_id, result_id = UUID(int=1), UUID(int=2)
    finding = m.ReviewFinding(
        ref=m.FindingRef(execution_id=execution_id, result_id=result_id, finding_id=UUID(int=3)),
        rule_id="SYNTHETIC-DEMO",
        severity="medium",
        location=m.PackageLocation(name="demo-package", version="1.0"),
        vulnerability=m.VulnerabilityDetails(ecosystem="pypi", fixed_versions=("1.1",)),
    )
    execution = m.ReviewExecution(
        execution_id=execution_id,
        result_id=result_id,
        attempt_id=UUID(int=4),
        analyzer_key="synthetic",
        target_id="a" * 64,
        target=m.SourceTreeTarget(),
        outcome="completed",
        findings=(finding,),
        coverage=m.Coverage(unit="component", expected=1, checked=1, skipped=0, failed=0),
    )
    return m.ReviewInput(
        review_id=UUID(int=5),
        workflow_version=1,
        report=m.ReviewReport(
            scan=m.ScanRef(
                project_id="synthetic",
                run_id=UUID(int=6),
                snapshot_id="b" * 64,
                profile_id="synthetic",
                profile_version=1,
            ),
            outcome="completed",
            executions=(execution,),
        ),
    )


class GatewayProbe(httpx2.AsyncHTTPTransport):
    def __init__(self, reasoning: Literal["medium"] | None) -> None:
        super().__init__(retries=0, trust_env=False, limits=httpx2.Limits(max_connections=2))
        self._reasoning = reasoning
        self.observed_tool_result = False
        self.last_status: int | None = None
        self.transport_error: str | None = None

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if str(request.url) != "https://ftii.llm.actcognitive.org/v1/chat/completions":
            pytest.fail("Unexpected gateway URL", pytrace=False)
        body = json.loads(await request.aread())
        if self._reasoning is None:
            if "chat_template_kwargs" in body or "reasoning_effort" in body:
                pytest.fail("Unexpected reasoning settings", pytrace=False)
        elif body.get("chat_template_kwargs") != {
            "enable_thinking": True,
            "reasoning_effort": "medium",
        }:
            pytest.fail("Missing medium reasoning settings", pytrace=False)
        call_ids = {
            call["id"]
            for message in body["messages"]
            if message["role"] == "assistant"
            for call in message.get("tool_calls", [])
            if call["function"]["name"] == "get_finding"
        }
        self.observed_tool_result |= any(
            message["role"] == "tool" and message["tool_call_id"] in call_ids
            for message in body["messages"]
        )
        try:
            response = await super().handle_async_request(request)
        except httpx2.TransportError as exc:
            self.transport_error = type(exc).__name__
            raise
        self.last_status = response.status_code
        return response


@pytest.mark.parametrize(
    "reasoning, flag",
    [
        (None, "PROJECT_REVIEW_TEST_EDUCATION_GATEWAY"),
        ("medium", "PROJECT_REVIEW_TEST_EDUCATION_MEDIUM"),
    ],
)
async def test_real_gateway_tools_and_typed_review(
    reasoning: Literal["medium"] | None, flag: str
) -> None:
    if os.getenv(flag) != "1" or not os.environ.get("EDUCATION_GATEWAY_API_KEY"):
        pytest.skip(f"enable {flag} for this synthetic gateway check")
    evidence = RoleModelSettings(
        provider="education_gateway",
        model_id="bonsai2-27b",
        prompt_version=1,
        reasoning_effort=reasoning,
    )
    config = ReviewModelSettings(evidence=evidence, recommendations=evidence)
    probe = GatewayProbe(reasoning)
    try:
        async with (
            asyncio.timeout(75),
            open_review_models(config, transports={"education_gateway": probe}) as models,
        ):
            result = await ReviewWorkflow(
                PydanticAIEvidenceVerifier(models.evidence, config.evidence),
                PydanticAIRecommendationWriter(models.recommendations, config.recommendations),
                max_groups=1,
            ).run(_synthetic_review())
    except (TimeoutError, PermanentRoleError, TransientRoleError, ReviewWorkflowError) as exc:
        pytest.fail(
            f"Gateway smoke failed ({type(exc).__name__}, HTTP={probe.last_status}, "
            f"transport={probe.transport_error})",
            pytrace=False,
        )
    assert probe.observed_tool_result
    assert len(result.verdicts) == 1
    assert result.role_provenance[0].requested_model_id == "bonsai2-27b"


@pytest.mark.skipif(
    os.getenv("PROJECT_REVIEW_TEST_OPENROUTER") != "1" or not os.getenv("OPENROUTER_API_KEY"),
    reason="requires an explicit OpenRouter synthetic smoke run",
)
async def test_real_openrouter_deepseek_flash_typed_review() -> None:
    model = RoleModelSettings(
        provider="openrouter",
        model_id="deepseek/deepseek-v4.1-flash",
        allowed_endpoints=(os.getenv("PROJECT_REVIEW_TEST_OPENROUTER_ENDPOINT", "deepinfra"),),
        prompt_version=1,
    )
    try:
        async with (
            asyncio.timeout(90),
            open_review_models(
                ReviewModelSettings(evidence=model, recommendations=model)
            ) as models,
        ):
            result = await ReviewWorkflow(
                PydanticAIEvidenceVerifier(models.evidence, model),
                PydanticAIRecommendationWriter(models.recommendations, model),
                max_groups=1,
            ).run(_synthetic_review())
    except (TimeoutError, PermanentRoleError, TransientRoleError, ReviewWorkflowError) as exc:
        pytest.fail(f"OpenRouter smoke failed ({type(exc).__name__})", pytrace=False)
    assert len(result.verdicts) == 1
    assert result.role_provenance[0].requested_model_id == model.model_id
