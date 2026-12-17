import asyncio
import json
import os
import re
from typing import Literal
from uuid import UUID

import httpx2
import pytest

from project_review import models as m
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetLimits,
)
from project_review.application.context import ReviewContextPreparer
from project_review.application.context_workflow import ContextReviewWorkflow
from project_review.application.errors import (
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.infrastructure.agents.evidence import PydanticAIContextEvidenceVerifier
from project_review.infrastructure.agents.providers import open_review_models
from project_review.infrastructure.agents.recommendations import (
    PydanticAIContextRecommendationWriter,
)
from project_review.infrastructure.agents.settings import (
    ReviewModelSettings,
    RoleModelSettings,
)

_SYNTHETIC_CONTEXT = m.FindingContext(
    origin="scanner_advisory", description="The synthetic advisory lists demo-package 1.0."
)


def _synthetic_review() -> m.ReviewInputV2:
    execution_id, result_id = UUID(int=1), UUID(int=2)
    finding = m.ReviewFinding(
        ref=m.FindingRef(execution_id=execution_id, result_id=result_id, finding_id=UUID(int=3)),
        rule_id="SYNTHETIC-DEMO",
        context=_SYNTHETIC_CONTEXT,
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
    return m.ReviewInputV2(
        review_id=UUID(int=5),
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


_CREDENTIAL_TEXT = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_-]{20,}|Bearer\s+[a-zA-Z0-9._~+/-]{16,})\b"
    r"|-----BEGIN [^-]*PRIVATE KEY-----",
    re.IGNORECASE,
)


def _check_and_print_result(
    review: m.ReviewInputV2, result: m.ReviewResultV2, model_id: str
) -> None:
    finding = review.report.executions[0].findings[0]
    assert result.scan == review.report.scan
    assert result.review_id == review.review_id
    (batch,) = result.batches
    (verdict,) = batch.assessments
    assert isinstance(verdict, m.AssessedFinding)
    assert verdict.finding_ref == finding.ref
    assert verdict.excerpt_ref is None
    assert all(
        role.requested_model_id == model_id
        and role.prompt_version == (3 if role.role == "evidence_verifier" else 2)
        for role in result.role_provenance
    )
    roles = tuple(role.role for role in result.role_provenance)
    if verdict.verdict == "supported":
        assert roles == ("evidence_verifier", "recommendation_writer")
    else:
        assert roles == ("evidence_verifier",)
        assert not result.recommendations
    for recommendation in result.recommendations:
        assert verdict.verdict == "supported"
        assert recommendation.group_id == batch.group_id
        assert recommendation.finding_refs == (verdict.finding_ref,)
        assert not recommendation.excerpt_refs

    projection = json.dumps(
        {
            "roles": [
                role.model_dump(include={"role", "requested_model_id", "reported_model_id"})
                for role in result.role_provenance
            ],
            "verdict": {"verdict": verdict.verdict, "rationale": verdict.rationale},
            "recommendations": [
                {
                    "priority": recommendation.priority,
                    "action": recommendation.action,
                    "rationale": recommendation.rationale,
                    "finding_ref": recommendation.finding_refs[0].model_dump(mode="json"),
                }
                for recommendation in result.recommendations
            ],
        },
        ensure_ascii=False,
    )
    keys = (os.getenv("OPENROUTER_API_KEY"), os.getenv("EDUCATION_GATEWAY_API_KEY"))
    if _CREDENTIAL_TEXT.search(projection) or any(
        key and json.dumps(key, ensure_ascii=False)[1:-1] in projection for key in keys
    ):
        pytest.fail("The result projection contains credential-like text", pytrace=False)
    print(projection)


class PackageContextOnly:
    async def read_context(
        self, scan: m.ScanRef, finding_ref: m.FindingRef, location: m.FileLocation
    ) -> m.SourceExcerpt | m.SourceContextUnavailableReason:
        raise AssertionError("unexpected_context_read")


def _budget() -> ReviewBudget:
    limits = ReviewBudgetLimits()
    return ReviewBudget(InMemoryReviewBudgetLedger(UUID(int=5), limits), limits)


class ProviderProbe(httpx2.AsyncHTTPTransport):
    def __init__(self) -> None:
        super().__init__(retries=0, trust_env=False, limits=httpx2.Limits(max_connections=2))
        self.last_status: int | None = None
        self.transport_error: str | None = None
        self.observed_context = False

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(await request.aread())
        names = {tool["function"]["name"] for tool in body["tools"]}
        assert names in ({"submit_evidence_verdict"}, {"submit_recommendation"})
        self.observed_context |= any(
            message["role"] == "user" and _SYNTHETIC_CONTEXT.description in message["content"]
            for message in body["messages"]
        )
        try:
            response = await super().handle_async_request(request)
        except httpx2.TransportError as exc:
            self.transport_error = type(exc).__name__
            raise
        self.last_status = response.status_code
        return response


class GatewayProbe(ProviderProbe):
    def __init__(self, reasoning: Literal["medium"] | None) -> None:
        super().__init__()
        self._reasoning = reasoning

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
        return await super().handle_async_request(request)


@pytest.mark.parametrize(
    "reasoning, flag",
    [
        (None, "PROJECT_REVIEW_TEST_EDUCATION_GATEWAY"),
        ("medium", "PROJECT_REVIEW_TEST_EDUCATION_MEDIUM"),
    ],
)
async def test_real_gateway_context_and_typed_review(
    reasoning: Literal["medium"] | None, flag: str
) -> None:
    if os.getenv(flag) != "1":
        pytest.skip(f"enable {flag} for this synthetic gateway check")
    if not os.getenv("EDUCATION_GATEWAY_API_KEY"):
        pytest.skip("EDUCATION_GATEWAY_API_KEY is missing from the process environment")
    evidence = RoleModelSettings(
        provider="education_gateway",
        model_id="bonsai2-27b",
        prompt_version=3,
        reasoning_effort=reasoning,
    )
    config = ReviewModelSettings(
        evidence=evidence, recommendations=evidence.model_copy(update={"prompt_version": 2})
    )
    probe = GatewayProbe(reasoning)
    review = _synthetic_review()
    try:
        async with (
            asyncio.timeout(75),
            open_review_models(config, transports={"education_gateway": probe}) as models,
        ):
            result = await ContextReviewWorkflow(
                ReviewContextPreparer(PackageContextOnly()),
                PydanticAIContextEvidenceVerifier(models.evidence, config.evidence),
                PydanticAIContextRecommendationWriter(
                    models.recommendations, config.recommendations
                ),
                max_groups=1,
            ).run(review, budget=_budget())
    except (TimeoutError, PermanentRoleError, TransientRoleError, ReviewWorkflowError) as exc:
        pytest.fail(
            f"Gateway smoke failed ({type(exc).__name__}, HTTP={probe.last_status}, "
            f"transport={probe.transport_error})",
            pytrace=False,
        )
    assert probe.observed_context
    _check_and_print_result(review, result, evidence.model_id)


async def test_real_openrouter_deepseek_flash_typed_review() -> None:
    if os.getenv("PROJECT_REVIEW_TEST_OPENROUTER") != "1":
        pytest.skip("enable PROJECT_REVIEW_TEST_OPENROUTER for this synthetic smoke run")
    if not os.getenv("OPENROUTER_API_KEY"):
        pytest.skip("OPENROUTER_API_KEY is missing from the process environment")
    model = RoleModelSettings(
        provider="openrouter",
        model_id="deepseek/deepseek-v4.1-flash",
        allowed_endpoints=(os.getenv("PROJECT_REVIEW_TEST_OPENROUTER_ENDPOINT", "deepinfra"),),
        prompt_version=3,
    )
    probe = ProviderProbe()
    review = _synthetic_review()
    try:
        async with (
            asyncio.timeout(90),
            open_review_models(
                ReviewModelSettings(
                    evidence=model, recommendations=model.model_copy(update={"prompt_version": 2})
                ),
                transports={"openrouter": probe},
            ) as models,
        ):
            result = await ContextReviewWorkflow(
                ReviewContextPreparer(PackageContextOnly()),
                PydanticAIContextEvidenceVerifier(models.evidence, model),
                PydanticAIContextRecommendationWriter(
                    models.recommendations, model.model_copy(update={"prompt_version": 2})
                ),
                max_groups=1,
            ).run(review, budget=_budget())
    except (TimeoutError, PermanentRoleError, TransientRoleError, ReviewWorkflowError) as exc:
        pytest.fail(
            f"OpenRouter smoke failed ({type(exc).__name__}, HTTP={probe.last_status}, "
            f"transport={probe.transport_error})",
            pytrace=False,
        )
    assert probe.observed_context
    _check_and_print_result(review, result, model.model_id)
