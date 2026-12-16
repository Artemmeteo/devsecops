from typing import Annotated, Literal

from pydantic import Field, JsonValue, StringConstraints
from pydantic_ai import Agent, ModelRetry, RunContext, Tool, ToolOutput
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import UsageLimits

from project_review.application.batching import recommendation_input_if_fits
from project_review.application.budget import ReviewBudget
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.application.ports.telemetry import NoOpReviewTelemetry, ReviewTelemetry
from project_review.models import (
    AssessedFinding,
    EvidenceVerdict,
    Recommendation,
    ReviewCoverageSummary,
    ReviewFinding,
    ReviewModel,
    RoleProvenance,
)

from .prompts import role_instructions
from .request_budget import CONTEXT_ROLE_LIMITS, ReviewRequestBudgetCapability
from .role_support import (
    MAX_FINDINGS,
    ContextRoleDeps,
    LocalRefs,
    Rationale,
    ScopedFinding,
    project_findings,
    run_role,
    validate_citations,
)
from .settings import RoleModelSettings
from .tracing import ContextRoleTracingCapability, ReviewTracingCapability

_ROLE = "recommendation_writer"
_LIMITS = UsageLimits(
    request_limit=2,
    tool_calls_limit=0,
    input_tokens_limit=16_000,
    output_tokens_limit=8192,
)


class _Recommendation(ReviewModel):
    priority: Literal["urgent", "high", "medium", "low"]
    action: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    rationale: Rationale
    finding_refs: LocalRefs


def _check_recommendation(
    ctx: RunContext[dict[str, ScopedFinding]], output: _Recommendation
) -> _Recommendation:
    validate_citations(output.finding_refs, ctx.deps)
    return output


def _coverage_metadata(summary: ReviewCoverageSummary) -> dict[str, JsonValue]:
    return {
        "outcome": summary.outcome,
        "omissions": [
            omission.model_dump(
                mode="json", include={"step_key", "target_kind", "requirement", "reason_code"}
            )
            for omission in summary.omissions
        ],
        "executions": [
            {
                "analyzer_key": execution.analyzer_key,
                "outcome": execution.outcome,
                "reason_code": execution.reason_code,
                "coverage": execution.coverage.model_dump(
                    mode="json",
                    include={
                        "unit",
                        "expected",
                        "checked",
                        "skipped",
                        "failed",
                        "reason_codes",
                        "limitations",
                    },
                ),
            }
            for execution in summary.executions
        ],
    }


class PydanticAIRecommendationWriter:
    def __init__(
        self, model: Model, settings: RoleModelSettings, *, telemetry: ReviewTelemetry | None = None
    ) -> None:
        if settings.prompt_version != 1:
            raise ValueError("unsupported_role_prompt_version")
        self._settings = settings
        self._telemetry = telemetry if telemetry is not None else NoOpReviewTelemetry()
        tools: tuple[Tool[dict[str, ScopedFinding]], ...] = ()
        self._agent: Agent[dict[str, ScopedFinding], _Recommendation] = Agent(
            model,
            instructions=role_instructions(_ROLE, settings.prompt_version),
            model_settings=ModelSettings(max_tokens=settings.max_output_tokens),
            output_type=ToolOutput(_Recommendation, name="submit_recommendation"),
            retries={"output": 1, "tools": 0},
            tools=tools,
            capabilities=[ReviewTracingCapability(_ROLE, settings, self._telemetry, tools=tools)],
        )
        self._agent.instrument = False
        self._agent.output_validator(_check_recommendation)

    async def recommend(
        self,
        verdict: EvidenceVerdict,
        findings: tuple[ReviewFinding, ...],
        coverage: ReviewCoverageSummary,
    ) -> tuple[Recommendation, RoleProvenance]:
        if verdict.verdict != "supported" or tuple(f.ref for f in findings) != verdict.finding_refs:
            raise PermanentRoleError()
        coverage_data = _coverage_metadata(coverage)
        scoped, message = project_findings(
            findings,
            lambda scoped: {
                "verdict": {"verdict": verdict.verdict, "rationale": verdict.rationale},
                "findings": [{"ref": ref, **finding.metadata} for ref, finding in scoped.items()],
                "coverage": coverage_data,
            },
        )
        result, provenance = await run_role(
            self._agent,
            message,
            scoped,
            self._settings,
            _ROLE,
            limits=_LIMITS,
            telemetry=self._telemetry,
        )
        return Recommendation(
            group_id=verdict.group_id,
            priority=result.priority,
            action=result.action,
            rationale=result.rationale,
            finding_refs=tuple(scoped[ref].ref for ref in result.finding_refs),
        ), provenance


class _ContextRecommendation(_Recommendation):
    excerpt_ids: list[str] = Field(max_length=MAX_FINDINGS)


class _ContextRecommendations(ReviewModel):
    recommendations: list[_ContextRecommendation] = Field(min_length=1, max_length=MAX_FINDINGS)


def _check_context_recommendations(
    ctx: RunContext[ContextRoleDeps], output: _ContextRecommendations
) -> _ContextRecommendations:
    evidence = ctx.deps.evidence
    remaining = set(evidence.finding_refs)
    excerpt_ids = {ref.finding_ref: key for key, ref in evidence.excerpt_refs.items()}
    for item in output.recommendations:
        refs = set(item.finding_refs)
        if len(refs) != len(item.finding_refs) or not refs <= remaining:
            raise ModelRetry("invalid_finding_refs")
        remaining.difference_update(refs)
        expected_excerpts = {
            excerpt_id
            for ref in refs
            if (excerpt_id := excerpt_ids.get(evidence.finding_refs[ref])) is not None
        }
        excerpts = set(item.excerpt_ids)
        if len(excerpts) != len(item.excerpt_ids) or excerpts != expected_excerpts:
            raise ModelRetry("invalid_excerpt_refs")
        if ctx.deps.quotes_source(item.action) or ctx.deps.quotes_source(item.rationale):
            raise ModelRetry("invalid_recommendation_text")
    if remaining:
        raise ModelRetry("invalid_finding_refs")
    return output


class PydanticAIContextRecommendationWriter:
    def __init__(
        self, model: Model, settings: RoleModelSettings, *, telemetry: ReviewTelemetry | None = None
    ) -> None:
        if settings.prompt_version != 2:
            raise ValueError("unsupported_role_prompt_version")
        self._settings = settings = settings.for_context_role()
        self._telemetry = telemetry if telemetry is not None else NoOpReviewTelemetry()
        self._agent: Agent[ContextRoleDeps, _ContextRecommendations] = Agent(
            model,
            instructions=role_instructions(_ROLE, settings.prompt_version),
            model_settings=ModelSettings(max_tokens=settings.max_output_tokens),
            output_type=ToolOutput(_ContextRecommendations, name="submit_recommendation"),
            retries={"output": 1, "tools": 0},
            end_strategy="early",
            tools=(),
            capabilities=[
                ContextRoleTracingCapability(_ROLE, settings, self._telemetry, tools=()),
                ReviewRequestBudgetCapability(),
            ],
        )
        self._agent.instrument = False
        self._agent.output_validator(_check_context_recommendations)

    async def recommend(
        self,
        group_id: str,
        supported: tuple[tuple[PreparedFinding, AssessedFinding], ...],
        coverage: ReviewCoverageSummary,
        *,
        budget: ReviewBudget,
    ) -> tuple[tuple[Recommendation, ...], RoleProvenance]:
        budget.check_deadline()
        evidence = recommendation_input_if_fits(
            supported, coverage, max_output_tokens=self._settings.max_output_tokens
        )
        if evidence is None:
            raise PermanentRoleError("review_role_input_too_large")
        findings = tuple(item for item, _ in supported)
        result, provenance = await run_role(
            self._agent,
            evidence.message,
            ContextRoleDeps.from_findings(evidence, findings, budget=budget),
            self._settings,
            _ROLE,
            limits=CONTEXT_ROLE_LIMITS,
            telemetry=self._telemetry,
        )
        recommendations = tuple(
            Recommendation(
                group_id=group_id,
                priority=item.priority,
                action=item.action,
                rationale=item.rationale,
                finding_refs=tuple(evidence.finding_refs[ref] for ref in item.finding_refs),
                excerpt_refs=tuple(evidence.excerpt_refs[ref] for ref in item.excerpt_ids),
            )
            for item in result.recommendations
        )
        budget.check_deadline()
        return recommendations, provenance
