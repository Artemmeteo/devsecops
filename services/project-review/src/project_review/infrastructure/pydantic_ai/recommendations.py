"""Recommendation role with typed output and no report-reading tools."""

from typing import Annotated, Literal

from pydantic import JsonValue, StringConstraints
from pydantic_ai import Agent, RunContext, Tool, ToolOutput
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import UsageLimits

from project_review.application.errors import PermanentRoleError
from project_review.application.ports.telemetry import NoOpReviewTelemetry, ReviewTelemetry
from project_review.models import (
    EvidenceVerdict,
    Recommendation,
    ReviewCoverageSummary,
    ReviewFinding,
    ReviewModel,
    RoleProvenance,
)

from .prompts import role_instructions
from .role_support import (
    LocalRefs,
    Rationale,
    ScopedFinding,
    metadata_message,
    run_role,
    scoped_findings,
    validate_citations,
)
from .settings import RoleModelSettings
from .tracing import ReviewTracingCapability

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
        scoped = scoped_findings(findings)
        message = metadata_message(
            {
                "verdict": {"verdict": verdict.verdict, "rationale": verdict.rationale},
                "findings": [{"ref": ref, **finding.metadata} for ref, finding in scoped.items()],
                "coverage": _coverage_metadata(coverage),
            }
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
