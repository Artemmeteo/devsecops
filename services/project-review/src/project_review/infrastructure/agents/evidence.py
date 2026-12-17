from typing import Literal

from pydantic import Field
from pydantic_ai import Agent, ModelRetry, RunContext, ToolOutput
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings

from project_review.application.batching import evidence_input_if_fits
from project_review.application.budget import ReviewBudget
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.application.ports.telemetry import NoOpReviewTelemetry, ReviewTelemetry
from project_review.models import (
    AssessedFinding,
    PackageLocation,
    ReviewModel,
    RoleProvenance,
)

from .prompts import role_instructions
from .request_budget import CONTEXT_ROLE_LIMITS, ReviewRequestBudgetCapability
from .role_support import (
    MAX_FINDINGS,
    ContextRoleDeps,
    LocalRef,
    Rationale,
    run_role,
)
from .settings import RoleModelSettings
from .tracing import ContextRoleTracingCapability

_ROLE = "evidence_verifier"


class _ContextVerdict(ReviewModel):
    ref: LocalRef
    verdict: Literal["supported", "unsupported", "insufficient_evidence"]
    rationale: Rationale
    excerpt_id: str | None = None


class _ContextVerdicts(ReviewModel):
    assessments: list[_ContextVerdict] = Field(min_length=1, max_length=MAX_FINDINGS)


def _check_context_verdicts(
    ctx: RunContext[ContextRoleDeps], output: _ContextVerdicts
) -> _ContextVerdicts:
    evidence = ctx.deps.evidence
    refs = {item.ref for item in output.assessments}
    if len(refs) != len(output.assessments) or refs != evidence.finding_refs.keys():
        raise ModelRetry("invalid_finding_refs")
    excerpt_ids = {ref.finding_ref: key for key, ref in evidence.excerpt_refs.items()}
    for item in output.assessments:
        if item.excerpt_id != excerpt_ids.get(evidence.finding_refs[item.ref]):
            raise ModelRetry("invalid_excerpt_ref")
        if ctx.deps.quotes_source(item.rationale):
            raise ModelRetry("invalid_evidence_rationale")
    return output


def _assessment(item: PreparedFinding, verdict: _ContextVerdict) -> AssessedFinding:
    excerpt_ref = item.excerpt.ref if item.excerpt is not None else None
    kind: Literal["source_excerpt", "package_metadata", "image_metadata"]
    if excerpt_ref is not None:
        kind = "source_excerpt"
    elif isinstance(item.finding.location, PackageLocation):
        kind = "package_metadata"
    else:
        kind = "image_metadata"
    return AssessedFinding(
        finding_ref=item.finding.ref,
        verdict=verdict.verdict,
        rationale=verdict.rationale,
        evidence_kind=kind,
        excerpt_ref=excerpt_ref,
    )


class PydanticAIContextEvidenceVerifier:
    def __init__(
        self, model: Model, settings: RoleModelSettings, *, telemetry: ReviewTelemetry | None = None
    ) -> None:
        if settings.prompt_version != 3:
            raise ValueError("unsupported_role_prompt_version")
        self._settings = settings
        self._telemetry = telemetry if telemetry is not None else NoOpReviewTelemetry()
        self._agent: Agent[ContextRoleDeps, _ContextVerdicts] = Agent(
            model,
            instructions=role_instructions(_ROLE, settings.prompt_version),
            model_settings=ModelSettings(max_tokens=settings.max_output_tokens),
            output_type=ToolOutput(_ContextVerdicts, name="submit_evidence_verdict"),
            retries={"output": 1, "tools": 0},
            end_strategy="early",
            tools=(),
            capabilities=[
                ContextRoleTracingCapability(_ROLE, settings, self._telemetry),
                ReviewRequestBudgetCapability(),
            ],
        )
        self._agent.instrument = False
        self._agent.output_validator(_check_context_verdicts)

    async def verify(
        self, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> tuple[tuple[AssessedFinding, ...], RoleProvenance]:
        budget.check_deadline()
        if not findings or len({item.finding.ref for item in findings}) != len(findings):
            raise PermanentRoleError()
        evidence = evidence_input_if_fits(
            findings, max_output_tokens=self._settings.max_output_tokens
        )
        if evidence is None:
            raise PermanentRoleError("review_role_input_too_large")
        result, provenance = await run_role(
            self._agent,
            evidence.message,
            ContextRoleDeps.from_findings(evidence, findings, budget=budget),
            self._settings,
            _ROLE,
            limits=CONTEXT_ROLE_LIMITS,
            telemetry=self._telemetry,
        )
        verdicts = {item.ref: item for item in result.assessments}
        assessments = tuple(
            _assessment(item, verdicts[local_ref])
            for item, local_ref in zip(findings, evidence.finding_refs, strict=True)
        )
        budget.check_deadline()
        return assessments, provenance
