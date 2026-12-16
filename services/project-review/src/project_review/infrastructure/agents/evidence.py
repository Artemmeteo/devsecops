from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from pydantic import Field, JsonValue
from pydantic_ai import Agent, ModelRetry, RunContext, Tool, ToolOutput
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import UsageLimits

from project_review.application.batching import evidence_input_if_fits
from project_review.application.budget import ReviewBudget
from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.application.excerpts import EXCERPT_REASON, PUBLIC_RATIONALE, ReasonCode
from project_review.application.ports import GroupExcerptAccess
from project_review.application.ports.telemetry import NoOpReviewTelemetry, ReviewTelemetry
from project_review.models import (
    AssessedFinding,
    EvidenceVerdict,
    ExcerptRef,
    PackageLocation,
    ReviewGroup,
    ReviewModel,
    RoleProvenance,
)

from .prompts import role_instructions
from .request_budget import CONTEXT_ROLE_LIMITS, ReviewRequestBudgetCapability
from .role_support import (
    MAX_FINDINGS,
    ContextRoleDeps,
    LocalRef,
    LocalRefs,
    Rationale,
    ScopedFinding,
    metadata_message,
    project_findings,
    run_role,
    validate_citations,
)
from .settings import RoleModelSettings
from .tracing import ContextRoleTracingCapability, ReviewTracingCapability

_ROLE = "evidence_verifier"
_LIMITS = UsageLimits(
    request_limit=6,
    tool_calls_limit=4,
    input_tokens_limit=32_000,
    output_tokens_limit=16_384,
)


class _Verdict(ReviewModel):
    verdict: Literal["supported", "unsupported", "insufficient_evidence"]
    rationale: Rationale
    finding_refs: LocalRefs


class _ExcerptVerdict(ReviewModel):
    verdict: Literal["supported", "unsupported", "insufficient_evidence"]
    rationale_code: ReasonCode
    finding_refs: LocalRefs
    excerpt_refs: list[Literal["e1", "e2"]]


@dataclass
class _EvidenceDeps:
    findings: dict[str, ScopedFinding]
    access: GroupExcerptAccess | None
    issued: dict[str, ExcerptRef] = field(default_factory=dict)


def _get_finding(ctx: RunContext[_EvidenceDeps], ref: LocalRef) -> dict[str, JsonValue]:
    """Get the allowlisted metadata for one local finding reference."""
    finding = ctx.deps.findings.get(ref)
    if finding is None:
        raise ModelRetry("unknown_local_ref")
    return finding.metadata


async def _read_excerpt(
    ctx: RunContext[_EvidenceDeps], ref: str, start_line: int, end_line: int
) -> dict[str, str]:
    """Read the inclusive line range of one local file finding."""
    deps = ctx.deps
    if deps.access is not None:
        excerpt = await deps.access.read_excerpt(ref, start_line, end_line)
        if excerpt is not None:
            key = f"e{len(deps.issued) + 1}"
            deps.issued[key] = excerpt.ref
            return {"ref": key, "text": excerpt.text}
    return {"status": "excerpt_unavailable"}


def _check_verdict(ctx: RunContext[_EvidenceDeps], output: _Verdict) -> _Verdict:
    validate_citations(output.finding_refs, ctx.deps.findings)
    return output


def _check_excerpts(ctx: RunContext[_EvidenceDeps], output: _ExcerptVerdict) -> _ExcerptVerdict:
    validate_citations(output.finding_refs, ctx.deps.findings)
    cited = {ctx.deps.findings[key].ref for key in output.finding_refs}
    if EXCERPT_REASON[output.verdict] != output.rationale_code:
        raise ModelRetry("invalid_rationale_code")
    refs = [ctx.deps.issued.get(key) for key in output.excerpt_refs]
    if len(set(refs)) != len(refs) or any(
        ref is None or ref.finding_ref not in cited for ref in refs
    ):
        raise ModelRetry("invalid_excerpt_refs")
    return output


def _agent[Output: ReviewModel](
    model: Model,
    settings: RoleModelSettings,
    output: type[Output],
    telemetry: ReviewTelemetry,
    *,
    extra_tools: Sequence[Tool[_EvidenceDeps]] = (),
) -> Agent[_EvidenceDeps, Output]:
    tools = (Tool(_get_finding, name="get_finding", sequential=True), *extra_tools)
    agent: Agent[_EvidenceDeps, Output] = Agent(
        model,
        instructions=role_instructions(_ROLE, settings.prompt_version),
        model_settings=ModelSettings(max_tokens=settings.max_output_tokens),
        output_type=ToolOutput(output, name="submit_evidence_verdict"),
        retries={"output": 1, "tools": 0},
        end_strategy="early",
        tools=tools,
        capabilities=[ReviewTracingCapability(_ROLE, settings, telemetry, tools=tools)],
    )
    agent.instrument = False
    return agent


class PydanticAIEvidenceVerifier:
    def __init__(
        self,
        model: Model,
        settings: RoleModelSettings,
        *,
        excerpt_model: Model | None = None,
        telemetry: ReviewTelemetry | None = None,
    ) -> None:
        if settings.prompt_version not in (1, 2):
            raise ValueError("unsupported_role_prompt_version")
        self._telemetry = telemetry if telemetry is not None else NoOpReviewTelemetry()
        self._settings = settings.model_copy(update={"prompt_version": 1})
        self._agent = _agent(model, self._settings, _Verdict, self._telemetry)
        self._agent.output_validator(_check_verdict)
        self._excerpt_settings = settings.model_copy(update={"prompt_version": 2})
        self._excerpt_agent = None
        if excerpt_model is not None:
            excerpt_agent = _agent(
                excerpt_model,
                self._excerpt_settings,
                _ExcerptVerdict,
                self._telemetry,
                extra_tools=(Tool(_read_excerpt, name="read_excerpt", sequential=True),),
            )
            excerpt_agent.output_validator(_check_excerpts)
            self._excerpt_agent = excerpt_agent

    async def verify(
        self, group: ReviewGroup, excerpts: GroupExcerptAccess | None
    ) -> tuple[EvidenceVerdict, RoleProvenance]:
        findings, _ = project_findings(
            group.findings, lambda scoped: {"findings": [item.metadata for item in scoped.values()]}
        )
        message = metadata_message(
            {
                "findings": [
                    {"ref": ref}
                    | {
                        key: finding.metadata[key]
                        for key in ("rule_id", "severity", "status")
                        if key in finding.metadata
                    }
                    for ref, finding in findings.items()
                ]
            }
        )
        deps = _EvidenceDeps(findings, excerpts)
        if excerpts is None:
            result, provenance = await run_role(
                self._agent,
                message,
                deps,
                self._settings,
                _ROLE,
                limits=_LIMITS,
                telemetry=self._telemetry,
            )
            rationale = result.rationale
            refs = ()
        else:
            if self._excerpt_agent is None:
                raise PermanentRoleError()
            approved, provenance = await run_role(
                self._excerpt_agent,
                message,
                deps,
                self._excerpt_settings,
                _ROLE,
                limits=_LIMITS,
                telemetry=self._telemetry,
            )
            rationale = PUBLIC_RATIONALE[approved.rationale_code]
            refs = tuple(deps.issued[key] for key in approved.excerpt_refs)
            result = approved
        return EvidenceVerdict(
            group_id=group.group_id,
            verdict=result.verdict,
            rationale=rationale,
            finding_refs=tuple(findings[ref].ref for ref in result.finding_refs),
            excerpt_refs=refs,
        ), provenance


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
        self._settings = settings = settings.for_context_role()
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
                ContextRoleTracingCapability(_ROLE, settings, self._telemetry, tools=()),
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
