from asyncio import CancelledError
from dataclasses import dataclass, field
from time import monotonic

from pydantic import TypeAdapter, ValidationError

from project_review.application.batching import (
    CONTEXT_DEFAULT_OUTPUT_TOKENS,
    EvidenceBatchPlan,
    plan_evidence_batches,
    plan_recommendation_batches,
)
from project_review.application.budget import ReviewBudget, ReviewBudgetExhausted
from project_review.application.context import PreparedFinding, ReviewContextPreparer
from project_review.application.errors import (
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.application.grouping import group_findings, select_groups
from project_review.application.ports import ContextEvidenceVerifier, ContextRecommendationWriter
from project_review.application.ports.telemetry import (
    NoOpReviewTelemetry,
    ReviewTelemetry,
    WorkflowObservation,
    WorkflowObservationErrorCode,
    WorkflowOutcome,
    observe,
)
from project_review.application.role_inputs import SupportedFinding
from project_review.models import (
    AssessedFinding,
    ExcerptRef,
    Recommendation,
    ReviewBatchResult,
    ReviewCoverageSummary,
    ReviewFindingAssessment,
    ReviewGroup,
    ReviewInputV2,
    ReviewNotProcessedReason,
    ReviewResultV2,
    Role,
    RoleProvenance,
    UnprocessedFinding,
    UnprocessedRecommendation,
)

_VERIFIER_RESPONSE = TypeAdapter(tuple[tuple[AssessedFinding, ...], RoleProvenance])
_WRITER_RESPONSE = TypeAdapter(tuple[tuple[Recommendation, ...], RoleProvenance])


def _verified(
    findings: tuple[PreparedFinding, ...], response: object
) -> tuple[tuple[AssessedFinding, ...], RoleProvenance]:
    try:
        assessments, provenance = _VERIFIER_RESPONSE.validate_python(response, strict=True)
    except ValidationError:
        raise ReviewWorkflowError("invalid_evidence_verdict") from None
    if len(assessments) != len(findings):
        raise ReviewWorkflowError("invalid_evidence_verdict")
    for item, assessment in zip(findings, assessments, strict=True):
        kind = item.finding.location.kind
        expected = "source_excerpt" if kind == "file" else f"{kind}_metadata"
        if (
            assessment.finding_ref != item.finding.ref
            or assessment.evidence_kind != expected
            or assessment.excerpt_ref != (item.excerpt.ref if item.excerpt else None)
        ):
            raise ReviewWorkflowError("invalid_evidence_verdict")
    return assessments, provenance


def _recommended(
    group_id: str, supported: tuple[SupportedFinding, ...], response: object
) -> tuple[tuple[Recommendation, ...], RoleProvenance]:
    try:
        recommendations, provenance = _WRITER_RESPONSE.validate_python(response, strict=True)
    except ValidationError:
        raise ReviewWorkflowError("invalid_recommendation") from None
    remaining = {assessment.finding_ref: assessment.excerpt_ref for _, assessment in supported}
    for action in recommendations:
        expected: set[ExcerptRef] = set()
        if action.group_id != group_id:
            raise ReviewWorkflowError("invalid_recommendation")
        for ref in action.finding_refs:
            if ref not in remaining:
                raise ReviewWorkflowError("invalid_recommendation")
            if (excerpt := remaining.pop(ref)) is not None:
                expected.add(excerpt)
        if len(action.excerpt_refs) != len(expected) or set(action.excerpt_refs) != expected:
            raise ReviewWorkflowError("invalid_recommendation")
    if remaining:
        raise ReviewWorkflowError("invalid_recommendation")
    return recommendations, provenance


class _RunProvenance:
    def __init__(self) -> None:
        self.entries: dict[RoleProvenance, None] = {}
        self.configurations: dict[Role, tuple[str, str, int]] = {}

    def record(self, role: Role, entry: RoleProvenance) -> None:
        if entry.role != role or (
            self.configurations.setdefault(role, entry.configuration) != entry.configuration
        ):
            raise ReviewWorkflowError("invalid_role_provenance")
        self.entries[entry] = None


@dataclass
class _Progress:
    provenance: _RunProvenance = field(default_factory=_RunProvenance)
    batches: list[ReviewBatchResult] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    gaps: list[UnprocessedRecommendation] = field(default_factory=list)
    stopped: ReviewNotProcessedReason | None = None
    processed: int = 0

    def finish(
        self, review: ReviewInputV2, coverage: ReviewCoverageSummary, over_budget: tuple[str, ...]
    ) -> ReviewResultV2:
        partial = bool(over_budget or self.gaps) or any(
            item.status != "assessed" for batch in self.batches for item in batch.assessments
        )
        return ReviewResultV2(
            schema_version=2,
            workflow_version=review.workflow_version,
            review_id=review.review_id,
            scan=review.report.scan,
            coverage_summary=coverage,
            batches=tuple(self.batches),
            recommendations=tuple(self.recommendations),
            recommendation_gaps=tuple(self.gaps),
            over_budget_groups=over_budget,
            role_provenance=tuple(self.provenance.entries),
            outcome="partial" if partial else "completed",
        )


class ContextReviewWorkflow:
    def __init__(
        self,
        preparer: ReviewContextPreparer,
        verifier: ContextEvidenceVerifier,
        writer: ContextRecommendationWriter,
        max_groups: int,
        *,
        verifier_max_output_tokens: int = CONTEXT_DEFAULT_OUTPUT_TOKENS,
        writer_max_output_tokens: int = CONTEXT_DEFAULT_OUTPUT_TOKENS,
        telemetry: ReviewTelemetry | None = None,
    ) -> None:
        if not 0 <= max_groups <= 20:
            raise ValueError("invalid_max_groups")
        self._preparer = preparer
        self._verifier = verifier
        self._writer = writer
        self._max_groups = max_groups
        self._verifier_tokens = verifier_max_output_tokens
        self._writer_tokens = writer_max_output_tokens
        self._telemetry = telemetry if telemetry is not None else NoOpReviewTelemetry()

    async def run(self, review: ReviewInputV2, *, budget: ReviewBudget) -> ReviewResultV2:
        with observe(
            lambda: self._telemetry.workflow(workflow_version=review.workflow_version)
        ) as record:
            started = monotonic()
            progress = _Progress()
            total = 0
            outcome: WorkflowOutcome = "failed"
            error_code: WorkflowObservationErrorCode | None = "unexpected_error"
            try:
                groups, over_budget = select_groups(group_findings(review.report), self._max_groups)
                total = len(groups) + len(over_budget)
                coverage = ReviewCoverageSummary.from_report(review.report)
                for group in groups:
                    await self._group(review, group, coverage, budget, progress)
                    if progress.stopped is None:
                        progress.processed += 1
                result = progress.finish(review, coverage, over_budget)
            except CancelledError:
                outcome, error_code = "cancelled", None
                raise
            except ReviewWorkflowError as exc:
                error_code = exc.code
                raise
            except TransientRoleError:
                error_code = "review_role_unavailable"
                raise
            except PermanentRoleError as exc:
                error_code = exc.code
                raise
            except TimeoutError:
                error_code = "review_timeout"
                raise
            else:
                outcome, error_code = result.outcome, progress.stopped
                return result
            finally:
                record(
                    lambda: WorkflowObservation(
                        duration_seconds=monotonic() - started,
                        outcome=outcome,
                        processed_groups=progress.processed,
                        deferred_groups=total - progress.processed,
                        error_code=error_code,
                    )
                )

    async def _group(
        self,
        review: ReviewInputV2,
        group: ReviewGroup,
        coverage: ReviewCoverageSummary,
        budget: ReviewBudget,
        progress: _Progress,
    ) -> None:
        if progress.stopped is None:
            try:
                async with budget.operation_timeout():
                    prepared = await self._preparer.prepare(review.report.scan, group)
            except ReviewBudgetExhausted as exc:
                progress.stopped = exc.code
            else:
                plans = plan_evidence_batches(
                    group, prepared, max_output_tokens=self._verifier_tokens
                )
                for plan in plans:
                    await self._batch(plan, coverage, budget, progress)
                return

        reason = progress.stopped
        progress.batches.append(
            ReviewBatchResult(
                group_id=group.group_id,
                batch_index=1,
                assessments=tuple(
                    UnprocessedFinding(finding_ref=finding.ref, reason=reason)
                    for finding in group.findings
                ),
            )
        )

    async def _batch(
        self,
        plan: EvidenceBatchPlan,
        coverage: ReviewCoverageSummary,
        budget: ReviewBudget,
        progress: _Progress,
    ) -> None:
        findings = plan.findings
        assessments: tuple[AssessedFinding, ...] = ()
        if findings and progress.stopped is None:
            try:
                async with budget.operation_timeout():
                    response = await self._verifier.verify(findings, budget=budget)
            except ReviewBudgetExhausted as exc:
                progress.stopped = exc.code
            else:
                assessments, provenance = _verified(findings, response)
                progress.provenance.record("evidence_verifier", provenance)

        verified = iter(assessments)
        ordered: list[ReviewFindingAssessment] = []
        for item in plan.items:
            if not isinstance(item, PreparedFinding):
                ordered.append(item)
            elif progress.stopped is not None:
                ordered.append(
                    UnprocessedFinding(finding_ref=item.finding.ref, reason=progress.stopped)
                )
            else:
                ordered.append(next(verified))
        progress.batches.append(
            ReviewBatchResult(
                group_id=plan.group_id,
                batch_index=plan.batch_index,
                assessments=tuple(ordered),
            )
        )
        if not assessments:
            return

        supported = tuple(
            (item, assessment)
            for item, assessment in zip(findings, assessments, strict=True)
            if assessment.verdict == "supported"
        )
        if supported:
            await self._write(plan.group_id, supported, coverage, budget, progress)

    async def _write(
        self,
        group_id: str,
        supported: tuple[SupportedFinding, ...],
        coverage: ReviewCoverageSummary,
        budget: ReviewBudget,
        progress: _Progress,
    ) -> None:
        requests = plan_recommendation_batches(
            group_id, supported, coverage, max_output_tokens=self._writer_tokens
        )
        gaps = {gap.finding_ref: gap for gap in requests.gaps}
        for index, pairs in enumerate(requests.batches):
            try:
                async with budget.operation_timeout():
                    output = await self._writer.recommend(group_id, pairs, coverage, budget=budget)
            except ReviewBudgetExhausted as exc:
                progress.stopped = exc.code
                for pending in requests.batches[index:]:
                    for _, assessment in pending:
                        ref = assessment.finding_ref
                        gaps[ref] = UnprocessedRecommendation(finding_ref=ref, reason=exc.code)
                break
            actions, provenance = _recommended(group_id, pairs, output)
            progress.provenance.record("recommendation_writer", provenance)
            progress.recommendations.extend(actions)
        progress.gaps.extend(
            gaps[item.finding_ref] for _, item in supported if item.finding_ref in gaps
        )
