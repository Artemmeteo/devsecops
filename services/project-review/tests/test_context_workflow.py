import asyncio
from contextlib import nullcontext
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from pydantic import ValidationError

from project_review import models as m
from project_review.application.budget import (
    InMemoryReviewBudgetLedger,
    ReviewBudget,
    ReviewBudgetLimits,
)
from project_review.application.context import PreparedFinding, ReviewContextPreparer
from project_review.application.context_workflow import ContextReviewWorkflow
from project_review.application.errors import (
    EvidenceIntegrityError,
    PermanentRoleError,
    ReviewWorkflowError,
    TransientRoleError,
)
from project_review.application.grouping import group_findings
from project_review.application.ports import ContextEvidenceVerifier, ContextRecommendationWriter
from project_review.application.ports.telemetry import (
    NoOpReviewTelemetry,
    TelemetryScope,
    WorkflowObservation,
)
from project_review.application.role_inputs import SupportedFinding

VERIFIER = m.RoleProvenance(
    role="evidence_verifier", provider="openrouter", requested_model_id="demo", prompt_version=3
)
WRITER = m.RoleProvenance(
    role="recommendation_writer", provider="openrouter", requested_model_id="demo", prompt_version=2
)
SCAN = m.ScanRef(
    project_id="demo",
    run_id=UUID(int=8),
    snapshot_id="a" * 64,
    profile_id="demo",
    profile_version=1,
)
REVIEW_ID = UUID(int=1)
SOURCE = "synthetic input line for context"
DESCRIPTION = "synthetic description"
FILE = m.FileLocation(path="main.py", start_line=2)
PACKAGE = m.PackageLocation(name="demo", version="1", purl="pkg:pypi/demo@1")
type Location = m.FileLocation | m.PackageLocation | m.ImageLocation


def review(*locations: Location) -> m.ReviewInputV2:
    executions = []
    for index, location in enumerate(locations, start=1):
        ref = m.FindingRef(
            execution_id=UUID(int=index),
            result_id=UUID(int=100 + index),
            finding_id=UUID(int=index),
        )
        package = isinstance(location, m.PackageLocation)
        finding = m.ReviewFinding(
            ref=ref,
            rule_id="CVE-2025-1234" if package else "rule",
            severity="critical" if package else "medium",
            location=location,
            context=m.FindingContext(origin="scanner_rule", description=DESCRIPTION),
        )
        executions.append(
            m.ReviewExecution(
                execution_id=ref.execution_id,
                result_id=ref.result_id,
                attempt_id=UUID(int=200 + index),
                analyzer_key="fixture",
                target_id=f"{index:064x}",
                target=m.SourceTreeTarget(),
                outcome="completed",
                coverage=m.Coverage(
                    unit="component" if package else "file",
                    expected=1,
                    checked=1,
                    skipped=0,
                    failed=0,
                ),
                findings=(finding,),
            )
        )
    return m.ReviewInputV2(
        review_id=REVIEW_ID,
        report=m.ReviewReport(scan=SCAN, outcome="completed", executions=tuple(executions)),
    )


class Telemetry(NoOpReviewTelemetry):
    def __init__(self) -> None:
        self.modes: list[tuple[m.DataMode | None, int]] = []
        self.observations: list[WorkflowObservation] = []

    def workflow(
        self, *, data_mode: m.DataMode | None, workflow_version: m.Version
    ) -> TelemetryScope[WorkflowObservation]:
        self.modes.append((data_mode, workflow_version))
        return nullcontext(self.observations.append)


def assessed(item: PreparedFinding) -> m.AssessedFinding:
    if item.excerpt is not None:
        return m.AssessedFinding(
            finding_ref=item.finding.ref,
            verdict="supported",
            rationale="Confirmed",
            evidence_kind="source_excerpt",
            excerpt_ref=item.excerpt.ref,
        )
    return m.AssessedFinding(
        finding_ref=item.finding.ref,
        verdict="supported",
        rationale="Confirmed",
        evidence_kind="package_metadata"
        if isinstance(item.finding.location, m.PackageLocation)
        else "image_metadata",
    )


def action(group_id: str, items: tuple[m.AssessedFinding, ...]) -> m.Recommendation:
    return m.Recommendation(
        group_id=group_id,
        action="Update",
        priority="high",
        rationale="Confirmed",
        finding_refs=tuple(item.finding_ref for item in items),
        excerpt_refs=tuple(item.excerpt_ref for item in items if item.excerpt_ref is not None),
    )


class Fakes:
    def __init__(self) -> None:
        self.reads: list[m.FindingRef] = []
        self.verifications: list[tuple[PreparedFinding, ...]] = []
        self.writes: list[tuple[SupportedFinding, ...]] = []
        self.coverage: list[m.ReviewCoverageSummary] = []
        self.telemetry = Telemetry()
        self.verdicts: dict[int, str] = {}

    async def read_context(
        self, scan: m.ScanRef, finding_ref: m.FindingRef, location: m.FileLocation
    ) -> m.SourceExcerpt | m.SourceContextUnavailableReason:
        assert scan == SCAN
        self.reads.append(finding_ref)
        if location.start_line is None:
            return "source_coordinates_missing"
        return m.SourceExcerpt(
            ref=m.ExcerptRef(finding_ref=finding_ref, path=location.path, start_line=2, end_line=2),
            text=SOURCE,
        )

    async def verify(
        self, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> tuple[tuple[m.AssessedFinding, ...], m.RoleProvenance]:
        self.verifications.append(findings)
        await budget.reserve(10)
        return tuple(
            assessed(item).model_copy(
                update={"verdict": self.verdicts.get(item.finding.ref.finding_id.int, "supported")}
            )
            for item in findings
        ), VERIFIER

    async def recommend(
        self,
        group_id: str,
        supported: tuple[SupportedFinding, ...],
        coverage: m.ReviewCoverageSummary,
        *,
        budget: ReviewBudget,
    ) -> tuple[tuple[m.Recommendation, ...], m.RoleProvenance]:
        self.writes.append(supported)
        await budget.reserve(10)
        self.coverage.append(coverage)
        return (action(group_id, tuple(item for _, item in supported)),), WRITER

    def workflow(
        self, *, max_groups: int = 20, verifier_tokens: int = 4096, writer_tokens: int = 4096
    ) -> ContextReviewWorkflow:
        return ContextReviewWorkflow(
            ReviewContextPreparer(self),
            self,
            self,
            max_groups,
            verifier_max_output_tokens=verifier_tokens,
            writer_max_output_tokens=writer_tokens,
            telemetry=self.telemetry,
        )


def limited(limits: ReviewBudgetLimits) -> ReviewBudget:
    return ReviewBudget(InMemoryReviewBudgetLedger(REVIEW_ID, limits), limits)


def assert_order(review_input: m.ReviewInputV2, result: m.ReviewResultV2) -> None:
    assert [
        (batch.group_id, item.finding_ref) for batch in result.batches for item in batch.assessments
    ] == [
        (group.group_id, item.ref)
        for group in group_findings(review_input.report)
        if group.group_id not in result.over_budget_groups
        for item in group.findings
    ]


@pytest.mark.parametrize(
    "extra",
    [
        {"data_mode": None},
        {"workflow_version": 1},
        {"workflow_version": 2.0},
        {"workflow_version": "2"},
    ],
)
def test_review_input_is_strictly_v2_without_mode(extra: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        m.ReviewInputV2.model_validate(review().model_dump() | extra)


async def test_empty_and_deferred_groups_require_no_reads_or_calls(budget: ReviewBudget) -> None:
    fakes = Fakes()
    workflow = fakes.workflow(max_groups=0)
    empty = await workflow.run(review(), budget=budget)
    assert empty.outcome == "completed" and empty.batches == empty.over_budget_groups == ()
    deferred = await workflow.run(review(FILE), budget=budget)
    assert deferred.outcome == "partial" and len(deferred.over_budget_groups) == 1
    assert deferred.batches == deferred.role_provenance == ()
    assert not (fakes.reads or fakes.verifications or fakes.writes)


async def test_only_selected_groups_are_prepared_in_priority_order(budget: ReviewBudget) -> None:
    fakes = Fakes()
    request = review(*([FILE] * 22))
    groups = group_findings(request.report)
    result = await fakes.workflow().run(request, budget=budget)
    assert result.outcome == "partial"
    assert result.over_budget_groups == tuple(group.group_id for group in groups[20:])
    assert fakes.reads == [group.findings[0].ref for group in groups[:20]]
    assert len(fakes.verifications) == len(fakes.writes) == len(result.batches) == 20
    assert {batch.batch_index for batch in result.batches} == {1}
    assert_order(request, result)
    assert fakes.telemetry.modes == [(None, 2)]
    (observation,) = fakes.telemetry.observations
    assert (observation.outcome, observation.processed_groups, observation.deferred_groups) == (
        "partial",
        20,
        2,
    )
    assert observation.duration_seconds >= 0
    for private in (SOURCE, DESCRIPTION):
        assert private not in observation.model_dump_json()
        assert private not in result.model_dump_json()


async def test_full_review_keeps_batch_order_and_reuses_supported_inputs(
    budget: ReviewBudget,
) -> None:
    request = review(PACKAGE, PACKAGE, PACKAGE, PACKAGE, PACKAGE, FILE, m.ImageLocation())
    fakes = Fakes()
    fakes.verdicts = {2: "unsupported", 3: "insufficient_evidence"}
    result = await fakes.workflow(verifier_tokens=512).run(request, budget=budget)
    assert_order(request, result)
    assert result.outcome == "completed"
    assert result.scan == SCAN and result.review_id == REVIEW_ID
    assert [batch.batch_index for batch in result.batches] == [1, 2, 3, 1, 1]
    assert [len(batch) for batch in fakes.verifications] == [2, 2, 1, 1, 1]
    assert result.coverage_summary == m.ReviewCoverageSummary.from_report(request.report)
    assert fakes.coverage == [result.coverage_summary] * 5
    assert result.role_provenance == (VERIFIER, WRITER) and not result.recommendation_gaps
    inputs = {item.finding.ref: item for batch in fakes.verifications for item in batch}
    for pairs in fakes.writes:
        for item, assessment in pairs:
            assert item is inputs[assessment.finding_ref]
            assert assessment.verdict == "supported"
    assert [
        item.finding_ref.finding_id.int
        for batch in result.batches[:3]
        for item in batch.assessments
        if isinstance(item, m.AssessedFinding) and item.verdict == "supported"
    ] == [1, 4, 5]
    assert m.ReviewResultV2.model_validate_json(result.model_dump_json()) == result


async def test_known_local_reasons_survive_without_model_calls(budget: ReviewBudget) -> None:
    fakes = Fakes()
    request = review(m.FileLocation(path="missing"), FILE)
    result = await fakes.workflow(verifier_tokens=319).run(request, budget=budget)
    assert_order(request, result)
    assert result.outcome == "partial"
    assert {
        item.reason
        for batch in result.batches
        for item in batch.assessments
        if not isinstance(item, m.AssessedFinding)
    } == {"source_coordinates_missing", "review_role_input_too_large"}
    assert not (fakes.verifications or fakes.writes or result.role_provenance)


async def test_oversize_items_do_not_stop_later_calls(budget: ReviewBudget) -> None:
    huge = PACKAGE.model_copy(update={"name": "я" * 9000})
    writer_only = PACKAGE.model_copy(update={"name": "x" * 16000})
    request = review(PACKAGE, huge, writer_only, PACKAGE)
    fakes = Fakes()
    result = await fakes.workflow().run(request, budget=budget)
    assert_order(request, result)
    assert result.outcome == "partial"
    assert [item.finding.ref.finding_id.int for batch in fakes.verifications for item in batch] == [
        1,
        3,
        4,
    ]
    assert [item.finding.ref.finding_id.int for batch in fakes.writes for item, _ in batch] == [
        1,
        4,
    ]
    assert result.batches[1].assessments[0] == m.UnprocessedFinding(
        finding_ref=request.report.executions[1].findings[0].ref,
        reason="review_role_input_too_large",
    )
    assert result.recommendation_gaps == (
        m.UnprocessedRecommendation(
            finding_ref=request.report.executions[2].findings[0].ref,
            reason="review_role_input_too_large",
        ),
    )


@pytest.mark.parametrize(("requests", "expected_writes"), [(1, 0), (2, 1)])
async def test_writer_stops_without_losing_assessments_or_prior_actions(
    requests: int, expected_writes: int
) -> None:
    fakes = Fakes()
    request = review(*([PACKAGE] * 6), FILE)
    budget = limited(ReviewBudgetLimits(max_requests=requests))
    result = await fakes.workflow(verifier_tokens=896, writer_tokens=448).run(
        request, budget=budget
    )
    assert_order(request, result)
    assert result.outcome == "partial"
    assert [batch.batch_index for batch in result.batches] == [1, 2, 1]
    first, later, terminal = result.batches
    assert len(first.assessments) == 4
    assert all(
        isinstance(item, m.AssessedFinding) and item.verdict == "supported"
        for item in first.assessments
    )
    assert len(result.recommendations) == expected_writes
    if expected_writes:
        assert result.recommendations[0].finding_refs == (first.assessments[0].finding_ref,)
        assert result.role_provenance == (VERIFIER, WRITER)
    else:
        assert result.role_provenance == (VERIFIER,)
    assert result.recommendation_gaps == tuple(
        m.UnprocessedRecommendation(
            finding_ref=item.finding_ref, reason="review_request_budget_exhausted"
        )
        for item in first.assessments[expected_writes:]
    )
    for item in (*later.assessments, *terminal.assessments):
        assert isinstance(item, m.UnprocessedFinding)
        assert item.reason == "review_request_budget_exhausted"
    assert not fakes.reads and len(fakes.verifications) == 1
    assert len(fakes.writes) == expected_writes + 1
    assert fakes.telemetry.observations[0].error_code == "review_request_budget_exhausted"


async def test_verifier_exhaustion_preserves_known_plans_and_local_reasons() -> None:
    fakes = Fakes()
    huge = PACKAGE.model_copy(update={"name": "x" * 17000})
    request = review(PACKAGE, PACKAGE, huge, PACKAGE, PACKAGE, PACKAGE, FILE)
    result = await fakes.workflow(verifier_tokens=320).run(
        request, budget=limited(ReviewBudgetLimits(max_tokens=20))
    )
    assert_order(request, result)
    assert result.outcome == "partial"
    assert [batch.batch_index for batch in result.batches] == [1, 2, 3, 4, 5, 1]
    assert len(result.recommendations) == 1 and not result.recommendation_gaps
    assert result.role_provenance == (VERIFIER, WRITER)
    assert len(fakes.verifications) == 2 and len(fakes.writes) == 1 and not fakes.reads
    for batch in result.batches[1:]:
        for item in batch.assessments:
            assert isinstance(item, m.UnprocessedFinding)
            assert item.reason == (
                "review_role_input_too_large"
                if item.finding_ref.finding_id.int == 3
                else "review_token_budget_exhausted"
            )


async def test_deadline_before_next_group_keeps_first_and_skips_remaining_reads() -> None:
    fakes = Fakes()
    request = review(FILE, FILE, FILE)
    limits = ReviewBudgetLimits()

    def clock() -> float:
        return limits.deadline_seconds if fakes.coverage else 0

    budget = ReviewBudget(InMemoryReviewBudgetLedger(REVIEW_ID, limits), limits, clock=clock)
    result = await fakes.workflow().run(request, budget=budget)
    assert_order(request, result)
    assert result.outcome == "partial" and len(result.recommendations) == 1
    assert len(fakes.reads) == len(fakes.verifications) == len(fakes.writes) == 1
    for batch in result.batches[1:]:
        (item,) = batch.assessments
        assert isinstance(item, m.UnprocessedFinding) and item.reason == "review_deadline_exhausted"
    (observation,) = fakes.telemetry.observations
    assert (observation.processed_groups, observation.deferred_groups) == (1, 2)


async def test_deadline_between_roles_keeps_verdict_without_starting_writer() -> None:
    fakes = Fakes()
    request = review(PACKAGE, FILE)
    limits = ReviewBudgetLimits()
    verifier = AsyncMock(spec=ContextEvidenceVerifier)
    verdict = assessed(PreparedFinding(request.report.executions[0].findings[0], None))
    verifier.verify.return_value = ((verdict,), VERIFIER)

    def clock() -> float:
        return limits.deadline_seconds if verifier.verify.await_count else 0

    budget = ReviewBudget(InMemoryReviewBudgetLedger(REVIEW_ID, limits), limits, clock=clock)
    workflow = ContextReviewWorkflow(ReviewContextPreparer(fakes), verifier, fakes, 20)
    result = await workflow.run(request, budget=budget)
    assert result.batches[0].assessments == (verdict,)
    assert result.role_provenance == (VERIFIER,)
    assert result.recommendation_gaps == (
        m.UnprocessedRecommendation(
            finding_ref=verdict.finding_ref, reason="review_deadline_exhausted"
        ),
    )
    assert not (fakes.writes or fakes.reads)


async def test_expired_before_preparation_creates_one_terminal_batch_per_group() -> None:
    fakes = Fakes()
    request = review(*([PACKAGE] * 6), FILE)
    limits = ReviewBudgetLimits()
    budget = ReviewBudget(
        InMemoryReviewBudgetLedger(REVIEW_ID, limits), limits, remaining_seconds=0
    )
    result = await fakes.workflow(verifier_tokens=320).run(request, budget=budget)
    assert_order(request, result)
    assert result.outcome == "partial"
    assert [(batch.batch_index, len(batch.assessments)) for batch in result.batches] == [
        (1, 6),
        (1, 1),
    ]
    assert all(
        isinstance(item, m.UnprocessedFinding) and item.reason == "review_deadline_exhausted"
        for batch in result.batches
        for item in batch.assessments
    )
    assert not (fakes.reads or fakes.verifications or fakes.writes)


class WaitingReader:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.cancelled = asyncio.Event()

    async def read_context(
        self, scan: m.ScanRef, finding_ref: m.FindingRef, location: m.FileLocation
    ) -> m.SourceExcerpt:
        self.started.set()
        try:
            await asyncio.Event().wait()
        finally:
            self.cancelled.set()
        raise AssertionError


async def test_preparation_timeout_cancels_the_wait_and_returns_partial() -> None:
    reader = WaitingReader()
    roles = Fakes()
    workflow = ContextReviewWorkflow(ReviewContextPreparer(reader), roles, roles, 20)
    result = await workflow.run(
        review(FILE), budget=limited(ReviewBudgetLimits(deadline_seconds=0.02))
    )
    assert result.outcome == "partial" and reader.cancelled.is_set()
    (item,) = result.batches[0].assessments
    assert isinstance(item, m.UnprocessedFinding) and item.reason == "review_deadline_exhausted"
    assert not (roles.verifications or roles.writes)


async def test_shutdown_cancels_instead_of_finishing_partial(budget: ReviewBudget) -> None:
    reader = WaitingReader()
    roles = Fakes()
    workflow = ContextReviewWorkflow(
        ReviewContextPreparer(reader), roles, roles, 20, telemetry=roles.telemetry
    )
    task = asyncio.create_task(workflow.run(review(FILE), budget=budget))
    await reader.started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert reader.cancelled.is_set()
    assert roles.telemetry.observations[0].outcome == "cancelled"


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(),
        TransientRoleError(),
        PermanentRoleError(),
        EvidenceIntegrityError(),
        RuntimeError("lease_lost"),
    ],
)
async def test_inner_failures_are_not_budget_signals(
    error: Exception, budget: ReviewBudget
) -> None:
    roles = Fakes()
    verifier = AsyncMock(spec=ContextEvidenceVerifier)
    verifier.verify.side_effect = error
    workflow = ContextReviewWorkflow(
        ReviewContextPreparer(roles), verifier, roles, 20, telemetry=roles.telemetry
    )
    with pytest.raises(type(error)) as raised:
        await workflow.run(review(FILE, FILE), budget=budget)
    assert raised.value is error
    assert len(roles.reads) == 1 and not roles.writes
    assert roles.telemetry.observations[0].outcome == "failed"


@pytest.mark.parametrize(
    "invalid", ["missing", "duplicate", "reordered", "wrong_kind", "invalid_verdict"]
)
async def test_verifier_must_return_one_valid_assessment_per_input_in_order(
    invalid: str, budget: ReviewBudget
) -> None:
    request = review(PACKAGE, PACKAGE)
    first, second = (
        assessed(PreparedFinding(row.findings[0], None)) for row in request.report.executions
    )
    outputs = {
        "missing": (first,),
        "duplicate": (first, first),
        "reordered": (second, first),
        "wrong_kind": (first.model_copy(update={"evidence_kind": "image_metadata"}), second),
        "invalid_verdict": (first.model_copy(update={"verdict": "unknown"}), second),
    }
    verifier = AsyncMock(spec=ContextEvidenceVerifier)
    verifier.verify.return_value = (outputs[invalid], VERIFIER)
    fakes = Fakes()
    workflow = ContextReviewWorkflow(ReviewContextPreparer(fakes), verifier, fakes, 20)
    with pytest.raises(ReviewWorkflowError, match="invalid_evidence_verdict"):
        await workflow.run(request, budget=budget)
    assert not fakes.writes


async def test_verifier_cannot_substitute_an_excerpt(budget: ReviewBudget) -> None:
    request = review(FILE)
    ref = request.report.executions[0].findings[0].ref
    foreign = m.ExcerptRef(finding_ref=ref, path=FILE.path, start_line=1, end_line=3)
    verifier = AsyncMock(spec=ContextEvidenceVerifier)
    verifier.verify.return_value = (
        (
            m.AssessedFinding(
                finding_ref=ref,
                verdict="unsupported",
                evidence_kind="source_excerpt",
                excerpt_ref=foreign,
                rationale="No evidence",
            ),
        ),
        VERIFIER,
    )
    fakes = Fakes()
    workflow = ContextReviewWorkflow(ReviewContextPreparer(fakes), verifier, fakes, 20)
    with pytest.raises(ReviewWorkflowError, match="invalid_evidence_verdict"):
        await workflow.run(request, budget=budget)


@pytest.mark.parametrize(
    "invalid",
    [
        "empty",
        "wrong_group",
        "foreign",
        "duplicate",
        "missing_excerpt",
        "wrong_excerpt",
        "duplicate_excerpt",
    ],
)
async def test_writer_citations_are_checked_before_the_next_group(
    invalid: str, budget: ReviewBudget
) -> None:
    request = review(FILE, FILE)
    first, second = group_findings(request.report)
    ref = first.findings[0].ref
    excerpt = m.ExcerptRef(finding_ref=ref, path=FILE.path, start_line=2, end_line=2)
    valid = m.Recommendation(
        group_id=first.group_id,
        action="Update",
        priority="medium",
        rationale="Confirmed",
        finding_refs=(ref,),
        excerpt_refs=(excerpt,),
    )
    outputs = {
        "empty": (),
        "wrong_group": (valid.model_copy(update={"group_id": second.group_id}),),
        "foreign": (valid.model_copy(update={"finding_refs": (second.findings[0].ref,)}),),
        "duplicate": (valid, valid),
        "missing_excerpt": (valid.model_copy(update={"excerpt_refs": ()}),),
        "wrong_excerpt": (
            valid.model_copy(
                update={"excerpt_refs": (excerpt.model_copy(update={"path": "foreign"}),)}
            ),
        ),
        "duplicate_excerpt": (valid.model_copy(update={"excerpt_refs": (excerpt, excerpt)}),),
    }
    writer = AsyncMock(spec=ContextRecommendationWriter)
    writer.recommend.return_value = (outputs[invalid], WRITER)
    fakes = Fakes()
    workflow = ContextReviewWorkflow(ReviewContextPreparer(fakes), fakes, writer, 20)
    with pytest.raises(ReviewWorkflowError, match="invalid_recommendation"):
        await workflow.run(request, budget=budget)
    assert fakes.reads == [ref]


@pytest.mark.parametrize(
    "invalid", [WRITER, VERIFIER.model_copy(update={"requested_model_id": "other"})]
)
async def test_wrong_role_or_changed_provenance_fails_before_writer(
    invalid: m.RoleProvenance, budget: ReviewBudget
) -> None:
    request = review(PACKAGE, PACKAGE)
    first, second = (
        assessed(PreparedFinding(row.findings[0], None)) for row in request.report.executions
    )
    verifier = AsyncMock(spec=ContextEvidenceVerifier)
    verifier.verify.side_effect = [((first,), VERIFIER), ((second,), invalid)]
    fakes = Fakes()
    workflow = ContextReviewWorkflow(
        ReviewContextPreparer(fakes), verifier, fakes, 20, verifier_max_output_tokens=320
    )
    with pytest.raises(ReviewWorkflowError, match="invalid_role_provenance"):
        await workflow.run(request, budget=budget)
    assert len(fakes.writes) == 1
