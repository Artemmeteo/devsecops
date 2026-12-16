import asyncio
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import Literal
from unittest.mock import AsyncMock, Mock, call
from uuid import UUID

import pytest

from project_review import models as m
from project_review.application.errors import TransientRoleError
from project_review.application.grouping import group_findings
from project_review.application.ports import (
    EvidenceReader,
    EvidenceVerifier,
    GroupExcerptAccess,
    RecommendationWriter,
)
from project_review.application.ports.telemetry import (
    NoOpReviewTelemetry,
    RoleObservation,
    TelemetryProvider,
    TelemetryScope,
    WorkflowObservation,
)
from project_review.application.workflow import ReviewWorkflow, ReviewWorkflowError

VERIFIER = m.RoleProvenance(
    role="evidence_verifier", provider="openrouter", requested_model_id="model-a", prompt_version=1
)
WRITER = m.RoleProvenance(
    role="recommendation_writer",
    provider="education_gateway",
    requested_model_id="model-b",
    prompt_version=2,
)
LIMITATION = "inline_suppressions_unobservable"


type TelemetryStep = Literal["open", "enter", "record", "close"]


class RecordingTelemetry(NoOpReviewTelemetry):
    def __init__(self, fail_at: TelemetryStep | None = None) -> None:
        self.fail_at = fail_at
        self.steps: list[TelemetryStep] = []
        self.workflows: list[tuple[m.DataMode | None, int]] = []
        self.roles: list[tuple[m.Role, TelemetryProvider, str, int]] = []
        self.workflow_observations: list[WorkflowObservation] = []
        self.role_observations: list[RoleObservation] = []

    def _step(self, step: TelemetryStep) -> None:
        self.steps.append(step)
        if self.fail_at == step:
            raise RuntimeError

    @contextmanager
    def _scope[T](self, observations: list[T]) -> Generator[Callable[[T], None]]:
        def write(observation: T) -> None:
            self._step("record")
            observations.append(observation)

        self._step("enter")
        yield write
        self._step("close")

    def workflow(
        self, *, data_mode: m.DataMode | None, workflow_version: m.Version
    ) -> TelemetryScope[WorkflowObservation]:
        self._step("open")
        self.workflows.append((data_mode, workflow_version))
        return self._scope(self.workflow_observations)

    def role(
        self,
        *,
        role: m.Role,
        provider: TelemetryProvider,
        model_id: m.ModelId,
        prompt_version: m.Version,
    ) -> TelemetryScope[RoleObservation]:
        self._step("open")
        self.roles.append((role, provider, model_id, prompt_version))
        return self._scope(self.role_observations)


@pytest.fixture
def review() -> m.ReviewInput:
    findings = tuple(
        m.ReviewFinding(
            ref=m.FindingRef(
                execution_id=UUID(int=1), result_id=UUID(int=2), finding_id=UUID(int=n)
            ),
            rule_id=rule,
            severity="high",
            location=m.FileLocation(path="main.py"),
        )
        for n, rule in enumerate(("a", "a", "b", "c", "d"))
    )
    scan = m.ReviewExecution(
        execution_id=UUID(int=1),
        result_id=UUID(int=2),
        attempt_id=UUID(int=3),
        analyzer_key="code",
        target_id="a" * 64,
        target=m.SourceTreeTarget(),
        outcome="completed",
        findings=findings,
        coverage=m.Coverage(unit="file", expected=1, checked=1, failed=0, skipped=0),
    )
    config = m.ReviewExecution(
        execution_id=UUID(int=4),
        result_id=UUID(int=5),
        attempt_id=UUID(int=6),
        analyzer_key="trivy-config",
        target_id=scan.target_id,
        target=scan.target,
        outcome="partial",
        reason_code=LIMITATION,
        coverage=scan.coverage.model_copy(update={"limitations": (LIMITATION,)}),
    )
    return m.ReviewInput(
        review_id=UUID(int=7),
        workflow_version=1,
        report=m.ReviewReport(
            scan=m.ScanRef(
                project_id="demo",
                run_id=UUID(int=8),
                snapshot_id="b" * 64,
                profile_id="project-analysis",
                profile_version=1,
            ),
            outcome="partial",
            executions=(scan, config),
            omissions=(
                m.PlanOmission(
                    step_key="image",
                    target_kind="oci_image",
                    requirement="required",
                    reason_code="image_missing",
                ),
            ),
        ),
    )


def _verdict(group: m.ReviewGroup) -> m.EvidenceVerdict:
    return m.EvidenceVerdict(
        group_id=group.group_id,
        verdict="supported",
        rationale="metadata",
        finding_refs=(group.source_refs[-1],),
    )


def _recommendation(verdict: m.EvidenceVerdict) -> m.Recommendation:
    return m.Recommendation(
        group_id=verdict.group_id,
        action="Update package",
        priority="high",
        rationale="Verified finding",
        finding_refs=verdict.finding_refs,
    )


async def test_sequential_roles_receive_cited_original_findings_and_full_coverage(
    review: m.ReviewInput,
) -> None:
    groups = group_findings(review.report)
    duplicate_group = next(g for g in groups if len(g.source_refs) == 2)
    others = iter(("unsupported", "insufficient_evidence", "supported"))
    verdicts = tuple(
        _verdict(g)
        if g == duplicate_group
        else _verdict(g).model_copy(update={"verdict": next(others)})
        for g in groups
    )
    routed = VERIFIER.model_copy(update={"reported_model_id": "routed"})
    verifier = AsyncMock(spec=EvidenceVerifier)
    writer = AsyncMock(spec=RecommendationWriter)
    calls = Mock()
    calls.attach_mock(verifier.verify, "verify")
    calls.attach_mock(writer.recommend, "recommend")
    verifier.verify.side_effect = [
        (v, VERIFIER if i == 0 else routed) for i, v in enumerate(verdicts)
    ]
    recommendations = tuple(_recommendation(v) for v in verdicts if v.verdict == "supported")
    writer.recommend.side_effect = [(r, WRITER) for r in recommendations]
    telemetry = RecordingTelemetry()
    result = await ReviewWorkflow(verifier, writer, 4, telemetry=telemetry).run(review)

    assert telemetry.workflows == [("metadata_only", 1)]
    assert telemetry.steps == ["open", "enter", "record", "close"]
    (observation,) = telemetry.workflow_observations
    assert observation.duration_seconds >= 0
    assert observation.model_dump(exclude={"duration_seconds"}) == {
        "outcome": "completed",
        "processed_groups": 4,
        "deferred_groups": 0,
        "error_code": None,
    }

    assert result.verdicts == verdicts
    assert result.recommendations == recommendations
    assert result.processed_groups == tuple(g.group_id for g in groups)
    assert result.over_budget_groups == ()
    assert result.role_provenance == (
        (VERIFIER, WRITER, routed)
        if verdicts[0].verdict == "supported"
        else (VERIFIER, routed, WRITER)
    )
    coverage = result.coverage_summary
    assert coverage.outcome == "partial" and coverage.omissions == review.report.omissions
    assert len(coverage.executions) == 2
    for entry, execution in zip(coverage.executions, review.report.executions, strict=True):
        assert entry.model_dump() == execution.model_dump(
            include=set(m.ReviewExecutionCoverage.model_fields)
        )
    config = coverage.executions[1]
    assert config.outcome == "partial" and config.reason_code == LIMITATION
    assert config.coverage.has_full_counts and config.coverage.limitations == (LIMITATION,)

    by_ref = {f.ref: f for f in review.report.executions[0].findings}
    expected = []
    for group, verdict in zip(groups, verdicts, strict=True):
        expected.append(call.verify(group, None))
        if verdict.verdict == "supported":
            expected.append(call.recommend(verdict, (by_ref[verdict.finding_refs[0]],), coverage))
    assert calls.mock_calls == expected
    assert m.ReviewResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("budget", [0, 3])
async def test_empty_selection_preserves_coverage_without_role_calls(
    review: m.ReviewInput, budget: int
) -> None:
    if budget:
        review = review.model_copy(
            update={
                "report": review.report.model_copy(
                    update={"executions": review.report.executions[1:]}
                )
            }
        )
    verifier, writer = AsyncMock(), AsyncMock()
    telemetry = RecordingTelemetry()
    result = await ReviewWorkflow(verifier, writer, budget, telemetry=telemetry).run(review)
    assert (
        result.processed_groups
        == result.verdicts
        == result.recommendations
        == result.role_provenance
        == ()
    )
    assert result.over_budget_groups == tuple(g.group_id for g in group_findings(review.report))
    assert result.coverage_summary == m.ReviewCoverageSummary.from_report(review.report)
    (observation,) = telemetry.workflow_observations
    assert (observation.outcome, observation.processed_groups, observation.deferred_groups) == (
        "completed",
        0,
        len(result.over_budget_groups),
    )
    verifier.verify.assert_not_awaited()
    writer.recommend.assert_not_awaited()


async def test_approved_excerpts_rejected_before_roles(review: m.ReviewInput) -> None:
    verifier, writer = AsyncMock(), AsyncMock()
    telemetry = RecordingTelemetry()
    with pytest.raises(ReviewWorkflowError) as error:
        await ReviewWorkflow(verifier, writer, 0, telemetry=telemetry).run(
            review.model_copy(update={"data_mode": "approved_excerpts"})
        )
    assert error.value.code == "approved_excerpts_unavailable"
    assert telemetry.workflows == [("approved_excerpts", 1)]
    (observation,) = telemetry.workflow_observations
    assert observation.outcome == "failed" and observation.error_code == error.value.code
    verifier.verify.assert_not_awaited()
    writer.recommend.assert_not_awaited()


@pytest.mark.parametrize(
    ("stage", "defect", "code"),
    [
        ("verify", "group", "invalid_evidence_verdict"),
        ("verify", "other", "invalid_evidence_verdict"),
        ("verify", "duplicate", "invalid_evidence_verdict"),
        ("verify", "empty", "invalid_evidence_verdict"),
        ("verify", "excerpt", "invalid_evidence_verdict"),
        ("verify", "role", "invalid_role_provenance"),
        ("write", "role", "invalid_role_provenance"),
        ("write", "group", "invalid_recommendation"),
        ("write", "other", "invalid_recommendation"),
        ("write", "empty", "invalid_recommendation"),
        ("write", "excerpt", "invalid_recommendation"),
    ],
)
async def test_invalid_role_outputs_fail_at_the_responsible_stage(
    review: m.ReviewInput, stage: str, defect: str, code: str
) -> None:
    first, other, *_ = group_findings(review.report)
    verdict = _verdict(first)
    update = {
        "group": {"group_id": other.group_id},
        "other": {"finding_refs": other.source_refs},
        "duplicate": {"finding_refs": verdict.finding_refs * 2},
        "empty": {"finding_refs": ()},
        "excerpt": {
            "excerpt_refs": (
                m.ExcerptRef(
                    finding_ref=verdict.finding_refs[0], path="main.py", start_line=1, end_line=1
                ),
            )
        },
        "role": {},
    }[defect]
    verifier, writer = AsyncMock(), AsyncMock()
    verifier.verify.return_value = (
        verdict.model_copy(update=update if stage == "verify" else {}),
        WRITER if stage == "verify" and defect == "role" else VERIFIER,
    )
    writer.recommend.return_value = (
        _recommendation(verdict).model_copy(update=update),
        VERIFIER if defect == "role" else WRITER,
    )
    with pytest.raises(ReviewWorkflowError) as error:
        await ReviewWorkflow(verifier, writer, 1).run(review)
    assert error.value.code == code
    if stage == "verify":
        writer.recommend.assert_not_awaited()


async def test_writer_cannot_cite_uncited_representative_of_a_verified_duplicate(
    review: m.ReviewInput,
) -> None:
    scan, config = review.report.executions
    scan = scan.model_copy(update={"findings": scan.findings[:2]})
    report = review.report.model_copy(update={"executions": (scan, config)})
    (group,) = group_findings(report)
    verdict = _verdict(group)
    recommendation = _recommendation(verdict).model_copy(
        update={"finding_refs": (group.findings[0].ref,)}
    )
    assert recommendation.finding_refs != verdict.finding_refs
    verifier, writer = AsyncMock(), AsyncMock()
    verifier.verify.return_value = (verdict, VERIFIER)
    writer.recommend.return_value = (recommendation, WRITER)
    with pytest.raises(ReviewWorkflowError, match="invalid_recommendation"):
        await ReviewWorkflow(verifier, writer, 1).run(review.model_copy(update={"report": report}))


@pytest.mark.parametrize(
    "field,value",
    [("provider", "education_gateway"), ("requested_model_id", "other"), ("prompt_version", 3)],
)
async def test_role_configuration_is_fixed_per_run(
    review: m.ReviewInput, field: str, value: str | int
) -> None:
    first, second, *_ = group_findings(review.report)
    verifier, writer = AsyncMock(), AsyncMock()
    verifier.verify.side_effect = [
        (_verdict(first), VERIFIER),
        (_verdict(second), VERIFIER.model_copy(update={field: value})),
    ]
    writer.recommend.return_value = (_recommendation(_verdict(first)), WRITER)
    with pytest.raises(ReviewWorkflowError, match="invalid_role_provenance"):
        await ReviewWorkflow(verifier, writer, 2).run(review)
    writer.recommend.assert_awaited_once()


@pytest.mark.parametrize(
    ("error", "outcome", "code"),
    [(asyncio.CancelledError, "cancelled", None), (TimeoutError, "failed", "review_timeout")],
)
async def test_role_failure_propagates_without_retry(
    review: m.ReviewInput, error: type[BaseException], outcome: str, code: str | None
) -> None:
    verifier, writer = AsyncMock(), AsyncMock()
    failure = error("synthetic private data")
    verifier.verify.side_effect = failure
    telemetry = RecordingTelemetry(fail_at="close")
    with pytest.raises(error) as caught:
        await ReviewWorkflow(verifier, writer, 2, telemetry=telemetry).run(review)
    assert caught.value is failure
    assert telemetry.steps == ["open", "enter", "record", "close"]
    (observation,) = telemetry.workflow_observations
    assert (observation.outcome, observation.error_code) == (outcome, code)
    assert (observation.processed_groups, observation.deferred_groups) == (0, 2)
    verifier.verify.assert_awaited_once()
    writer.recommend.assert_not_awaited()


@pytest.mark.parametrize("fail_at", ["open", "enter", "record", "close"])
async def test_workflow_observer_failure_preserves_result(
    review: m.ReviewInput, fail_at: TelemetryStep
) -> None:
    verifier, writer = AsyncMock(), AsyncMock()
    telemetry = RecordingTelemetry(fail_at)
    result = await ReviewWorkflow(verifier, writer, 0, telemetry=telemetry).run(review)

    assert fail_at in telemetry.steps
    assert result == await ReviewWorkflow(verifier, writer, 0).run(review)


async def test_transient_role_failure_records_completed_and_deferred_groups(
    review: m.ReviewInput,
) -> None:
    verifier, writer = AsyncMock(), AsyncMock()
    first, *_ = group_findings(review.report)
    verdict = _verdict(first)
    failure = TransientRoleError()
    verifier.verify.side_effect = [(verdict, VERIFIER), failure]
    writer.recommend.return_value = (_recommendation(verdict), WRITER)
    telemetry = RecordingTelemetry()

    with pytest.raises(TransientRoleError) as caught:
        await ReviewWorkflow(verifier, writer, 2, telemetry=telemetry).run(review)

    assert caught.value is failure
    (observation,) = telemetry.workflow_observations
    assert observation.outcome == "failed" and observation.error_code == "review_role_unavailable"
    assert (observation.processed_groups, observation.deferred_groups) == (1, 2)


@pytest.fixture
def approved_review(review: m.ReviewInput) -> m.ReviewInput:
    execution, config = review.report.executions
    findings = tuple(
        finding.model_copy(
            update={
                "rule_id": f"rule-{i}",
                "location": m.FileLocation(path=f"src/{i}.py", start_line=3, end_line=5),
            }
        )
        for i, finding in enumerate(execution.findings)
    )
    report = review.report.model_copy(
        update={"executions": (execution.model_copy(update={"findings": findings}), config)}
    )
    return review.model_copy(update={"report": report, "data_mode": "approved_excerpts"})


@pytest.mark.parametrize(("payload", "expected"), [("x", 8), ("я" * 1024, 4), ("я" * 900, 4)])
async def test_attempt_and_byte_budgets_are_shared_per_run_and_reset_on_redelivery(
    approved_review: m.ReviewInput, payload: str, expected: int
) -> None:
    sessions: list[GroupExcerptAccess] = []
    grants: list[m.ExcerptRef] = []
    reader = AsyncMock(spec=EvidenceReader)

    async def read(scan: m.ScanRef, ref: m.ExcerptRef) -> m.SourceExcerpt:
        assert scan == approved_review.report.scan
        return m.SourceExcerpt(ref=ref, text=payload)

    async def verify(
        group: m.ReviewGroup, access: GroupExcerptAccess
    ) -> tuple[m.EvidenceVerdict, m.RoleProvenance]:
        if sessions:
            assert await sessions[-1].read_excerpt("f1", 3, 3) is None
        sessions.append(access)
        for _ in range(2):
            excerpt = await access.read_excerpt("f1", 3, 3)
            if excerpt is not None:
                assert excerpt.ref.finding_ref == group.findings[0].ref
                assert isinstance(group.findings[0].location, m.FileLocation)
                assert excerpt.ref.path == group.findings[0].location.path
                grants.append(excerpt.ref)
        assert await access.read_excerpt("f1", 3, 3) is None
        return _verdict(group).model_copy(update={"verdict": "insufficient_evidence"}), VERIFIER

    reader.read_excerpt.side_effect = read
    verifier = AsyncMock(spec=EvidenceVerifier)
    verifier.verify.side_effect = verify
    workflow = ReviewWorkflow(verifier, AsyncMock(), 5, reader)
    for _ in range(2):
        grants.clear()
        await workflow.run(approved_review)
        assert len(grants) == expected
        assert len(set(grants)) == expected // 2


@pytest.mark.parametrize(
    "location",
    [
        m.FileLocation(path="main.py", start_line=3),
        m.FileLocation(path="main.py"),
        m.PackageLocation(name="demo", version="1"),
        m.ImageLocation(),
    ],
)
async def test_failed_requests_consume_attempts_and_never_resolve_foreign_or_unbounded_ranges(
    approved_review: m.ReviewInput, location: m.FileLocation | m.PackageLocation | m.ImageLocation
) -> None:
    from project_review.application.excerpts import ExcerptBudget, GroupExcerptSession

    group = group_findings(approved_review.report)[0]
    group = group.model_copy(
        update={"findings": (group.findings[0].model_copy(update={"location": location}),)}
    )
    reader = AsyncMock(spec=EvidenceReader)
    budget = ExcerptBudget()
    session = GroupExcerptSession(reader, approved_review.report.scan, group, budget)
    assert await session.read_excerpt("f2", 3, 3) is None
    assert await session.read_excerpt("f1", 3, 4) is None
    assert await session.read_excerpt("f1", 3, 3) is None
    assert budget.attempts_left == 6
    reader.read_excerpt.assert_not_awaited()

    other = GroupExcerptSession(reader, approved_review.report.scan, group, budget)
    reader.read_excerpt.return_value = None
    assert await other.read_excerpt("f1", 3, 3) is None
    assert reader.read_excerpt.await_count == int(
        isinstance(location, m.FileLocation) and location.start_line == 3
    )


@pytest.mark.parametrize("defect", ["unissued", "foreign", "reader_mismatch", "cancel"])
async def test_workflow_rechecks_issued_reference_and_closes_session_on_failure(
    approved_review: m.ReviewInput, defect: str
) -> None:
    first, other, *_ = group_findings(approved_review.report)
    finding = first.findings[0]
    assert isinstance(finding.location, m.FileLocation)
    ref = m.ExcerptRef(
        finding_ref=finding.ref, path=finding.location.path, start_line=3, end_line=3
    )
    sessions: list[GroupExcerptAccess] = []
    reader = AsyncMock(spec=EvidenceReader)
    reader.read_excerpt.return_value = m.SourceExcerpt(
        ref=ref.model_copy(update={"path": "other.py"}), text="private"
    )

    async def verify(
        group: m.ReviewGroup, access: GroupExcerptAccess
    ) -> tuple[m.EvidenceVerdict, m.RoleProvenance]:
        sessions.append(access)
        if defect == "cancel":
            reader.read_excerpt.side_effect = asyncio.CancelledError
            await access.read_excerpt("f1", 3, 3)
        if defect == "reader_mismatch":
            assert await access.read_excerpt("f1", 3, 3) is None
        cited = (
            ref.model_copy(update={"finding_ref": other.findings[0].ref})
            if defect == "foreign"
            else ref
        )
        return _verdict(group).model_copy(update={"excerpt_refs": (cited,)}), VERIFIER

    verifier, writer = AsyncMock(), AsyncMock()
    verifier.verify.side_effect = verify
    with pytest.raises(asyncio.CancelledError if defect == "cancel" else ReviewWorkflowError):
        await ReviewWorkflow(verifier, writer, 1, reader).run(approved_review)
    assert await sessions[0].read_excerpt("f1", 3, 3) is None
    writer.recommend.assert_not_awaited()
