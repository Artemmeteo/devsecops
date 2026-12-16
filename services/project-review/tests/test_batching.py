from uuid import UUID

import pytest

from project_review import models as m
from project_review.application.batching import (
    EvidenceBatchItem,
    plan_evidence_batches,
    plan_recommendation_batches,
)
from project_review.application.context import PreparedFinding, PreparedGroup
from project_review.application.errors import EvidenceIntegrityError, PermanentRoleError
from project_review.application.role_inputs import (
    MAX_INPUT_BYTES,
    SupportedFinding,
    build_evidence_input,
    build_recommendation_input,
)

COVERAGE = m.ReviewCoverageSummary(outcome="completed", omissions=(), executions=())


def finding_ref(index: int) -> m.FindingRef:
    return m.FindingRef(execution_id=UUID(int=1), result_id=UUID(int=2), finding_id=UUID(int=index))


def package(index: int, name: str = "fixture") -> PreparedFinding:
    return PreparedFinding(
        m.ReviewFinding(
            ref=finding_ref(index),
            rule_id="fixture-rule",
            severity="medium",
            location=m.PackageLocation(name=name, version="1"),
        ),
        None,
    )


def source(index: int, rule_id: str = "fixture-rule") -> PreparedFinding:
    ref = finding_ref(index)
    path = "src/demo.py"
    return PreparedFinding(
        m.ReviewFinding(
            ref=ref,
            rule_id=rule_id,
            severity="high",
            location=m.FileLocation(path=path, start_line=2),
        ),
        m.SourceExcerpt(
            ref=m.ExcerptRef(finding_ref=ref, path=path, start_line=1, end_line=3),
            text="before\n  synthetic source line\nafter",
        ),
    )


def supported(item: PreparedFinding, rationale: str = "Версия подтверждена.") -> SupportedFinding:
    return item, m.AssessedFinding(
        finding_ref=item.finding.ref,
        verdict="supported",
        rationale=rationale,
        evidence_kind="source_excerpt" if item.excerpt is not None else "package_metadata",
        excerpt_ref=item.excerpt.ref if item.excerpt is not None else None,
    )


def group_for(
    findings: tuple[PreparedFinding, ...], group_id: str = "original-group"
) -> tuple[m.ReviewGroup, PreparedGroup]:
    group = m.ReviewGroup(
        group_id=group_id,
        findings=tuple(item.finding for item in findings),
        source_refs=tuple(item.finding.ref for item in findings),
    )
    return group, PreparedGroup(group_id, findings, ())


def ref_of(item: EvidenceBatchItem) -> m.FindingRef:
    return item.finding.ref if isinstance(item, PreparedFinding) else item.finding_ref


def test_evidence_keeps_original_order_and_local_items_with_stable_indices() -> None:
    first, second, third, fourth = (package(index) for index in (20, 10, 40, 30))
    absent = m.ReviewFinding(
        ref=finding_ref(21),
        rule_id="fixture",
        severity="high",
        location=m.FileLocation(path="absent.py", start_line=1),
    )
    missing_lines = absent.model_copy(
        update={"ref": finding_ref(11), "location": m.FileLocation(path="missing-lines.py")}
    )
    unavailable_a = m.InsufficientContextFinding(
        finding_ref=absent.ref, reason="source_file_unavailable"
    )
    unavailable_b = m.InsufficientContextFinding(
        finding_ref=missing_lines.ref, reason="source_coordinates_missing"
    )
    findings = (first.finding, absent, second.finding, missing_lines, third.finding, fourth.finding)
    group = m.ReviewGroup(
        group_id="original-group",
        findings=findings,
        source_refs=(finding_ref(99), *(item.ref for item in reversed(findings))),
    )
    prepared = PreparedGroup(
        group.group_id, (fourth, third, second, first), (unavailable_b, unavailable_a)
    )

    batches = plan_evidence_batches(group, prepared, max_output_tokens=512)

    assert [(batch.group_id, batch.batch_index) for batch in batches] == [
        (group.group_id, 1),
        (group.group_id, 2),
    ]
    assert batches[0].items == (first, unavailable_a, second, unavailable_b)
    assert batches[1].items == (third, fourth)
    assert tuple(ref_of(item) for batch in batches for item in batch.items) == tuple(
        item.ref for item in findings
    )
    assert build_evidence_input(batches[0].findings).finding_refs == {
        "f1": first.finding.ref,
        "f2": second.finding.ref,
    }
    sibling = group_for((package(100),), "sibling")
    (sibling_batch,) = plan_evidence_batches(*sibling)
    assert (sibling_batch.group_id, sibling_batch.batch_index) == ("sibling", 1)


@pytest.mark.parametrize(("count", "expected"), [(32, (32,)), (33, (32, 1))])
def test_request_count_is_capped_independently_of_byte_and_output_limits(
    count: int, expected: tuple[int, ...]
) -> None:
    findings = tuple(package(index) for index in range(count))
    group, prepared = group_for(findings)
    evidence = plan_evidence_batches(group, prepared, max_output_tokens=16_384)
    assert tuple(len(batch.findings) for batch in evidence) == expected
    assert tuple(item for batch in evidence for item in batch.findings) == findings
    assert all(
        len(build_evidence_input(batch.findings).message.encode("utf-8")) <= MAX_INPUT_BYTES
        for batch in evidence
    )

    pairs = tuple(supported(item) for item in findings)
    writer = plan_recommendation_batches(group.group_id, pairs, COVERAGE, max_output_tokens=16_384)
    assert writer.gaps == ()
    assert tuple(map(len, writer.batches)) == expected
    assert tuple(pair for batch in writer.batches for pair in batch) == pairs
    assert all(
        len(build_recommendation_input(batch, COVERAGE).message.encode("utf-8")) <= MAX_INPUT_BYTES
        for batch in writer.batches
    )


@pytest.mark.parametrize(
    ("max_output_tokens", "verifier_counts", "writer_counts"),
    [(4096, (20, 4), (12, 12)), (2048, (10, 10, 4), (6, 6, 6, 6))],
)
def test_effective_output_limit_changes_each_roles_batches(
    max_output_tokens: int, verifier_counts: tuple[int, ...], writer_counts: tuple[int, ...]
) -> None:
    items = tuple(package(index) for index in range(24))
    group, prepared = group_for(items)
    evidence = plan_evidence_batches(group, prepared, max_output_tokens=max_output_tokens)
    recommendations = plan_recommendation_batches(
        group.group_id,
        tuple(supported(item) for item in items),
        COVERAGE,
        max_output_tokens=max_output_tokens,
    )
    assert tuple(len(batch.findings) for batch in evidence) == verifier_counts
    assert tuple(map(len, recommendations.batches)) == writer_counts
    assert recommendations.gaps == ()


def test_exact_utf8_limit_fits_and_one_extra_byte_does_not() -> None:
    baseline = package(1, "x")
    overhead = len(build_evidence_input((baseline,)).message.encode("utf-8")) - 1
    name_bytes = MAX_INPUT_BYTES - overhead
    name = "я" * (name_bytes // 2) + "x" * (name_bytes % 2)
    exact, oversized = package(1, name), package(2, name + "x")
    exact_json = build_evidence_input((exact,)).message
    oversized_json = build_evidence_input((oversized,)).message
    assert len(exact_json.encode("utf-8")) == MAX_INPUT_BYTES
    assert len(oversized_json) < MAX_INPUT_BYTES
    assert len(oversized_json.encode("utf-8")) == MAX_INPUT_BYTES + 1
    (accepted,) = plan_evidence_batches(*group_for((exact,)))
    assert accepted.findings == (exact,)
    (rejected,) = plan_evidence_batches(*group_for((oversized,)))
    assert rejected.items == (
        m.UnprocessedFinding(
            finding_ref=oversized.finding.ref, reason="review_role_input_too_large"
        ),
    )
    assert not rejected.findings


def test_output_limit_for_one_finding_includes_envelope() -> None:
    item = package(1)
    group, prepared = group_for((item,))
    (accepted,) = plan_evidence_batches(group, prepared, max_output_tokens=320)
    (rejected,) = plan_evidence_batches(group, prepared, max_output_tokens=319)
    assert accepted.findings == (item,)
    assert rejected.items == (
        m.UnprocessedFinding(finding_ref=item.finding.ref, reason="review_role_input_too_large"),
    )
    pairs = (supported(item),)
    assert plan_recommendation_batches(
        group.group_id, pairs, COVERAGE, max_output_tokens=448
    ).batches == (pairs,)
    assert plan_recommendation_batches(
        group.group_id, pairs, COVERAGE, max_output_tokens=447
    ).gaps == (
        m.UnprocessedRecommendation(
            finding_ref=item.finding.ref, reason="review_role_input_too_large"
        ),
    )


def test_writer_sizes_full_rationale_and_compact_coverage() -> None:
    coverage = m.ReviewCoverageSummary(
        outcome="partial",
        omissions=(),
        executions=tuple(
            m.ReviewExecutionCoverage(
                execution_id=UUID(int=index + 10),
                result_id=UUID(int=index + 40),
                analyzer_key=f"fixture-scanner-{index:02d}",
                target_id="a" * 64,
                outcome="partial",
                reason_code="limited_coverage",
                coverage=m.Coverage(
                    unit="file",
                    expected=2,
                    checked=1,
                    skipped=1,
                    failed=0,
                    reason_codes=("excluded",),
                    limitations=("partial_inventory",),
                ),
            )
            for index in range(20)
        ),
    )
    items = tuple(package(index) for index in range(5))
    pairs = tuple(supported(item, "я" * 1200) for item in items)

    def size(batch: tuple[SupportedFinding, ...], summary: m.ReviewCoverageSummary) -> int:
        return len(build_recommendation_input(batch, summary).message.encode("utf-8"))

    assert size(pairs, COVERAGE) <= MAX_INPUT_BYTES
    assert size(tuple(supported(item) for item in items), coverage) <= MAX_INPUT_BYTES
    assert size(pairs[:4], coverage) <= MAX_INPUT_BYTES < size(pairs, coverage)
    plan = plan_recommendation_batches("original-group", pairs, coverage)
    assert plan.group_id == "original-group"
    assert plan.batches == (pairs[:4], pairs[4:])
    assert plan.gaps == ()
    assert all(size(batch, coverage) <= MAX_INPUT_BYTES for batch in plan.batches)


def test_oversized_middle_item_is_recorded_and_later_findings_keep_their_context() -> None:
    first, large, last = source(1), source(2, "x" * MAX_INPUT_BYTES), source(3)
    evidence = plan_evidence_batches(*group_for((first, large, last)))
    assert tuple(batch.batch_index for batch in evidence) == (1, 2)
    assert tuple(batch.findings for batch in evidence) == ((first,), (last,))
    assert evidence[1].items == (
        m.UnprocessedFinding(finding_ref=large.finding.ref, reason="review_role_input_too_large"),
        last,
    )
    assert evidence[1].findings[0] is last
    assert last.excerpt is not None
    assert build_evidence_input(evidence[1].findings).excerpt_refs == {"e1": last.excerpt.ref}

    pairs = tuple(supported(item) for item in (first, large, last))
    writer = plan_recommendation_batches("original-group", pairs, COVERAGE)
    assert writer.batches == ((pairs[0],), (pairs[2],))
    assert writer.gaps == (
        m.UnprocessedRecommendation(
            finding_ref=large.finding.ref, reason="review_role_input_too_large"
        ),
    )
    assert writer.batches[1][0][0] is last


def test_group_with_only_unavailable_context_has_no_model_input() -> None:
    first, second = source(1), source(2)
    group, _ = group_for((first, second))
    missing = tuple(
        m.InsufficientContextFinding(finding_ref=item.finding.ref, reason="source_not_text")
        for item in (first, second)
    )
    (batch,) = plan_evidence_batches(group, PreparedGroup(group.group_id, (), missing[::-1]))
    assert batch.batch_index == 1
    assert batch.items == missing and batch.findings == ()
    writer = plan_recommendation_batches(group.group_id, (), COVERAGE)
    assert writer.batches == writer.gaps == ()


@pytest.mark.parametrize("mismatch", ["missing", "duplicate", "foreign", "group"])
def test_invalid_prepared_group_does_not_drop_or_duplicate_findings(mismatch: str) -> None:
    first, second = package(1), package(2)
    group, prepared = group_for((first, second))
    match mismatch:
        case "missing":
            prepared = PreparedGroup(group.group_id, (first,), ())
        case "duplicate":
            prepared = PreparedGroup(group.group_id, (first, first, second), ())
        case "foreign":
            prepared = PreparedGroup(group.group_id, (first, package(3)), ())
        case "group":
            prepared = PreparedGroup("another-group", prepared.findings, ())
    with pytest.raises(EvidenceIntegrityError):
        plan_evidence_batches(group, prepared)


def test_writer_rejects_non_supported_assessment_before_planning() -> None:
    item, assessment = supported(package(1))
    invalid = assessment.model_copy(update={"verdict": "unsupported"})
    with pytest.raises(PermanentRoleError, match=r"^review_role_failed$"):
        plan_recommendation_batches(
            "original-group", ((item, invalid),), COVERAGE, max_output_tokens=1
        )
