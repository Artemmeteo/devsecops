from asyncio import CancelledError
from uuid import UUID

import pytest

from project_review import models as m
from project_review.application.context import PreparedFinding, ReviewContextPreparer
from project_review.application.errors import EvidenceIntegrityError

SCAN = m.ScanRef(
    project_id="demo",
    run_id=UUID(int=1),
    snapshot_id="a" * 64,
    profile_id="project-pilot",
    profile_version=1,
)


def finding_ref(number: int) -> m.FindingRef:
    return m.FindingRef(
        execution_id=UUID(int=2), result_id=UUID(int=3), finding_id=UUID(int=number)
    )


FILE = m.ReviewFinding(
    ref=finding_ref(4),
    rule_id="fixture-rule",
    severity="high",
    location=m.FileLocation(path="src/demo.py", start_line=4, end_line=5),
    status="rule_match_not_validated",
    context=m.FindingContext(origin="rule_bundle", description="Synthetic marker"),
)
EXCERPT = m.SourceExcerpt(
    ref=m.ExcerptRef(finding_ref=FILE.ref, path="src/demo.py", start_line=2, end_line=7),
    text="before\n\n    marker = 'synthetic-only'\n    second\n\nafter",
)


class FakeReader:
    def __init__(
        self, responses: dict[m.FindingRef, m.SourceExcerpt | m.SourceContextUnavailableReason]
    ) -> None:
        self.responses = responses
        self.calls: list[tuple[m.ScanRef, m.FindingRef, m.FileLocation]] = []

    async def read_context(
        self, scan: m.ScanRef, finding_ref: m.FindingRef, location: m.FileLocation
    ) -> m.SourceExcerpt | m.SourceContextUnavailableReason:
        self.calls.append((scan, finding_ref, location))
        return self.responses[finding_ref]


async def test_mixed_group_preserves_representatives_and_continues_after_missing_files() -> None:
    missing = m.ReviewFinding(
        ref=finding_ref(5), rule_id="missing", severity="low", location=m.FileLocation(path="a")
    )
    package = m.ReviewFinding(
        ref=finding_ref(6),
        rule_id="fixture-advisory",
        severity="critical",
        location=m.PackageLocation(name="demo", version="1.0"),
        vulnerability=m.VulnerabilityDetails(lockfile_path="deps.lock", fixed_versions=("1.1",)),
        context=m.FindingContext(origin="scanner_advisory", title="Fixture advisory"),
    )
    image = m.ReviewFinding(
        ref=finding_ref(7), rule_id="image", severity="medium", location=m.ImageLocation()
    )
    binary = m.ReviewFinding(
        ref=finding_ref(8),
        rule_id="binary",
        severity="low",
        location=m.FileLocation(path="b", start_line=1),
    )
    group = m.ReviewGroup(
        group_id="mixed",
        findings=(package, missing, FILE, binary, image),
        source_refs=(FILE.ref, missing.ref, package.ref, image.ref, binary.ref, finding_ref(9)),
    )
    reader = FakeReader(
        {
            missing.ref: "source_coordinates_missing",
            FILE.ref: EXCERPT,
            binary.ref: "source_not_text",
        }
    )

    prepared = await ReviewContextPreparer(reader).prepare(SCAN, group)

    assert prepared.group_id == group.group_id
    assert reader.calls == [(SCAN, f.ref, f.location) for f in (missing, FILE, binary)]
    for (scan, ref, location), original in zip(reader.calls, (missing, FILE, binary), strict=True):
        assert scan is SCAN and ref is original.ref and location is original.location
    assert prepared.insufficient_context == (
        m.InsufficientContextFinding(finding_ref=missing.ref, reason="source_coordinates_missing"),
        m.InsufficientContextFinding(finding_ref=binary.ref, reason="source_not_text"),
    )
    dependency, source, layer = prepared.findings
    assert dependency.finding is package and dependency.excerpt is None
    assert dependency.finding.context is not None and dependency.finding.context.description is None
    assert layer.finding is image and layer.excerpt is layer.finding.context is None
    assert source.finding is FILE and source.finding.status == "rule_match_not_validated"
    assert source.excerpt is EXCERPT
    assert "    marker = 'synthetic-only'" in source.excerpt.text


@pytest.mark.parametrize(
    "changes",
    [
        {"finding_ref": finding_ref(10)},
        {"path": "other.py"},
        {"start_line": 5},
        {"end_line": 4},
        {"start_line": 1},
        {"end_line": 8},
    ],
)
async def test_rejects_mismatched_excerpt_or_invalid_window(changes: dict[str, object]) -> None:
    group = m.ReviewGroup(group_id="g1", findings=(FILE,), source_refs=(FILE.ref,))
    ref = m.ExcerptRef.model_validate(EXCERPT.ref.model_dump() | changes)
    reader = FakeReader({FILE.ref: m.SourceExcerpt(ref=ref, text="synthetic")})
    with pytest.raises(EvidenceIntegrityError):
        await ReviewContextPreparer(reader).prepare(SCAN, group)


@pytest.mark.parametrize("start", [None, 4])
async def test_excerpt_requires_start_and_uses_it_as_default_end(start: int | None) -> None:
    location = m.FileLocation(path=EXCERPT.ref.path, start_line=start)
    finding = FILE.model_copy(update={"location": location})
    group = m.ReviewGroup(group_id="g1", findings=(finding,), source_refs=(finding.ref,))
    ref = m.ExcerptRef(finding_ref=finding.ref, path=location.path, start_line=4, end_line=4)
    excerpt = m.SourceExcerpt(ref=ref, text="single line")
    preparer = ReviewContextPreparer(FakeReader({finding.ref: excerpt}))
    if start is None:
        with pytest.raises(EvidenceIntegrityError):
            await preparer.prepare(SCAN, group)
    else:
        assert (await preparer.prepare(SCAN, group)).findings == (
            PreparedFinding(finding, excerpt),
        )


def test_prepared_finding_requires_excerpt_only_for_files() -> None:
    with pytest.raises(EvidenceIntegrityError):
        PreparedFinding(FILE, None)
    with pytest.raises(EvidenceIntegrityError):
        PreparedFinding(FILE.model_copy(update={"location": m.ImageLocation()}), EXCERPT)


@pytest.mark.parametrize("failure", [EvidenceIntegrityError(), CancelledError()])
async def test_propagates_integrity_error_and_cancellation(failure: BaseException) -> None:
    class FailingReader:
        async def read_context(
            self, scan: m.ScanRef, finding_ref: m.FindingRef, location: m.FileLocation
        ) -> m.SourceExcerpt:
            raise failure

    group = m.ReviewGroup(group_id="g1", findings=(FILE,), source_refs=(FILE.ref,))
    with pytest.raises(type(failure)) as caught:
        await ReviewContextPreparer(FailingReader()).prepare(SCAN, group)
    assert caught.value is failure
