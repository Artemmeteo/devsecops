from collections.abc import Set
from typing import Literal
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from project_review import models as review
from project_review.application.ports import (
    EvidenceReader,
    ReviewReportReader,
    ReviewReportUnavailableError,
)
from project_review.application.workflow import ReviewWorkflow
from pydantic import ValidationError

from agenticsec.infrastructure.project_review.project_scan import ProjectScanReportReader
from agenticsec.project_runs import results as scan
from agenticsec.project_runs import targets
from agenticsec.project_runs.planning import PlanOmission
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.queries import RunOutcome, RunReportProjection, RunStatusProjection

RUN = UUID(int=1)
SNAPSHOT = "a" * 64
PROJECTS = frozenset({"demo", "other-allowed"})
PRIVATE = "private-fixture-content"
LIMITATION = "inline_suppressions_unobservable"


class FakeQueries:
    def __init__(
        self, response: RunReportProjection | Literal["not_ready"] | RunStoreError | None
    ) -> None:
        self.response = response
        self.calls: list[tuple[UUID, Set[str]]] = []

    async def get_report(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunReportProjection | Literal["not_ready"] | None:
        self.calls.append((run_id, allowed_projects))
        if isinstance(self.response, RunStoreError):
            raise self.response
        return self.response

    async def get_status(
        self, run_id: UUID, allowed_projects: Set[str]
    ) -> RunStatusProjection | None:
        pytest.fail("the report reader must use the final report query")


class ScannerResultWithRawOutput(scan.AnalyzerResult):
    raw_output: str = PRIVATE


def _result(
    index: int,
    analyzer: str,
    target: targets.AnalyzerTarget,
    coverage: scan.Coverage,
    *,
    outcome: RunOutcome,
    reason_code: str | None = None,
    coverage_detail: scan.FileCoverageDetail | None = None,
    findings: tuple[scan.Finding, ...] = (),
    provenance: tuple[scan.ComponentVersion, ...] = (),
    artifacts: tuple[scan.ReportArtifactRef, ...] = (),
    scanned_image: scan.ScannedImage | None = None,
) -> scan.AnalyzerResult:
    return ScannerResultWithRawOutput(
        run_id=RUN,
        snapshot_id=SNAPSHOT,
        execution_id=UUID(int=10 + index),
        result_id=UUID(int=20 + index),
        attempt_id=UUID(int=30 + index),
        analyzer_key=analyzer,
        target_id=targets.target_id(target),
        target=target,
        coverage=coverage,
        outcome=outcome,
        reason_code=reason_code,
        coverage_detail=coverage_detail,
        findings=findings,
        provenance=provenance,
        artifacts=artifacts,
        scanned_image=scanned_image,
    )


@pytest.fixture
def projection() -> RunReportProjection:
    source = targets.SourceTreeTarget(root="src")
    semgrep = _result(
        4,
        "semgrep.ce.1.187.0",
        source,
        scan.Coverage(
            unit="file",
            expected=2,
            checked=1,
            skipped=1,
            failed=0,
            reason_codes=("file_too_large",),
        ),
        outcome="partial",
        reason_code="incomplete_semgrep_coverage",
        coverage_detail=scan.FileCoverageDetail(
            languages={
                "python": scan.LanguageFileCoverage(
                    expected=2,
                    checked=1,
                    skipped=1,
                    failed=0,
                    reasons={
                        "file_too_large": scan.CoverageReason(
                            count=1, sample_paths=("src/large.py",)
                        )
                    },
                )
            },
            policy_exclusions={
                "excluded_by_policy": scan.CoverageReason(
                    count=1, sample_paths=("src/vendor/tool.py",)
                )
            },
        ),
        findings=(
            scan.Finding(
                finding_id=UUID(int=40),
                rule_id="fixture.rule",
                severity="medium",
                location=scan.FileLocation(path="src/main.py", start_line=2, end_line=3),
            ),
        ),
        provenance=(
            scan.ComponentVersion(
                kind="rules", name="agenticsec-code", version="0.1.0", sha256="d" * 64
            ),
        ),
        artifacts=(
            scan.ReportArtifactRef(
                artifact_id=UUID(int=50),
                artifact_type="raw_scan",
                media_type="application/json",
                sha256="e" * 64,
            ),
        ),
    )
    config = _result(
        1,
        "trivy.config.v0.77.0.embedded.v1",
        source,
        scan.Coverage(
            unit="file", expected=1, checked=1, skipped=0, failed=0, limitations=(LIMITATION,)
        ),
        outcome="partial",
        reason_code=LIMITATION,
        provenance=(
            scan.ComponentVersion(kind="rules", name="trivy-embedded-checks", version="0.77.0"),
        ),
    )
    sbom = _result(
        3,
        "grype-sbom",
        targets.SbomTarget(blob_sha256="b" * 64, media_type="application/vnd.cyclonedx+json"),
        scan.Coverage(unit="component", expected=1, checked=1, skipped=0, failed=0),
        outcome="completed",
        findings=(
            scan.Finding(
                finding_id=UUID(int=41),
                rule_id="FIXTURE-1",
                severity="high",
                location=scan.PackageLocation(name="demo", version="1", purl="pkg:npm/demo@1"),
                vulnerability=scan.VulnerabilityDetails(
                    ecosystem="npm",
                    namespace="github:language:javascript",
                    fixed_versions=("2",),
                    lockfile_path="package-lock.json",
                ),
            ),
        ),
        provenance=(scan.ComponentVersion(kind="database", name="grype", sha256="f" * 64),),
    )
    platform = targets.OciPlatform(os="linux", architecture="arm64", variant="v8")
    image = _result(
        2,
        "trivy-image",
        targets.OciImageTarget(
            image=targets.OciImageRef(reference="test/app@sha256:" + "c" * 64), platform=platform
        ),
        scan.Coverage(unit="image", expected=1, checked=1, skipped=0, failed=0),
        outcome="completed",
        scanned_image=scan.ScannedImage(
            upstream_manifest_digest="sha256:" + "1" * 64,
            local_manifest_digest="sha256:" + "2" * 64,
            platform=platform,
        ),
        findings=(
            scan.Finding(
                finding_id=UUID(int=42),
                rule_id="FIXTURE-2",
                severity="low",
                location=scan.ImageLocation(layer_digest="3" * 64),
            ),
        ),
    )
    return RunReportProjection(
        run_id=RUN,
        project_id="demo",
        snapshot_id=SNAPSHOT,
        profile_id="project-analysis",
        profile_version=1,
        outcome="partial",
        results=(semgrep, config, sbom, image),
        omissions=(
            PlanOmission(
                step_key="lockfiles",
                target_kind="source_tree",
                requirement="required",
                reason_code="source_missing",
            ),
        ),
    )


async def test_maps_only_review_metadata_in_plan_order(projection: RunReportProjection) -> None:
    queries = FakeQueries(projection)
    reader: ReviewReportReader = ProjectScanReportReader(queries)
    report = await reader.get_report(RUN, PROJECTS)

    assert queries.calls == [(RUN, PROJECTS)]
    assert isinstance(report, review.ReviewReport)
    assert report.scan == review.ScanRef(
        project_id="demo",
        run_id=RUN,
        snapshot_id=SNAPSHOT,
        profile_id="project-analysis",
        profile_version=1,
    )
    assert report.outcome == "partial"
    assert report.omissions == (
        review.PlanOmission(
            step_key="lockfiles",
            target_kind="source_tree",
            requirement="required",
            reason_code="source_missing",
        ),
    )
    for source, execution in zip(projection.results, report.executions, strict=True):
        assert (execution.execution_id, execution.result_id, execution.attempt_id) == (
            source.execution_id,
            source.result_id,
            source.attempt_id,
        )
        assert (
            execution.analyzer_key,
            execution.target_id,
            execution.outcome,
            execution.reason_code,
        ) == (
            source.analyzer_key,
            source.target_id,
            source.outcome,
            source.reason_code,
        )
        assert execution.target.model_dump() == source.target.model_dump()
        assert execution.coverage.model_dump(exclude_defaults=True) == source.coverage.model_dump(
            exclude_defaults=True
        )
        assert [p.model_dump() for p in execution.provenance] == [
            p.model_dump() for p in source.provenance
        ]
        for finding, mapped in zip(source.findings, execution.findings, strict=True):
            assert mapped.ref == review.FindingRef(
                execution_id=source.execution_id,
                result_id=source.result_id,
                finding_id=finding.finding_id,
            )
            assert (mapped.rule_id, mapped.severity) == (finding.rule_id, finding.severity)
            assert mapped.location.model_dump() == finding.location.model_dump()
            if finding.vulnerability is not None:
                assert mapped.vulnerability is not None
                assert mapped.vulnerability.model_dump() == finding.vulnerability.model_dump()
            else:
                assert mapped.vulnerability is None
    semgrep, config, _, image = report.executions
    detail = semgrep.coverage_detail
    assert detail is not None
    assert detail.languages["python"].reasons["file_too_large"].sample_paths == ("src/large.py",)
    assert detail.policy_exclusions["excluded_by_policy"].sample_paths == ("src/vendor/tool.py",)
    assert config.coverage.has_full_counts and config.reason_code == LIMITATION
    assert image.scanned_image == review.ScannedImage(
        upstream_manifest_digest="sha256:" + "1" * 64,
        local_manifest_digest="sha256:" + "2" * 64,
        platform=review.OciPlatform(os="linux", architecture="arm64", variant="v8"),
    )
    wire = report.model_dump_json()
    assert review.ReviewReport.model_validate_json(wire) == report
    assert all(field not in wire for field in (PRIVATE, '"raw_output"', '"artifacts"'))
    assert all("step_key" not in entry for entry in report.model_dump()["executions"])
    with pytest.raises(ValidationError, match="extra_forbidden"):
        review.ReviewReport.model_validate(report.model_dump() | {"raw_output": PRIVATE})


@pytest.mark.parametrize("outcome", [None, "not_ready"])
async def test_preserves_query_outcomes(outcome: Literal["not_ready"] | None) -> None:
    queries = FakeQueries(outcome)

    assert await ProjectScanReportReader(queries).get_report(RUN, PROJECTS) is outcome
    assert queries.calls == [(RUN, PROJECTS)]


async def test_outside_project_is_indistinguishable_from_missing(
    projection: RunReportProjection,
) -> None:
    other = projection.model_copy(update={"project_id": "denied"})
    assert await ProjectScanReportReader(FakeQueries(other)).get_report(RUN, PROJECTS) is None


@pytest.mark.parametrize("mismatch", ["report_run", "result_run", "result_snapshot"])
async def test_invalid_identity_is_a_safe_error(
    projection: RunReportProjection, mismatch: str
) -> None:
    if mismatch == "report_run":
        invalid = projection.model_copy(update={"run_id": UUID(int=99)})
    else:
        changes = (
            {"run_id": UUID(int=99)} if mismatch == "result_run" else {"snapshot_id": "9" * 64}
        )
        result = projection.results[-1].model_copy(update=changes)
        invalid = projection.model_copy(update={"results": (*projection.results[:-1], result)})

    with pytest.raises(ReviewReportUnavailableError, match=r"^review_report_unavailable$"):
        await ProjectScanReportReader(FakeQueries(invalid)).get_report(RUN, PROJECTS)


@pytest.mark.parametrize("source", ["store", "projection"])
async def test_storage_and_invalid_metadata_errors_hide_input(
    projection: RunReportProjection, source: str
) -> None:
    if source == "store":
        queries = FakeQueries(RunStoreError(PRIVATE))
    else:
        invalid_result = projection.results[0].model_copy(update={"analyzer_key": " " + PRIVATE})
        queries = FakeQueries(projection.model_copy(update={"results": (invalid_result,)}))

    with pytest.raises(ReviewReportUnavailableError, match=r"^review_report_unavailable$") as exc:
        await ProjectScanReportReader(queries).get_report(RUN, PROJECTS)
    assert exc.value.__suppress_context__


@pytest.mark.parametrize("outcome", ["completed", "partial", "failed"])
async def test_marks_native_findings_from_result_identity(projection, outcome, caplog):
    ordinary = projection.results[0]
    (ordinary_finding,) = ordinary.findings
    # Deliberately use the same rule and location for the other analyzer.
    ordinary_finding = ordinary_finding.model_copy(update={"rule_id": "github-pat"})
    ordinary = ordinary.model_copy(update={"findings": (ordinary_finding,)})
    native = _result(
        5,
        "secret.betterleaks.v1",
        ordinary.target,
        scan.Coverage(
            unit="file",
            expected=2,
            checked={"completed": 2, "partial": 1, "failed": 0}[outcome],
            skipped=0,
            failed={"completed": 0, "partial": 1, "failed": 2}[outcome],
            reason_codes=() if outcome == "completed" else ("backend_error",),
        ),
        outcome=outcome,
        reason_code=None if outcome == "completed" else "backend_error",
        findings=()
        if outcome == "failed"
        else (ordinary_finding.model_copy(update={"finding_id": UUID(int=60)}),),
    )
    fingerprint = "hmac-sha256:synthetic:" + "a" * 64
    native = native.model_copy(update={"raw_output": f"{PRIVATE} {fingerprint}"})
    mixed = projection.model_copy(
        update={"results": (ordinary, native), "profile_id": "project-pilot"}
    )
    report = await ProjectScanReportReader(FakeQueries(mixed)).get_report(RUN, PROJECTS)

    assert isinstance(report, review.ReviewReport)
    ordinary_review, native_review = report.executions
    (ordinary_mapped,) = ordinary_review.findings
    assert ordinary_mapped.status is None and "status" not in ordinary_mapped.model_dump()
    assert native_review.outcome == native.outcome
    assert native_review.reason_code == native.reason_code
    assert native_review.coverage.model_dump(exclude_defaults=True) == native.coverage.model_dump(
        exclude_defaults=True
    )
    assert [finding.status for finding in native_review.findings] == (
        [] if outcome == "failed" else ["rule_match_not_validated"]
    )
    for source, execution in ((ordinary, ordinary_review), (native, native_review)):
        assert len(source.findings) == len(execution.findings)
        for finding, mapped in zip(source.findings, execution.findings, strict=True):
            assert (mapped.ref.execution_id, mapped.ref.result_id, mapped.ref.finding_id) == (
                source.execution_id,
                source.result_id,
                finding.finding_id,
            )
            assert mapped.location.model_dump() == finding.location.model_dump()
    assert review.ReviewReport.model_validate_json(report.model_dump_json()) == report

    def verify(group, excerpts):
        assert excerpts is None
        return (
            review.EvidenceVerdict(
                group_id=group.group_id,
                verdict="supported",
                rationale="Synthetic evidence",
                finding_refs=group.source_refs,
            ),
            review.RoleProvenance(
                role="evidence_verifier",
                provider="openrouter",
                prompt_version=1,
                requested_model_id="vendor/verifier",
            ),
        )

    def recommend(verdict, findings, summary):
        return (
            review.Recommendation(
                group_id=verdict.group_id,
                priority="low",
                action="Inspect the rule match",
                rationale="Synthetic recommendation",
                finding_refs=tuple(finding.ref for finding in findings),
            ),
            review.RoleProvenance(
                role="recommendation_writer",
                provider="openrouter",
                prompt_version=1,
                requested_model_id="vendor/writer",
            ),
        )

    source_reader = AsyncMock(spec=EvidenceReader)
    verifier = AsyncMock()
    verifier.verify.side_effect = verify
    writer = AsyncMock()
    writer.recommend.side_effect = recommend
    result = await ReviewWorkflow(verifier, writer, 2, source_reader).run(
        review.ReviewInput(
            review_id=UUID(int=99), report=report, workflow_version=1, data_mode="metadata_only"
        )
    )
    ordinary_report_refs = {
        review.FindingRef(
            execution_id=source.execution_id,
            result_id=source.result_id,
            finding_id=finding.finding_id,
        )
        for source in mixed.results
        for finding in source.findings
    }
    assert {
        ref for item in result.recommendations for ref in item.finding_refs
    } == ordinary_report_refs
    source_reader.read_excerpt.assert_not_awaited()
    if any(
        value in surface
        for value in (PRIVATE, fingerprint)
        for surface in (report.model_dump_json(), result.model_dump_json(), caplog.text)
    ):
        pytest.fail("Private data crossed the Review report boundary.", pytrace=False)
