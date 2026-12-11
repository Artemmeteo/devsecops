from typing import Literal, assert_never
from uuid import UUID

from pydantic import ValidationError

from agenticsec.project_runs import results as scan
from agenticsec.project_runs import targets
from agenticsec.project_runs.port import RunStoreError
from agenticsec.project_runs.project_pilot_profile import BETTERLEAKS_STEP
from agenticsec.project_runs.queries import RunQueries, RunReportProjection
from project_review import models as review
from project_review.application.ports import ReviewReportUnavailableError


class ProjectScanReportReader:
    def __init__(self, queries: RunQueries) -> None:
        self._queries = queries

    async def get_report(
        self, run_id: UUID, allowed_projects: frozenset[str]
    ) -> review.ReviewReport | Literal["not_ready"] | None:
        try:
            report = await self._queries.get_report(run_id, allowed_projects)
        except RunStoreError:
            raise ReviewReportUnavailableError() from None

        if report is None or report == "not_ready":
            return report
        if report.project_id not in allowed_projects:
            return None
        if report.run_id != run_id or any(
            result.run_id != report.run_id or result.snapshot_id != report.snapshot_id
            for result in report.results
        ):
            raise ReviewReportUnavailableError()

        try:
            return _review_report(report)
        except ValidationError:
            raise ReviewReportUnavailableError() from None


def _review_report(report: RunReportProjection) -> review.ReviewReport:
    return review.ReviewReport(
        scan=review.ScanRef(
            project_id=report.project_id,
            run_id=report.run_id,
            snapshot_id=report.snapshot_id,
            profile_id=report.profile_id,
            profile_version=report.profile_version,
        ),
        outcome=report.outcome,
        executions=tuple(_execution(result) for result in report.results),
        omissions=tuple(
            review.PlanOmission(
                step_key=omission.step_key,
                target_kind=omission.target_kind,
                requirement=omission.requirement,
                reason_code=omission.reason_code,
            )
            for omission in report.omissions
        ),
    )


def _execution(result: scan.AnalyzerResult) -> review.ReviewExecution:
    coverage = result.coverage
    detail = result.coverage_detail
    image = result.scanned_image
    return review.ReviewExecution(
        execution_id=result.execution_id,
        result_id=result.result_id,
        attempt_id=result.attempt_id,
        analyzer_key=result.analyzer_key,
        target_id=result.target_id,
        target=_target(result.target),
        outcome=result.outcome,
        reason_code=result.reason_code,
        coverage=review.Coverage(
            unit=coverage.unit,
            expected=coverage.expected,
            checked=coverage.checked,
            skipped=coverage.skipped,
            failed=coverage.failed,
            reason_codes=coverage.reason_codes,
            limitations=coverage.limitations,
        ),
        coverage_detail=_coverage_detail(detail) if detail is not None else None,
        findings=tuple(_finding(finding, result) for finding in result.findings),
        provenance=tuple(
            review.ComponentVersion(
                kind=entry.kind, name=entry.name, version=entry.version, sha256=entry.sha256
            )
            for entry in result.provenance
        ),
        scanned_image=review.ScannedImage(
            upstream_manifest_digest=image.upstream_manifest_digest,
            local_manifest_digest=image.local_manifest_digest,
            platform=_platform(image.platform),
        )
        if image is not None
        else None,
    )


def _platform(platform: targets.OciPlatform) -> review.OciPlatform:
    return review.OciPlatform(
        os=platform.os, architecture=platform.architecture, variant=platform.variant
    )


def _target(target: targets.AnalyzerTarget) -> review.AnalyzerTarget:
    match target:
        case targets.SourceTreeTarget():
            return review.SourceTreeTarget(root=target.root)
        case targets.SbomTarget():
            return review.SbomTarget(blob_sha256=target.blob_sha256, media_type=target.media_type)
        case targets.OciImageTarget():
            return review.OciImageTarget(
                image=review.OciImageRef(reference=target.image.reference),
                platform=_platform(target.platform),
            )
    assert_never(target)


def _finding(finding: scan.Finding, result: scan.AnalyzerResult) -> review.ReviewFinding:
    vulnerability = finding.vulnerability
    context = finding.context
    return review.ReviewFinding(
        ref=review.FindingRef(
            execution_id=result.execution_id,
            result_id=result.result_id,
            finding_id=finding.finding_id,
        ),
        rule_id=finding.rule_id,
        severity=finding.severity,
        status=(
            "rule_match_not_validated"
            if result.analyzer_key == BETTERLEAKS_STEP.analyzer_key
            else None
        ),
        location=_location(finding.location),
        vulnerability=review.VulnerabilityDetails(
            ecosystem=vulnerability.ecosystem,
            namespace=vulnerability.namespace,
            fixed_versions=vulnerability.fixed_versions,
            lockfile_path=vulnerability.lockfile_path,
            layer_digest=vulnerability.layer_digest,
        )
        if vulnerability is not None
        else None,
        context=review.FindingContext(
            origin=context.origin,
            title=context.title,
            description=context.description,
            remediation=context.remediation,
        )
        if context is not None
        else None,
    )


def _location(
    location: scan.FileLocation | scan.PackageLocation | scan.ImageLocation,
) -> review.FileLocation | review.PackageLocation | review.ImageLocation:
    match location:
        case scan.FileLocation():
            return review.FileLocation(
                path=location.path, start_line=location.start_line, end_line=location.end_line
            )
        case scan.PackageLocation():
            return review.PackageLocation(
                name=location.name, version=location.version, purl=location.purl
            )
        case scan.ImageLocation():
            return review.ImageLocation(layer_digest=location.layer_digest)
    assert_never(location)


def _coverage_reasons(
    reasons: dict[str, scan.CoverageReason],
) -> dict[str, review.CoverageReason]:
    return {
        code: review.CoverageReason(count=reason.count, sample_paths=reason.sample_paths)
        for code, reason in reasons.items()
    }


def _coverage_detail(detail: scan.FileCoverageDetail) -> review.FileCoverageDetail:
    return review.FileCoverageDetail(
        languages={
            language: review.LanguageFileCoverage(
                expected=counts.expected,
                checked=counts.checked,
                skipped=counts.skipped,
                failed=counts.failed,
                reasons=_coverage_reasons(counts.reasons),
            )
            for language, counts in detail.languages.items()
        },
        policy_exclusions=_coverage_reasons(detail.policy_exclusions),
    )
