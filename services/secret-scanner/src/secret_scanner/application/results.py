from typing import Literal

from secret_scanner.domain.models import (
    BackendIdentity,
    FileCoverage,
    Finding,
    ScanCoverage,
    ScanResult,
    scan_status,
)


def scan_result(
    request_id: str,
    coverage: tuple[FileCoverage, ...],
    findings: tuple[Finding, ...],
    identity: BackendIdentity,
    duration_ms: float,
) -> ScanResult:
    status = scan_status(coverage)
    reasons = {file.reason for file in coverage}
    warnings: list[Literal["incomplete_scan", "backend_unavailable", "resource_limit"]] = []
    if status != "completed":
        warnings.append("incomplete_scan")
    if "resource_limit" in reasons:
        warnings.append("resource_limit")
    if reasons & {"backend_error", "timeout"}:
        warnings.append("backend_unavailable")
    return ScanResult(
        request_id=request_id,
        status=status,
        findings=findings,
        coverage=ScanCoverage(files=coverage),
        warnings=tuple(warnings),
        duration_ms=duration_ms,
        backend=identity,
    )
