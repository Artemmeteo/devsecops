from typing import Literal

from secret_scanner.domain.models import (
    BackendIdentity,
    FileCoverage,
    Finding,
    ScanCoverage,
    ScanResult,
)


def scan_result(
    request_id: str,
    coverage: tuple[FileCoverage, ...],
    findings: tuple[Finding, ...],
    identity: BackendIdentity,
    duration_ms: float,
) -> ScanResult:
    scanned = sum(file.status == "scanned" for file in coverage)
    status: Literal["completed", "partial", "failed"] = (
        "completed" if scanned == len(coverage) else "partial" if scanned else "failed"
    )
    return ScanResult(
        request_id=request_id,
        status=status,
        findings=findings,
        coverage=ScanCoverage(files=coverage),
        warnings=() if status == "completed" else ("incomplete_scan",),
        duration_ms=duration_ms,
        backend=identity,
    )
