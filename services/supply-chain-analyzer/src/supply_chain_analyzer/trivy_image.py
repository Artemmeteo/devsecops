"""Offline vulnerability scan of an OCI layout verified by the worker."""

import asyncio
import re
from dataclasses import dataclass
from math import ceil
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliRunner
from supply_chain_analyzer.models import (
    CoverageReason,
    PackageVulnerability,
    ScanCoverage,
    ScannerFailure,
    ScanReport,
    _Model,
)
from supply_chain_analyzer.oci_layout import VerifiedLayout
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.trivy_output import (
    InvalidTrivyReportError,
    TrivyResult,
    normalize_trivy_vulnerabilities,
    parse_trivy_report,
)


class TrivyImageSettings(_Model):
    executable: Path = Field(repr=False)
    cache_dir: Path = Field(repr=False)
    limits: CliLimits

    @field_validator("executable", "cache_dir")
    @classmethod
    def absolute_path(cls, path: Path) -> Path:
        if not path.is_absolute() or "\0" in str(path):
            raise ValueError("trivy_absolute_path_required")
        return path


_APP_COUNT = re.compile(rb"Number of language-specific files\tnum=([0-9]{1,9})")
_MISSING_DB = b"\tERROR\t[vulndb] The first run cannot skip downloading DB"


@dataclass(frozen=True)
class _Diagnostics:
    library_count: int | None
    scan_error: bool
    unsupported_os: bool
    parse_warning: bool


def _diagnostics(stderr: bytes) -> _Diagnostics:
    # v0.77.0 writes timestamp, level, message and structured fields separated by tabs.
    counts: list[int] = []
    scan_error = unsupported_os = parse_warning = False
    for line in stderr.splitlines():
        _, _, rest = line.partition(b"\t")
        level, _, message = rest.partition(b"\t")
        if level == b"INFO" and (match := _APP_COUNT.fullmatch(message)):
            counts.append(int(match[1]))
        if level == b"WARN" and message.startswith(b"Unsupported os\t"):
            unsupported_os = True
        if level == b"WARN" and b"failed to parse" in message.lower():
            parse_warning = True
        if level in {b"ERROR", b"FATAL"}:
            scan_error = True
    return _Diagnostics(
        counts[0] if len(counts) == 1 else None, scan_error, unsupported_os, parse_warning
    )


@dataclass(frozen=True)
class _Inventory:
    confirmed: bool
    findings: tuple[PackageVulnerability, ...]


def _inventory(row: TrivyResult) -> _Inventory:
    findings = normalize_trivy_vulnerabilities(row)
    if row.packages is None:
        # Valid vulnerability rows still give positive evidence of a match.
        return _Inventory(False, findings)
    package_keys = {(pkg.name, pkg.installed_version) for pkg in row.packages}
    matched = tuple(
        item for item in findings if (item.package_name, item.installed_version) in package_keys
    )
    return _Inventory(len(matched) == len(findings), matched)


def _inspect(
    stdout: bytes, stderr: bytes, input_ref: str, config_digest: str
) -> ScanReport | ScannerFailure:
    report = parse_trivy_report(stdout)
    if (
        report.artifact_type != "container_image"
        or report.engine is None
        or report.artifact_name != input_ref
        or report.metadata.image_id != config_digest
    ):
        raise InvalidTrivyReportError("invalid_report")

    diagnostics = _diagnostics(stderr)
    os_rows: list[tuple[str, _Inventory]] = []
    libraries: list[_Inventory] = []
    for row in report.results or ():
        if not row.package_type or row.category not in {"os-pkgs", "lang-pkgs"}:
            raise InvalidTrivyReportError("invalid_report")
        if row.category == "os-pkgs":
            os_rows.append((row.package_type, _inventory(row)))
        else:
            libraries.append(_inventory(row))

    inventories = [*(inventory for _, inventory in os_rows), *libraries]
    findings = tuple(finding for inventory in inventories for finding in inventory.findings)
    detected_os = report.metadata.os
    os_inventory = (
        detected_os is not None
        and detected_os.family not in {"", "none"}
        and bool(detected_os.name)
        and len(os_rows) == 1
        and os_rows[0][0] == detected_os.family
        and os_rows[0][1].confirmed
    )
    library_inventory = len(libraries) == diagnostics.library_count and all(
        row.confirmed for row in libraries
    )
    if not (library_inventory or any(row.confirmed for row in inventories) or findings):
        return ScannerFailure(category="permanent", code="invalid_report")

    reasons: list[CoverageReason] = []
    if detected_os is not None and detected_os.end_of_support:
        reasons.append("image_os_eol")
    if diagnostics.unsupported_os:
        reasons.append("image_os_unsupported")
    elif not os_inventory:
        reasons.append("image_os_unverified")
    if not library_inventory or diagnostics.parse_warning:
        reasons.append("image_library_unverified")
    if diagnostics.scan_error:
        reasons.append("image_scan_unverified")

    outcome: Literal["partial", "completed"] = "partial" if reasons else "completed"
    return ScanReport(
        outcome=outcome,
        coverage=ScanCoverage(
            unit="image",
            expected=1,
            checked=0 if reasons else 1,
            skipped=0,
            failed=1 if reasons else 0,
            reason_codes=tuple(reasons),
        ),
        findings=findings,
    )


def trivy_image_arguments(
    executable: Path, cache_dir: Path, limits: CliLimits, input_ref: str
) -> tuple[str, ...]:
    return (
        str(executable),
        "image",
        "--input",
        input_ref,
        "--config",
        str(RUNTIME / "trivy.yaml"),
        "--ignorefile",
        "",
        "--ignore-policy",
        "",
        "--scanners",
        "vuln",
        "--pkg-types",
        "os,library",
        "--format",
        "json",
        "--list-all-pkgs",
        "--offline-scan",
        "--sbom-sources",
        "",
        "--vex",
        "",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-vex-repo-update",
        "--skip-check-update",
        "--skip-version-check",
        "--disable-telemetry",
        "--cache-dir",
        str(cache_dir),
        "--cache-backend",
        "memory",
        "--no-progress",
        "--exit-code",
        "0",
        "--parallel",
        "1",
        "--timeout",
        f"{ceil(limits.timeout_seconds) + 1}s",
    )


class TrivyImageScanner:
    def __init__(self, runner: CliRunner, settings: TrivyImageSettings) -> None:
        self._runner = runner
        self._settings = settings

    async def scan(self, image: VerifiedLayout) -> ScanReport | ScannerFailure:
        if not image.path.is_absolute() or "\0" in str(image.path):
            return ScannerFailure(category="permanent", code="invalid_input")
        input_ref = f".@{image.local_digest}"
        settings = self._settings
        limits = settings.limits
        argv = trivy_image_arguments(settings.executable, settings.cache_dir, limits, input_ref)
        try:
            async with asyncio.timeout(limits.timeout_seconds):
                output = await self._runner.run(argv, cwd=image.path, limits=limits)
        except TimeoutError:
            return ScannerFailure(category="temporary", code="cli_timeout")
        except OSError:
            return ScannerFailure(category="permanent", code="cli_unavailable")
        if isinstance(output, ScannerFailure):
            return output
        if (
            len(output.stdout) > limits.max_stdout_bytes
            or len(output.stderr) > limits.max_stderr_bytes
        ):
            return ScannerFailure(category="permanent", code="cli_output_limit")
        if output.exit_code != 0:
            if any(line.endswith(_MISSING_DB) for line in output.stderr.splitlines()):
                return ScannerFailure(category="temporary", code="database_unavailable")
            return ScannerFailure(category="permanent", code="cli_exit")
        try:
            return await asyncio.to_thread(
                _inspect, output.stdout, output.stderr, input_ref, image.config_digest
            )
        except InvalidTrivyReportError:
            return ScannerFailure(category="permanent", code="invalid_report")
