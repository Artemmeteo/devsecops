import asyncio
import json
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from oci_samples import ARM, manifest, resolved, write_layout

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliResult, ImageScanner
from supply_chain_analyzer.models import ScannerFailure, ScanReport
from supply_chain_analyzer.oci_layout import VerifiedLayout, verify_local_layout
from supply_chain_analyzer.oci_manifest import DOCKER_MANIFEST
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.trivy_image import TrivyImageScanner, TrivyImageSettings

_FIXTURE = Path(__file__).parent / "fixtures" / "trivy" / "image-scan.json"


class Runner:
    def __init__(self, result: CliResult | ScannerFailure) -> None:
        self.result = result
        self.calls: list[tuple[tuple[str, ...], Path, CliLimits]] = []

    async def run(
        self, argv: Sequence[str], *, cwd: Path, limits: CliLimits
    ) -> CliResult | ScannerFailure:
        self.calls.append((tuple(argv), cwd, limits))
        return self.result


@pytest.fixture
def layout(tmp_path: Path) -> VerifiedLayout:
    path = tmp_path / "layout"
    write_layout(path, manifest())
    return verify_local_layout(path, resolved(manifest(DOCKER_MANIFEST)), ARM)


@pytest.fixture
def settings(tmp_path: Path) -> TrivyImageSettings:
    return TrivyImageSettings(
        executable=Path("/worker/bin/trivy"),
        cache_dir=tmp_path / "db-cache",
        limits=CliLimits(timeout_seconds=10, max_stdout_bytes=64000, max_stderr_bytes=4096),
    )


def cli_report(case: str, layout: VerifiedLayout) -> CliResult:
    fixture = json.loads(_FIXTURE.read_bytes())[case]
    report = fixture["report"]
    report["ArtifactName"] = f".@{layout.local_digest}"
    report["Metadata"]["ImageID"] = layout.config_digest
    return CliResult(
        exit_code=0, stdout=json.dumps(report).encode(), stderr=fixture["stderr"].encode()
    )


def scan(
    runner: Runner, settings: TrivyImageSettings, layout: VerifiedLayout
) -> ScanReport | ScannerFailure:
    scanner: ImageScanner = TrivyImageScanner(runner, settings)
    return asyncio.run(scanner.scan(layout))


def test_scans_os_and_application_with_offline_runner(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REGISTRY_AUTH_FILE", "/worker/skopeo/auth.json")
    monkeypatch.setenv("CONTAINERS_REGISTRIES_CONF", "/worker/skopeo/registries.conf")
    monkeypatch.setenv("HTTPS_PROXY", "https://registry.example")
    monkeypatch.setenv("TRIVY_SBOM_SOURCES", "rekor")
    runner = Runner(cli_report("mixed", layout))
    result = scan(runner, settings, layout)
    assert isinstance(result, ScanReport)
    assert result.outcome == "completed" and result.coverage.checked == 1
    assert {(f.package_name, f.ecosystem) for f in result.findings} == {
        ("libssl3", "debian"),
        ("lodash", "node-pkg"),
    }
    assert all(f.lockfile_path is None for f in result.findings)
    [(argv, cwd, limits)] = runner.calls
    assert cwd == layout.path and limits == settings.limits
    assert layout.local_digest != layout.upstream_digest
    assert argv[:2] == (str(settings.executable), "image")
    for option, value in {
        "--input": f".@{layout.local_digest}",
        "--scanners": "vuln",
        "--pkg-types": "os,library",
        "--format": "json",
        "--config": str(RUNTIME / "trivy.yaml"),
        "--vex": "",
        "--sbom-sources": "",
        "--cache-dir": str(settings.cache_dir),
        "--ignorefile": "",
    }.items():
        assert argv[argv.index(option) + 1] == value
    assert {
        "--offline-scan",
        "--list-all-pkgs",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-vex-repo-update",
        "--skip-check-update",
        "--disable-telemetry",
    } <= set(argv)
    assert not any(
        term in " ".join(argv)
        for term in (
            "registry.example",
            "skopeo",
            "rekor",
            "auth.json",
            "REGISTRY_AUTH_FILE",
            "CONTAINERS_REGISTRIES_CONF",
            "HTTPS_PROXY",
        )
    )


@pytest.mark.parametrize(
    ("case", "checked", "reasons", "count"),
    [
        ("clean", 1, (), 0),
        ("eol", 0, ("image_os_eol",), 0),
        ("unknown", 0, ("image_os_unverified",), 1),
    ],
)
def test_coverage_for_clean_eol_and_unknown_os(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
    case: str,
    checked: int,
    reasons: tuple[str, ...],
    count: int,
) -> None:
    result = scan(Runner(cli_report(case, layout)), settings, layout)
    assert isinstance(result, ScanReport)
    assert result.outcome == ("completed" if checked else "partial")
    assert result.coverage.unit == "image"
    assert (result.coverage.expected, result.coverage.checked, result.coverage.failed) == (
        1,
        checked,
        1 - checked,
    )
    assert result.coverage.reason_codes == reasons
    assert len(result.findings) == count
    assert ScanReport.model_validate_json(result.model_dump_json()) == result


def test_missing_library_inventory_preserves_confirmed_os_findings(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
) -> None:
    fixture = cli_report("mixed", layout)
    data = json.loads(fixture.stdout)
    del data["Results"][1]["Packages"]
    result = scan(
        Runner(fixture.model_copy(update={"stdout": json.dumps(data).encode()})), settings, layout
    )
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert (result.coverage.expected, result.coverage.checked) == (1, 0)
    assert result.coverage.reason_codes == ("image_library_unverified",)
    assert {f.package_name for f in result.findings} == {"libssl3", "lodash"}


def test_unsupported_os_preserves_library_results(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
) -> None:
    fixture = cli_report("unknown", layout)
    data = json.loads(fixture.stdout)
    data["Metadata"]["OS"] = {"Family": "unknown", "Name": "1"}
    output = fixture.model_copy(
        update={
            "stdout": json.dumps(data).encode(),
            "stderr": fixture.stderr
            + b"2026-12-04T00:00:00Z\tWARN\tUnsupported os\tfamily=unknown\n",
        }
    )
    result = scan(Runner(output), settings, layout)
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert result.coverage.reason_codes == ("image_os_unsupported",)
    assert [f.package_name for f in result.findings] == ["lodash"]


def test_eol_keeps_confirmed_os_findings(
    settings: TrivyImageSettings, layout: VerifiedLayout
) -> None:
    fixture = cli_report("mixed", layout)
    data = json.loads(fixture.stdout)
    data["Metadata"]["OS"]["EOSL"] = True
    output = fixture.model_copy(update={"stdout": json.dumps(data).encode()})
    result = scan(Runner(output), settings, layout)
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert result.coverage.reason_codes == ("image_os_eol",)
    assert {f.package_name for f in result.findings} == {"libssl3", "lodash"}


def test_missing_os_metadata_preserves_findings_and_marks_os_unverified(
    settings: TrivyImageSettings, layout: VerifiedLayout
) -> None:
    fixture = cli_report("mixed", layout)
    data = json.loads(fixture.stdout)
    del data["Metadata"]["OS"]
    output = fixture.model_copy(update={"stdout": json.dumps(data).encode()})
    result = scan(Runner(output), settings, layout)
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert result.coverage.reason_codes == ("image_os_unverified",)
    assert {f.package_name for f in result.findings} == {"libssl3", "lodash"}


def test_missing_analysis_evidence_and_unrelated_reports_are_rejected(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
) -> None:
    fixture = cli_report("clean", layout)
    data = json.loads(fixture.stdout)
    for invalid in (
        b"{}",
        b"private text",
        json.dumps(data | {"Results": []}).encode(),
        json.dumps(data | {"ArtifactName": "https://registry.example/private"}).encode(),
        json.dumps(data | {"Metadata": {"ImageID": layout.upstream_digest}}).encode(),
    ):
        result = scan(Runner(CliResult(exit_code=0, stdout=invalid, stderr=b"")), settings, layout)
        assert result == ScannerFailure(category="permanent", code="invalid_report")


def test_clean_os_without_library_evidence_is_partial(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
) -> None:
    fixture = cli_report("clean", layout).model_copy(update={"stderr": b""})
    result = scan(Runner(fixture), settings, layout)
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert (result.coverage.expected, result.coverage.checked) == (1, 0)
    assert result.coverage.reason_codes == ("image_library_unverified",)
    assert not result.findings


@pytest.mark.parametrize(
    ("output", "category", "code"),
    [
        (
            CliResult(exit_code=1, stdout=b"private source", stderr=b"private diagnostics"),
            "permanent",
            "cli_exit",
        ),
        (
            CliResult(
                exit_code=1,
                stdout=b"",
                stderr=(
                    b"2026-12-04T00:00:00Z\tERROR\t"
                    b"[vulndb] The first run cannot skip downloading DB\n"
                ),
            ),
            "temporary",
            "database_unavailable",
        ),
        (CliResult(exit_code=0, stdout=b"x" * 64001, stderr=b""), "permanent", "cli_output_limit"),
        (CliResult(exit_code=0, stdout=b"", stderr=b"x" * 4097), "permanent", "cli_output_limit"),
        (ScannerFailure(category="temporary", code="cli_timeout"), "temporary", "cli_timeout"),
    ],
)
def test_cli_errors_return_only_safe_contract_fields(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
    output: CliResult | ScannerFailure,
    category: str,
    code: str,
) -> None:
    result = scan(Runner(output), settings, layout)
    assert isinstance(result, ScannerFailure)
    assert (result.category, result.code) == (category, code)
    assert set(result.model_dump()) == {"category", "code"}


@pytest.mark.parametrize(
    "error", [TimeoutError("private"), OSError("private"), asyncio.CancelledError()]
)
def test_runner_exceptions_do_not_expose_details_or_swallow_cancellation(
    settings: TrivyImageSettings,
    layout: VerifiedLayout,
    error: BaseException,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = Runner(CliResult(exit_code=0, stdout=b"", stderr=b""))
    monkeypatch.setattr(runner, "run", AsyncMock(side_effect=error))
    if isinstance(error, asyncio.CancelledError):
        with pytest.raises(asyncio.CancelledError):
            scan(runner, settings, layout)
    else:
        result = scan(runner, settings, layout)
        assert isinstance(result, ScannerFailure)
        assert result.code == (
            "cli_timeout" if isinstance(error, TimeoutError) else "cli_unavailable"
        )
        assert "private" not in repr(result)
