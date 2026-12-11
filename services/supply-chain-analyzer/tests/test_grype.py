import asyncio
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliResult
from supply_chain_analyzer.grype import GrypeSbomScanner, GrypeSettings
from supply_chain_analyzer.models import ScannerFailure, ScanReport
from supply_chain_analyzer.sbom import CYCLONEDX, SPDX

_FIXTURES = Path(__file__).parent / "fixtures" / "sbom"
_COMPONENTS = [
    {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
    {"type": "library", "name": "example", "version": "1.0", "purl": "pkg:pypi/example@1.0"},
]
_MATCH = {
    "artifact": dict(_COMPONENTS[0], type="npm"),
    "vulnerability": {
        "id": "GHSA-35jh-r3h4-6jhm",
        "namespace": "github:language:javascript",
        "severity": "High",
        "fix": {"versions": ["4.17.21"]},
        "urls": ["private-source"],
    },
}


class Runner:
    def __init__(self) -> None:
        self.observed: list[dict[str, str]] | None = _COMPONENTS
        self.matches: Sequence[Mapping[str, object]] = [_MATCH]
        self.error = b""
        self.other_source = False

    def _output(self, argv: Sequence[str], cwd: Path) -> CliResult:
        target = cwd / "input.json"
        assert target.stat().st_mode & 0o077 == 0
        assert list(argv[1:]) == [
            "--config",
            str(cwd / "config.json"),
            f"sbom:{target}",
            "-o",
            "json",
            "-o",
            "cyclonedx-json=inventory.json",
        ]
        config = json.loads((cwd / "config.json").read_bytes())
        assert not config["db"]["auto-update"] and config["db"]["validate-age"]
        assert not config["check-for-app-update"] and not config["external-sources"]["enable"]
        assert config["ignore"] == config["exclude"] == config["vex-documents"] == []
        if self.error:
            return CliResult(exit_code=1, stdout=b"private-source", stderr=self.error)
        if self.observed is not None:
            (cwd / "inventory.json").write_text(
                json.dumps(
                    {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": self.observed}
                )
            )
        document = {
            "descriptor": {"name": "grype", "version": "0.122.1"},
            "source": {
                "type": "sbom-file",
                "target": "foreign" if self.other_source else str(target),
            },
            "matches": self.matches,
        }
        return CliResult(exit_code=0, stdout=json.dumps(document).encode(), stderr=b"")

    async def run(self, argv: Sequence[str], *, cwd: Path, limits: CliLimits) -> CliResult:
        return await asyncio.to_thread(self._output, argv, cwd)


@pytest.fixture
def settings(tmp_path: Path) -> GrypeSettings:
    return GrypeSettings(
        executable=tmp_path / "grype",
        db_dir=tmp_path / "db",
        staging_root=tmp_path,
        limits=CliLimits(timeout_seconds=10, max_stdout_bytes=20_000, max_stderr_bytes=2048),
    )


@pytest.mark.parametrize(("file", "media"), [("spdx.json", SPDX), ("cyclonedx.json", CYCLONEDX)])
def test_import_and_advisory_are_tied_to_input(
    settings: GrypeSettings, file: str, media: str
) -> None:
    scanner = GrypeSbomScanner(Runner(), settings)
    result = asyncio.run(scanner.scan(_FIXTURES / file, media_type=media))
    assert isinstance(result, ScanReport) and result.outcome == "completed"
    assert (result.coverage.unit, result.coverage.checked) == ("package", 2)
    (finding,) = result.findings
    assert (
        finding.vulnerability_id,
        finding.namespace,
        finding.severity,
        finding.fixed_versions,
    ) == ("GHSA-35jh-r3h4-6jhm", "github:language:javascript", "high", ("4.17.21",))
    assert "private-source" not in repr(result)
    assert finding.title is None and finding.description is None
    assert not list(settings.staging_root.iterdir())


@pytest.mark.parametrize(
    ("duplicate_description", "expected"),
    [
        (None, "Advisory\ntext"),
        ("Advisory\ntext", "Advisory\ntext"),
        ("Conflicting description", None),
        ("invalid\ttext", "Advisory\ntext"),
        ({"description": "invalid"}, "Advisory\ntext"),
        ("é" * 1201, "Advisory\ntext"),
    ],
)
def test_deduplicates_by_original_fields_in_first_seen_order(
    settings: GrypeSettings, duplicate_description: object, expected: str | None
) -> None:
    runner = Runner()
    advisory = _MATCH["vulnerability"]
    first = _MATCH | {"vulnerability": advisory | {"description": "  Advisory\r\ntext  "}}
    distinct = _MATCH | {
        "vulnerability": advisory | {"fix": {"versions": ["4.18.0"]}, "description": "Other fix"}
    }
    duplicate = _MATCH | {"vulnerability": advisory | {"description": duplicate_description}}
    runner.matches = [first, distinct, duplicate]

    result = asyncio.run(GrypeSbomScanner(runner, settings).scan(_FIXTURES / "spdx.json"))

    assert isinstance(result, ScanReport) and result.outcome == "completed"
    assert (result.coverage.expected, result.coverage.checked, result.coverage.reason_codes) == (
        2,
        2,
        (),
    )
    assert [(item.purl, item.fixed_versions, item.description) for item in result.findings] == [
        ("pkg:npm/lodash@4.17.20", ("4.17.21",), expected),
        ("pkg:npm/lodash@4.17.20", ("4.18.0",), "Other fix"),
    ]
    assert all(item.title is None for item in result.findings)
    assert ("description" in result.findings[0].model_dump()) == (expected is not None)


@pytest.mark.parametrize(
    ("observed", "checked"), [(_COMPONENTS, 2), (_COMPONENTS[:1], 1), (None, 0)]
)
def test_clean_scan_counts_only_confirmed_imports(
    settings: GrypeSettings, observed: list[dict[str, str]] | None, checked: int
) -> None:
    runner = Runner()
    runner.matches = []
    runner.observed = observed
    result = asyncio.run(GrypeSbomScanner(runner, settings).scan(_FIXTURES / "spdx.json"))
    assert isinstance(result, ScanReport)
    assert result.coverage.checked == checked and result.findings == ()
    assert result.outcome == ("completed" if checked == 2 else "partial")
    assert result.coverage.reason_codes == (() if checked == 2 else ("sbom_coverage_unverified",))


def test_matches_without_inventory_keep_evidence(settings: GrypeSettings) -> None:
    runner = Runner()
    runner.observed = None
    result = asyncio.run(GrypeSbomScanner(runner, settings).scan(_FIXTURES / "spdx.json"))
    assert isinstance(result, ScanReport) and result.outcome == "partial"
    assert len(result.findings) == 1 and result.coverage.checked == 0


@pytest.mark.parametrize("detail", [b"database does not exist", b"database was built 200h ago"])
def test_unusable_database_returns_safe_failure(settings: GrypeSettings, detail: bytes) -> None:
    runner = Runner()
    runner.error = b"ERROR failed to load vulnerability db: " + detail + b" private-source"
    result = asyncio.run(GrypeSbomScanner(runner, settings).scan(_FIXTURES / "spdx.json"))
    assert result == ScannerFailure(category="temporary", code="database_unavailable")


def test_foreign_source_is_rejected(settings: GrypeSettings) -> None:
    runner = Runner()
    runner.other_source = True
    result = asyncio.run(GrypeSbomScanner(runner, settings).scan(_FIXTURES / "spdx.json"))
    assert result == ScannerFailure(category="permanent", code="invalid_report")
