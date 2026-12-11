import asyncio
import json
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliRunner
from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.local_files import InputLimitError, read_bounded_file
from supply_chain_analyzer.models import (
    AdvisoryDescription,
    PackageVulnerability,
    ScanCoverage,
    ScannerFailure,
    ScanReport,
    _Model,
    unique_advisory_text,
)
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.sbom import (
    MAX_BYTES,
    Component,
    SbomInventory,
    component,
    inspect_sbom,
    read_grype_inventory,
)

_SUPPORTED = frozenset(
    {
        "npm",
        "pypi",
        "gem",
        "golang",
        "cargo",
        "maven",
        "nuget",
        "composer",
        "deb",
        "rpm",
        "apk",
        "hex",
        "pub",
        "githubactions",
        "swift",
    }
)


class GrypeSettings(_Model):
    executable: Path
    db_dir: Path
    staging_root: Path
    limits: CliLimits

    @field_validator("executable", "db_dir", "staging_root")
    @classmethod
    def absolute_path(cls, path: Path) -> Path:
        if not path.is_absolute() or "\0" in str(path):
            raise ValueError("absolute_path_required")
        return path


class _Wire(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)


class _Descriptor(_Wire):
    name: Literal["grype"]
    version: Literal["0.122.1"]


class _Artifact(_Wire):
    name: str
    version: str
    type: str
    purl: str = ""


class _Fix(_Wire):
    versions: list[str] | None = None


class _Advisory(_Wire):
    id: str
    namespace: str
    severity: str
    fix: _Fix
    description: AdvisoryDescription = None


class _Match(_Wire):
    vulnerability: _Advisory
    artifact: _Artifact


class _Source(_Wire):
    type: Literal["sbom-file"]
    target: str = Field(repr=False)


class _Report(_Wire):
    source: _Source
    descriptor: _Descriptor
    matches: list[_Match] = Field(max_length=100_000)


def _ecosystem(item: Component) -> str:
    return item.purl[4:].partition("/")[0] if item.purl else ""


def _reconcile(
    expected: SbomInventory, observed: SbomInventory | None, report: _Report
) -> ScanReport:
    # Coverage units are distinct input identities. A wildcard or missing version
    # remains a gap even if Grype emits a package with a similar name.
    identities = {item for item in expected.components if item.eligible}
    candidates: defaultdict[tuple[str | None, str | None], set[Component]] = defaultdict(set)
    for item in identities:
        candidates[item.name, item.version].add(item)

    def locate(item: Component) -> Component | None:
        if not item.eligible:
            return None
        options = candidates.get((item.name, item.version), set())
        if item in options:
            return item
        if len(options) == 1:
            (candidate,) = options
            if candidate.purl is None:
                return candidate
        return None

    checked: set[Component] = set()
    for item in observed.components if observed else ():
        origin = locate(item)
        if origin is not None and _ecosystem(item) in _SUPPORTED:
            checked.add(origin)

    descriptions: defaultdict[PackageVulnerability, list[str | None]] = defaultdict(list)
    for match in report.matches:
        artifact, advisory = match.artifact, match.vulnerability
        item = component(artifact.name, artifact.version, artifact.purl or None)
        if locate(item) is None:
            raise ValueError("unmapped_match")
        finding = PackageVulnerability.model_validate(
            {
                "vulnerability_id": advisory.id,
                "severity": advisory.severity.lower(),
                "namespace": advisory.namespace,
                "package_name": artifact.name,
                "installed_version": artifact.version,
                "purl": item.purl,
                "ecosystem": _ecosystem(item) or None,
                "fixed_versions": tuple(sorted(set(advisory.fix.versions or ()))),
            }
        )
        descriptions[finding].append(advisory.description)
    count = len(identities) + sum(not item.eligible for item in expected.components)
    gap = count - len(checked)
    coverage = ScanCoverage(
        unit="package",
        expected=count,
        checked=len(checked),
        skipped=gap,
        failed=0,
        reason_codes=("sbom_coverage_unverified",) if gap else (() if count else ("no_targets",)),
    )
    return ScanReport(
        outcome="partial" if gap else ("completed" if count else "skipped"),
        coverage=coverage,
        findings=tuple(
            finding.model_copy(update={"description": unique_advisory_text(values)})
            for finding, values in descriptions.items()
        ),
    )


def _prepare(work: Path, raw: bytes, db_dir: Path) -> None:
    config = json.loads((RUNTIME / "grype.json").read_bytes())
    config["db"]["cache-dir"] = str(db_dir)
    # The containing directory is private (0700).
    target = work / "input.json"
    target.touch(mode=0o600, exist_ok=False)
    target.write_bytes(raw)
    (work / "config.json").write_text(json.dumps(config))


def _finish(raw: bytes, work: Path, limit: int, expected: SbomInventory) -> ScanReport:
    report = _Report.model_validate(decode_json(raw))
    if report.source.target != str(work / "input.json"):
        raise ValueError("wrong_sbom_source")
    try:
        inventory = read_bounded_file(work, Path("inventory.json"), limit)
    except FileNotFoundError:
        observed = None
    else:
        observed = read_grype_inventory(inventory)
    return _reconcile(expected, observed, report)


def grype_arguments(executable: Path, work: Path) -> tuple[str, ...]:
    return (
        str(executable),
        "--config",
        str(work / "config.json"),
        "sbom:" + str(work / "input.json"),
        "-o",
        "json",
        "-o",
        "cyclonedx-json=inventory.json",
    )


class GrypeSbomScanner:
    def __init__(self, runner: CliRunner, settings: GrypeSettings) -> None:
        self._runner = runner
        self._settings = settings

    async def scan(
        self, sbom: Path, *, media_type: str | None = None
    ) -> ScanReport | ScannerFailure:
        if not sbom.is_absolute():
            return ScannerFailure(category="permanent", code="invalid_input")
        try:
            raw = await asyncio.to_thread(
                read_bounded_file, sbom.parent, Path(sbom.name), MAX_BYTES
            )
        except InputLimitError:
            return ScannerFailure(category="permanent", code="input_limit")
        except OSError, ValueError:
            return ScannerFailure(category="permanent", code="invalid_input")
        expected = await asyncio.to_thread(inspect_sbom, raw, media_type)
        if isinstance(expected, ScannerFailure):
            return expected
        try:
            with TemporaryDirectory(dir=self._settings.staging_root) as directory:
                work = Path(directory)
                await asyncio.to_thread(_prepare, work, raw, self._settings.db_dir)
                return await self._run(work, expected)
        except TimeoutError:
            return ScannerFailure(category="temporary", code="cli_timeout")
        except OSError:
            return ScannerFailure(category="temporary", code="cli_unavailable")

    async def _run(self, work: Path, expected: SbomInventory) -> ScanReport | ScannerFailure:
        limits = self._settings.limits
        output = await self._runner.run(
            grype_arguments(self._settings.executable, work),
            cwd=work,
            limits=limits,
        )
        if isinstance(output, ScannerFailure):
            return output
        if (
            len(output.stdout) > limits.max_stdout_bytes
            or len(output.stderr) > limits.max_stderr_bytes
        ):
            return ScannerFailure(category="permanent", code="cli_output_limit")
        if output.exit_code:
            if b"failed to load vulnerability db" in output.stderr.lower():
                return ScannerFailure(category="temporary", code="database_unavailable")
            return ScannerFailure(category="temporary", code="cli_exit")
        try:
            return await asyncio.to_thread(
                _finish, output.stdout, work, limits.max_stdout_bytes, expected
            )
        except InputLimitError:
            return ScannerFailure(category="permanent", code="cli_output_limit")
        except ValueError, RecursionError:
            return ScannerFailure(category="permanent", code="invalid_report")
