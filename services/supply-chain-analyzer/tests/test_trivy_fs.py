import asyncio
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from supply_chain_analyzer.application.ports.scanning import CliLimits, CliResult, LockfileScanner
from supply_chain_analyzer.models import ScanCoverage, ScannerFailure, ScanReport
from supply_chain_analyzer.runtime_files import RUNTIME
from supply_chain_analyzer.trivy_fs import TrivyFsSettings, TrivyLockfileScanner

_FIXTURES = Path(__file__).parent / "fixtures" / "lockfiles"


@dataclass(frozen=True)
class _Call:
    argv: tuple[str, ...]
    cwd: Path
    files: tuple[str, ...]
    limits: CliLimits


def _staged_files(cwd: Path) -> tuple[str, ...]:
    return tuple(
        sorted(path.relative_to(cwd).as_posix() for path in cwd.rglob("*") if path.is_file())
    )


class _Runner:
    def __init__(self, *outputs: CliResult | ScannerFailure | OSError) -> None:
        self._outputs = outputs
        self.calls: list[_Call] = []

    async def run(
        self, argv: Sequence[str], *, cwd: Path, limits: CliLimits
    ) -> CliResult | ScannerFailure:
        output = self._outputs[len(self.calls)]
        files = await asyncio.to_thread(_staged_files, cwd)
        self.calls.append(_Call(tuple(argv), cwd, files, limits))
        if isinstance(output, OSError):
            raise output
        return output


@pytest.fixture
def settings(tmp_path: Path) -> TrivyFsSettings:
    staging_root = tmp_path / "staging"
    staging_root.mkdir()
    return TrivyFsSettings(
        executable=tmp_path / "trusted" / "trivy",
        cache_dir=tmp_path / "trusted" / "cache",
        staging_root=staging_root,
        limits=CliLimits(timeout_seconds=5, max_stdout_bytes=32_768, max_stderr_bytes=2048),
    )


def _write(root: Path, relative: str, data: bytes = b"{}") -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _vulnerable() -> dict[str, str]:
    return {
        "VulnerabilityID": "CVE-2025-1234",
        "PkgName": "widget",
        "InstalledVersion": "1.2.3",
        "Severity": "MEDIUM",
    }


def _result(target: str, kind: str = "npm", **fields: object) -> dict[str, object]:
    return {"Target": target, "Type": kind, "Class": "lang-pkgs", **fields}


def _success(*rows: dict[str, object], stderr: bytes = b"") -> CliResult:
    report: dict[str, object] = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.77.0"},
        "ArtifactType": "filesystem",
    }
    if rows:
        report["Results"] = rows
    return CliResult(exit_code=0, stdout=json.dumps(report).encode(), stderr=stderr)


@pytest.mark.parametrize(
    ("kind", "filename", "development_package"),
    [
        ("npm", "package-lock.json", "minimist"),
        ("pnpm", "pnpm-lock.yaml", "minimist"),
        ("uv", "uv.lock", "pytest"),
        ("poetry", "poetry.lock", "pytest"),
        ("cargo", "Cargo.lock", None),
        ("bundler", "Gemfile.lock", None),
    ],
)
def test_pilot_targets_are_confirmed_by_trivy_077_inventory(
    settings: TrivyFsSettings,
    kind: str,
    filename: str,
    development_package: str | None,
) -> None:
    root = _FIXTURES / "inputs"
    reports = json.loads((_FIXTURES / "reports.json").read_bytes())
    lockfile = Path("nested") / filename
    paths = (lockfile, Path("nested/pyproject.toml"))
    output = CliResult(exit_code=0, stdout=json.dumps(reports[kind]).encode(), stderr=b"")
    runner = _Runner(output)
    scanner: LockfileScanner = TrivyLockfileScanner(runner, settings)

    report = asyncio.run(scanner.scan(root, paths))

    assert isinstance(report, ScanReport)
    assert report.outcome == "completed"
    assert report.coverage.checked == 1
    assert report.findings
    assert all(item.lockfile_path == lockfile.as_posix() for item in report.findings)
    assert all(item.ecosystem == kind for item in report.findings)
    if kind == "bundler":
        assert all(item.fixed_versions == () for item in report.findings)
    if development_package is not None:
        assert any(item.package_name == development_package for item in report.findings)
    (call,) = runner.calls
    expected = paths if kind == "poetry" else (lockfile,)
    assert call.files == tuple(sorted(path.as_posix() for path in expected))
    assert call.argv[:2] == (str(settings.executable), "fs")
    assert call.argv[-1] == "."
    assert {
        "--include-dev-deps=true",
        "--list-all-pkgs",
        "--offline-scan",
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-vex-repo-update",
        "--skip-version-check",
        "--disable-telemetry",
    }.issubset(call.argv)
    for flag, value in (
        ("--config", str(RUNTIME / "trivy.yaml")),
        ("--ignorefile", ""),
        ("--ignore-policy", ""),
        ("--scanners", "vuln"),
        ("--format", "json"),
        ("--cache-dir", str(settings.cache_dir)),
    ):
        assert call.argv[call.argv.index(flag) + 1] == value
    assert call.limits == settings.limits
    assert call.cwd.is_relative_to(settings.staging_root)
    assert not call.cwd.exists()


def test_report_keeps_findings_from_verified_file_in_mixed_monorepo(
    tmp_path: Path,
    settings: TrivyFsSettings,
) -> None:
    root = tmp_path / "repo"
    good = _write(root, "apps/a/package-lock.json")
    bad = _write(root, "apps/b/package-lock.json", b"{malformed")
    unconfirmed = _write(root, "apps/c/pnpm-lock.yaml")
    unsupported = _write(root, "apps/d/yarn.lock")
    untrusted = tuple(
        _write(root, path)
        for path in (
            "apps/a/.npmrc",
            "apps/a/.trivyignore",
            "apps/a/trivy.yaml",
            "apps/a/package.json",
            "apps/c/pnpm-workspace.yaml",
            "apps/c/.pnpmfile.cjs",
            "src/main.py",
        )
    )
    _write(root, "other/package-lock.json")
    inventory = [{"Name": "widget", "Version": "1.2.3"}]
    runner = _Runner(
        _success(
            _result("apps/a/package-lock.json", Packages=inventory, Vulnerabilities=[_vulnerable()])
        ),
        _success(),
        _success(_result(str(unconfirmed), "pnpm", Packages=inventory)),
    )
    scanner = TrivyLockfileScanner(runner, settings)

    report = asyncio.run(scanner.scan(root, (unsupported, bad, *untrusted, good, unconfirmed)))

    assert isinstance(report, ScanReport)
    assert report.outcome == "partial"
    assert report.coverage == ScanCoverage(
        unit="lockfile",
        expected=4,
        checked=1,
        skipped=1,
        failed=2,
        reason_codes=("unconfirmed_unit", "unsupported_format"),
    )
    assert [finding.lockfile_path for finding in report.findings] == ["apps/a/package-lock.json"]
    assert [call.files for call in runner.calls] == [
        ("apps/a/package-lock.json",),
        ("apps/b/package-lock.json",),
        ("apps/c/pnpm-lock.yaml",),
    ]


def test_identical_names_and_advisories_stay_distinct_between_targets(
    tmp_path: Path,
    settings: TrivyFsSettings,
) -> None:
    root = tmp_path / "repo"
    paths = ("a/package-lock.json", "b/package-lock.json")
    files = tuple(_write(root, path) for path in paths)
    runner = _Runner(
        *(
            _success(
                _result(
                    path,
                    Packages=[{"Name": "widget", "Version": "1.2.3"}],
                    Vulnerabilities=[_vulnerable()],
                )
            )
            for path in paths
        )
    )
    report = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, files))
    assert isinstance(report, ScanReport)
    assert report.outcome == "completed"
    assert [item.lockfile_path for item in report.findings] == list(paths)


@pytest.mark.parametrize(
    ("names", "expected", "reason"),
    [
        ((".trivyignore",), 0, "no_targets"),
        (("yarn.lock",), 1, "unsupported_format"),
    ],
)
def test_absence_of_pilot_inputs_is_skipped(
    tmp_path: Path,
    settings: TrivyFsSettings,
    names: tuple[str, ...],
    expected: int,
    reason: str,
) -> None:
    root = tmp_path / "repo"
    files = tuple(_write(root, name) for name in names)
    runner = _Runner()
    report = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, files))
    assert isinstance(report, ScanReport)
    assert report.outcome == "skipped"
    assert (report.coverage.expected, report.coverage.skipped) == (expected, expected)
    assert report.coverage.reason_codes == (reason,)
    assert runner.calls == []


def test_clean_target_requires_explicit_inventory(
    tmp_path: Path, settings: TrivyFsSettings
) -> None:
    root = tmp_path / "repo"
    file = _write(root, "package-lock.json")
    runner = _Runner(
        _success(_result("package-lock.json", Packages=[{"Name": "clean", "Version": "1.0"}])),
        _success(_result("package-lock.json")),
    )
    scanner = TrivyLockfileScanner(runner, settings)
    report = asyncio.run(scanner.scan(root, (file,)))
    assert isinstance(report, ScanReport)
    assert report.outcome == "completed"
    assert report.findings == ()
    unconfirmed = asyncio.run(scanner.scan(root, (file,)))
    assert isinstance(unconfirmed, ScanReport)
    assert unconfirmed.outcome == "failed"
    assert unconfirmed.coverage.reason_codes == ("unconfirmed_unit",)


@pytest.mark.parametrize(
    ("result", "code", "category"),
    [
        (
            CliResult(exit_code=1, stdout=b"private stdout", stderr=b"private stderr"),
            "cli_exit",
            "temporary",
        ),
        (
            CliResult(exit_code=0, stdout=b"private stdout", stderr=b""),
            "invalid_report",
            "permanent",
        ),
        (TimeoutError("private timeout"), "cli_timeout", "temporary"),
        (OSError("private runner error"), "cli_unavailable", "temporary"),
        (
            ScannerFailure(category="temporary", code="database_unavailable"),
            "database_unavailable",
            "temporary",
        ),
    ],
)
def test_tool_failure_without_a_verified_target_is_safe(
    tmp_path: Path,
    settings: TrivyFsSettings,
    result: CliResult | ScannerFailure | OSError,
    code: str,
    category: str,
) -> None:
    root = tmp_path / "repo"
    file = _write(root, "package-lock.json")
    runner = _Runner(result)
    failure = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, (file,)))
    assert isinstance(failure, ScannerFailure)
    assert (failure.code, failure.category) == (code, category)
    assert "private" not in repr(failure)


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_cli_output_limit_is_enforced_before_parsing(
    tmp_path: Path,
    settings: TrivyFsSettings,
    stream: str,
) -> None:
    root = tmp_path / "repo"
    file = _write(root, "package-lock.json")
    output = _success(_result("package-lock.json", Packages=[]))
    oversized = output.model_copy(update={stream: b"private" * 10_000})
    runner = _Runner(oversized)
    failure = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, (file,)))
    assert failure == ScannerFailure(category="permanent", code="cli_output_limit")


def test_tool_failure_does_not_discard_another_targets_findings(
    tmp_path: Path,
    settings: TrivyFsSettings,
) -> None:
    root = tmp_path / "repo"
    paths = ("a/package-lock.json", "b/package-lock.json")
    files = tuple(_write(root, path) for path in paths)
    runner = _Runner(
        ScannerFailure(category="permanent", code="cli_output_limit"),
        _success(
            _result(
                paths[1],
                Packages=[{"Name": "widget", "Version": "1.2.3"}],
                Vulnerabilities=[_vulnerable()],
            )
        ),
    )
    report = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, files))
    assert isinstance(report, ScanReport)
    assert report.outcome == "partial"
    assert report.coverage.reason_codes == ("cli_output_limit",)
    assert [item.lockfile_path for item in report.findings] == [paths[1]]


def test_symlinked_lockfile_is_rejected_before_runner(
    tmp_path: Path, settings: TrivyFsSettings
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = _write(tmp_path, "external/package-lock.json")
    link = root / "package-lock.json"
    link.symlink_to(outside)
    runner = _Runner()
    report = asyncio.run(TrivyLockfileScanner(runner, settings).scan(root, (link,)))
    assert isinstance(report, ScanReport)
    assert report.outcome == "failed"
    assert report.coverage.reason_codes == ("invalid_input",)
    assert runner.calls == []
