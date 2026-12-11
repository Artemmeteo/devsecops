import asyncio
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from unittest.mock import patch

import pytest

from code_analyzer.application.ports.scanning import CliLimits, CliResult, SourceScanner
from code_analyzer.bundle import BundlePin, SemgrepRuleBundle
from code_analyzer.models import SemgrepFileIssue, SemgrepRuleText
from code_analyzer.scope import SemgrepSource, SemgrepSourceInventory
from code_analyzer.semgrep import SemgrepCliScanner
from code_analyzer.semgrep_output import SemgrepOutputError

_LIMITS = CliLimits(
    timeout_seconds=2.5, max_stdout_bytes=128_000, max_stderr_bytes=4096, stop_grace_seconds=0.1
)
_INVENTORY = SemgrepSourceInventory((SemgrepSource("app.py", 10, ("python",), "selected"),))


@dataclass(frozen=True)
class _Call:
    argv: tuple[str, ...]
    cwd: Path
    env: dict[str, str]
    limits: CliLimits


class _FakeRunner:
    def __init__(self, result: CliResult) -> None:
        self.result = result
        self.calls: list[_Call] = []

    async def run(
        self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: CliLimits
    ) -> CliResult:
        self.calls.append(_Call(tuple(argv), cwd, dict(env), limits))
        return self.result


class _BlockingRunner:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.stopped = asyncio.Event()

    async def run(
        self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: CliLimits
    ) -> CliResult:
        self.started.set()
        try:
            return await asyncio.Future[CliResult]()
        finally:
            self.stopped.set()


@pytest.fixture
def bundle(tmp_path: Path) -> SemgrepRuleBundle:
    return SemgrepRuleBundle(
        ref=BundlePin(
            bundle_id="agenticsec-code",
            version="0.1.0",
            sha256="a" * 64,
            semgrep_ce_version="1.187.0",
        ),
        configs=(tmp_path / "private rules/rule-0.yaml", tmp_path / "private rules/rule-1.yaml"),
        languages=frozenset({"python"}),
        rule_ids=frozenset({"sample-rule"}),
    )


def _report(**updates: object) -> bytes:
    return json.dumps(
        {
            "version": "1.187.0",
            "results": [],
            "errors": [],
            "paths": {"scanned": ["app.py"]},
            **updates,
        }
    ).encode()


def test_scan_passes_ce_arguments_and_clean_environment(
    tmp_path: Path, bundle: SemgrepRuleBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIVATE_SCANNER_TOKEN", "private-marker")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", "/project/settings.yml")
    monkeypatch.setenv("PYTHONPATH", "/project")
    tree = tmp_path / "tree"
    runtime = tmp_path / "runtime"
    cli = tmp_path / "bin/semgrep"
    runner = _FakeRunner(CliResult(0, _report(), b""))
    scanner: SourceScanner = SemgrepCliScanner(runner, cli, bundle, _LIMITS)

    result = asyncio.run(scanner.scan(tree, runtime, _INVENTORY, max_target_bytes=12345))

    (call,) = runner.calls
    assert call.argv == (
        str(cli),
        "scan",
        "--oss-only",
        "--json",
        "--strict",
        "--verbose",
        "--metrics=off",
        "--disable-version-check",
        "--no-rewrite-rule-ids",
        "--disable-nosem",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--project-root",
        ".",
        "--jobs=1",
        "--max-memory=512",
        "--max-target-bytes",
        "12345",
        "--config",
        str(bundle.configs[0]),
        "--config",
        str(bundle.configs[1]),
        ".",
    )
    expected_env = {
        "HOME": str(runtime),
        "TMPDIR": str(runtime),
        "PATH": os.defpath,
        "PYTHONSAFEPATH": "1",
        "SEMGREP_SETTINGS_FILE": str(runtime / "settings.yml"),
        "SEMGREP_LOG_FILE": os.devnull,
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_SEND_METRICS": "off",
    }
    cert_path = Path("/etc/ssl/cert.pem")
    if cert_path.is_file():
        expected_env["SSL_CERT_FILE"] = str(cert_path)
    assert call.env == expected_env
    assert call.cwd == tree
    assert call.limits is _LIMITS
    assert result.outcome == "completed"
    assert result.coverage.checked == 1


def test_version_check_uses_runtime_and_version_from_bundle_pin(
    tmp_path: Path, bundle: SemgrepRuleBundle
) -> None:
    runtime = tmp_path / "runtime"
    cli = tmp_path / "bin/semgrep"
    bundle = replace(bundle, ref=bundle.ref.model_copy(update={"semgrep_ce_version": "1.187.1"}))
    runner = _FakeRunner(CliResult(0, b"1.187.1\n", b""))
    scanner = SemgrepCliScanner(runner, cli, bundle, _LIMITS)

    asyncio.run(scanner.verify_version(runtime))

    (call,) = runner.calls
    assert call.argv == (str(cli), "--version")
    assert call.cwd == runtime
    assert call.env["HOME"] == call.env["TMPDIR"] == str(runtime)
    assert call.limits is _LIMITS


@pytest.mark.parametrize(("exit_code", "stdout"), [(0, b"1.186.0\n"), (2, b"1.187.0\n")])
def test_version_check_rejects_mismatch_or_failed_exit(
    tmp_path: Path, bundle: SemgrepRuleBundle, exit_code: int, stdout: bytes
) -> None:
    runner = _FakeRunner(CliResult(exit_code, stdout, b"private-marker"))
    scanner = SemgrepCliScanner(runner, tmp_path / "semgrep", bundle, _LIMITS)

    with pytest.raises(ValueError, match=r"^semgrep_version_mismatch$"):
        asyncio.run(scanner.verify_version(tmp_path / "runtime"))


def test_rejects_relative_executable_path(bundle: SemgrepRuleBundle) -> None:
    runner = _FakeRunner(CliResult(0, b"", b""))
    with pytest.raises(ValueError, match=r"^cli_absolute_executable_required$"):
        SemgrepCliScanner(runner, Path("semgrep"), bundle, _LIMITS)


def test_scan_rejects_unexplained_nonzero_exit(tmp_path: Path, bundle: SemgrepRuleBundle) -> None:
    runner = _FakeRunner(CliResult(2, _report(), b"private-marker"))
    scanner = SemgrepCliScanner(runner, tmp_path / "semgrep", bundle, _LIMITS)

    with pytest.raises(SemgrepOutputError, match=r"^incomplete_semgrep_run$"):
        asyncio.run(
            scanner.scan(tmp_path / "tree", tmp_path / "runtime", _INVENTORY, max_target_bytes=10)
        )


def test_scan_normalizes_file_diagnostics_off_event_loop(
    tmp_path: Path, bundle: SemgrepRuleBundle
) -> None:
    stdout = _report(
        errors=[
            {
                "type": "Timeout",
                "code": 2,
                "level": "warn",
                "path": "app.py",
                "rule_id": "sample-rule",
            }
        ]
    )
    runner = _FakeRunner(CliResult(2, stdout, b"private-marker"))
    scanner = SemgrepCliScanner(runner, tmp_path / "semgrep", bundle, _LIMITS)

    with patch("code_analyzer.semgrep.asyncio.to_thread", wraps=asyncio.to_thread) as offload:
        result = asyncio.run(
            scanner.scan(tmp_path / "tree", tmp_path / "runtime", _INVENTORY, max_target_bytes=10)
        )

    offload.assert_awaited_once()
    assert result.outcome == "partial"
    assert result.file_issues == (SemgrepFileIssue("app.py", "failed", ("rule_timeout",)),)


def test_scan_uses_bundle_text_by_exact_id(tmp_path: Path, bundle: SemgrepRuleBundle) -> None:
    bundle = replace(
        bundle,
        rule_ids=bundle.rule_ids | {"no-text"},
        rule_texts={
            "sample-rule": SemgrepRuleText(description="Pinned description"),
            "prefix.no-text": SemgrepRuleText(title="Unmatched title"),
        },
    )
    match = {
        "path": "app.py",
        "check_id": "sample-rule",
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {"severity": "INFO", "message": "private-message"},
    }
    runner = _FakeRunner(
        CliResult(0, _report(results=[match, match | {"check_id": "no-text"}]), b"")
    )
    scanner = SemgrepCliScanner(runner, tmp_path / "semgrep", bundle, _LIMITS)

    result = asyncio.run(
        scanner.scan(tmp_path / "tree", tmp_path / "runtime", _INVENTORY, max_target_bytes=10)
    )

    assert [(hit.rule_id, hit.title, hit.description) for hit in result.findings] == [
        ("no-text", None, None),
        ("sample-rule", None, "Pinned description"),
    ]
    assert "private-message" not in repr(result)


def test_scan_cancellation_reaches_runner(tmp_path: Path, bundle: SemgrepRuleBundle) -> None:
    async def cancel_scan() -> None:
        runner = _BlockingRunner()
        scanner = SemgrepCliScanner(runner, tmp_path / "semgrep", bundle, _LIMITS)
        task = asyncio.create_task(
            scanner.scan(tmp_path / "tree", tmp_path / "runtime", _INVENTORY, max_target_bytes=10)
        )
        await asyncio.wait_for(runner.started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert runner.stopped.is_set()

    asyncio.run(cancel_scan())


def test_cli_result_repr_hides_captured_streams() -> None:
    assert repr(CliResult(3, b"private-stdout", b"private-stderr")) == "CliResult(exit_code=3)"
