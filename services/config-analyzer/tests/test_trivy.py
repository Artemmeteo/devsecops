import asyncio
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from stat import S_IMODE

import pytest
from pydantic import ValidationError

from config_analyzer.models import CliFailure, ConfigScanLimits, ConfigScanPlan, ConfigSourceFile
from config_analyzer.ports import ConfigCliError, ConfigCliLimits, ConfigCliResult
from config_analyzer.scope import build_scan_plan, refine_scan_plan
from config_analyzer.trivy import TrivyConfigScanner, TrivyConfigSettings

FIXTURES = Path(__file__).parent / "fixtures/trivy"
EXECUTABLE = Path("/opt/agenticsec/bin/trivy")
FALLBACK = (
    b"2026-12-03T17:00:05+03:00\tERROR\t[misconfig] Falling back to embedded checks"
    b'\terr="private"\n'
)


def report(name: str) -> bytes:
    return (FIXTURES / "expected" / f"{name}.json").read_bytes()


def plan_for(contents: dict[str, bytes]) -> ConfigScanPlan:
    files = [ConfigSourceFile(path=path, size=len(data)) for path, data in contents.items()]
    return refine_scan_plan(build_scan_plan(files, None, ConfigScanLimits()), contents)


def docker_plan(name: str = "bad") -> ConfigScanPlan:
    return plan_for({"Dockerfile": (FIXTURES / "inputs" / name / "Dockerfile").read_bytes()})


class FakeRunner:
    def __init__(self, response: ConfigCliResult | ConfigCliError | OSError) -> None:
        self.response = response
        self.work: Path | None = None

    async def run(
        self, argv: Sequence[str], *, cwd: Path, env: Mapping[str, str], limits: ConfigCliLimits
    ) -> ConfigCliResult:
        self.work = Path(env["HOME"]).parent
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


@pytest.mark.parametrize(("case", "count"), [("bad", 1), ("inline", 0)])
def test_invokes_trusted_config_with_private_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, count: int
) -> None:
    tree = tmp_path / "source"
    tree.mkdir()
    (tree / "Dockerfile").write_bytes((FIXTURES / "inputs" / case / "Dockerfile").read_bytes())
    (tree / "trivy.yaml").write_text("skip-files: ['Dockerfile']")
    (tree / ".trivyignore").write_text("DS-0002")
    (tree / ".trivyignore.yaml").write_text("misconfigurations: [{id: DS-0002}]")
    monkeypatch.setenv("TRIVY_SKIP_FILES", "Dockerfile")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "private")
    monkeypatch.setenv("HTTP_PROXY", "http://example.invalid")
    limits = ConfigCliLimits(timeout_seconds=2.5, max_stdout_bytes=20_000, max_stderr_bytes=4096)

    class InspectRunner(FakeRunner):
        async def run(
            self,
            argv: Sequence[str],
            *,
            cwd: Path,
            env: Mapping[str, str],
            limits: ConfigCliLimits,
        ) -> ConfigCliResult:
            assert cwd == tree
            assert limits.timeout_seconds == 2.5
            assert limits.max_stdout_bytes == 20_000
            assert limits.max_stderr_bytes == 4096
            work = Path(env["HOME"]).parent
            assert env == {"HOME": str(work / "home"), "TMPDIR": str(work / "tmp")}
            assert not work.is_relative_to(tree)
            assert tuple(argv) == (
                str(EXECUTABLE),
                "config",
                "--config",
                str(work / "trivy.yaml"),
                "--ignorefile",
                str(work / "ignore"),
                "--ignore-policy",
                "",
                "--format",
                "json",
                "--cache-dir",
                str(work / "cache"),
                "--misconfig-scanners",
                "dockerfile,kubernetes,terraform",
                "--skip-check-update",
                "--skip-version-check",
                "--disable-telemetry",
                "--exit-code",
                "0",
                "--timeout",
                "4s",
                ".",
            )
            assert (work / "trivy.yaml").read_bytes() == b"{}\n"
            assert (work / "ignore").read_bytes() == b""
            for path in (work, work / "home", work / "cache", work / "tmp"):
                assert path.is_dir()
                assert S_IMODE(path.stat().st_mode) == 0o700
            assert not list((work / "cache").iterdir())
            return await super().run(argv, cwd=cwd, env=env, limits=limits)

    runner = InspectRunner(ConfigCliResult(exit_code=0, stdout=report(case), stderr=FALLBACK))
    scanner = TrivyConfigScanner(runner, TrivyConfigSettings(executable=EXECUTABLE, limits=limits))
    result = asyncio.run(scanner.scan(tree, docker_plan(case)))
    assert runner.work is not None and not runner.work.exists()
    assert result.outcome == "partial"
    assert result.coverage.checked == result.coverage.expected == 1
    assert result.coverage.reason_codes == ()
    assert result.coverage.limitations == ("inline_suppressions_unobservable",)
    assert len(result.findings) == count
    assert (tree / "trivy.yaml").read_text() == "skip-files: ['Dockerfile']"
    assert (tree / ".trivyignore").read_text() == "DS-0002"
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize("reason", ["cli_timeout", "cli_unavailable", "cli_output_limit"])
def test_runner_errors_have_distinct_codes_and_clean_up(tmp_path: Path, reason: CliFailure) -> None:
    runner = FakeRunner(ConfigCliError(reason))
    scanner = TrivyConfigScanner(runner, TrivyConfigSettings(executable=EXECUTABLE))
    result = asyncio.run(scanner.scan(tmp_path, docker_plan()))
    assert result.outcome == "failed"
    assert result.coverage.failed == result.coverage.expected == 1
    assert result.coverage.reason_codes == (reason,)
    assert not result.findings
    assert runner.work is not None and not runner.work.exists()


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (OSError("private"), "cli_unavailable"),
        (ConfigCliResult(exit_code=1, stdout=report("bad"), stderr=b"private"), "trivy_exit"),
        (ConfigCliResult(exit_code=0, stdout=b'{"private":', stderr=b"private"), "invalid_report"),
        (ConfigCliResult(exit_code=0, stdout=b"[]", stderr=b"private"), "invalid_report"),
    ],
)
def test_process_and_report_failures_discard_output(
    tmp_path: Path, response: ConfigCliResult | OSError, reason: str
) -> None:
    scanner = TrivyConfigScanner(FakeRunner(response), TrivyConfigSettings(executable=EXECUTABLE))
    result = asyncio.run(scanner.scan(tmp_path, docker_plan()))
    assert result.outcome == "failed"
    assert result.coverage.reason_codes == (reason,)
    assert not result.findings
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_response_over_limit_is_rejected_even_when_runner_returns_it(
    tmp_path: Path, stream: str
) -> None:
    stdout, stderr = report("bad"), b"abcd"
    limits = ConfigCliLimits(
        max_stdout_bytes=len(stdout) - int(stream == "stdout"),
        max_stderr_bytes=len(stderr) - int(stream == "stderr"),
    )
    runner = FakeRunner(ConfigCliResult(exit_code=0, stdout=stdout, stderr=stderr))
    scanner = TrivyConfigScanner(runner, TrivyConfigSettings(executable=EXECUTABLE, limits=limits))
    result = asyncio.run(scanner.scan(tmp_path, docker_plan()))
    assert result.outcome == "failed"
    assert result.coverage.reason_codes == ("cli_output_limit",)
    assert not result.findings


@pytest.mark.parametrize(("path", "checked"), [("Dockerfile", 1), ("unknown", 0)])
def test_file_diagnostic_cannot_confirm_affected_file(
    tmp_path: Path, path: str, checked: int
) -> None:
    document = json.loads(report("bad"))
    row = json.loads(report("clean"))["Results"][0]
    row["Target"] = "nested/Dockerfile"
    document["Results"].append(row)
    line = (
        f"2026-12-03T17:00:05+03:00\tERROR\t[dockerfile scanner] Failed to parse file\t"
        f'file_path="{path}" err="private"\n'
    ).encode()
    runner = FakeRunner(
        ConfigCliResult(exit_code=0, stdout=json.dumps(document).encode(), stderr=FALLBACK + line)
    )
    scanner = TrivyConfigScanner(runner, TrivyConfigSettings(executable=EXECUTABLE))
    contents = {
        "Dockerfile": (FIXTURES / "inputs/bad/Dockerfile").read_bytes(),
        "nested/Dockerfile": (FIXTURES / "inputs/clean/Dockerfile").read_bytes(),
    }
    result = asyncio.run(scanner.scan(tmp_path, plan_for(contents)))
    assert result.outcome == "partial"
    assert result.coverage.expected == 2
    assert result.coverage.checked == checked
    assert result.coverage.reason_codes == ("file_diagnostic",)
    assert "private" not in result.model_dump_json()


def test_cancellation_reaches_runner_before_cleanup(tmp_path: Path) -> None:
    async def cancel_scan() -> None:
        started = asyncio.Event()
        stopped = asyncio.Event()

        class BlockingRunner(FakeRunner):
            async def run(
                self,
                argv: Sequence[str],
                *,
                cwd: Path,
                env: Mapping[str, str],
                limits: ConfigCliLimits,
            ) -> ConfigCliResult:
                self.work = Path(env["HOME"]).parent
                started.set()
                try:
                    await asyncio.Future()
                finally:
                    assert self.work.exists()
                    stopped.set()
                raise AssertionError

        runner = BlockingRunner(ConfigCliResult(exit_code=0, stdout=b"", stderr=b""))
        scanner = TrivyConfigScanner(runner, TrivyConfigSettings(executable=EXECUTABLE))
        task = asyncio.create_task(scanner.scan(tmp_path, docker_plan()))
        await asyncio.wait_for(started.wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()
        assert runner.work is not None and not runner.work.exists()

    asyncio.run(cancel_scan())


def test_settings_reject_a_relative_executable_and_request_options() -> None:
    with pytest.raises(ValidationError, match="trivy_absolute_executable_required"):
        TrivyConfigSettings(executable=Path("trivy"))
    with pytest.raises(ValidationError, match="extra_forbidden"):
        TrivyConfigSettings.model_validate({"executable": EXECUTABLE, "extra_args": ["--debug"]})
