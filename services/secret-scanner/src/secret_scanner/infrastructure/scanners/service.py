import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.application.results import scan_result
from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.models import (
    BackendIdentity,
    FileCoverage,
    Finding,
    ScanRequest,
    ScanResult,
    SourceFile,
)
from secret_scanner.infrastructure.scanners.coverage import NativeCoverage, NativeCoveragePolicy
from secret_scanner.infrastructure.scanners.reports import report_findings


class ServiceConfig(ValueModel):
    backend: Literal["credsweeper", "betterleaks"]
    executable: Path
    rules_file: Path | None = None
    rules_catalog: Path
    version: Literal["1.19.3", "1.9.0"]
    timeout_seconds: float = Field(default=90, gt=0, le=120)
    report_limit: int = Field(default=8_388_608, ge=1, le=16_777_216)


class ScannerProcess:
    def __init__(self, config: ServiceConfig, key: SecretStr) -> None:
        self.config = config
        self.fingerprinter = Fingerprinter(key, "external-v1")
        catalog = json.loads(config.rules_catalog.read_text())
        if catalog["backend"] != config.backend or catalog["version"] != config.version:
            raise ValueError("scanner_catalog_version")
        self.rules = frozenset(catalog["rules"])
        self.coverage = NativeCoverage(
            config.backend, NativeCoveragePolicy.model_validate(catalog["coverage"])
        )
        self.lock = threading.Lock()
        self.last_ready = 0.0
        self.identity = BackendIdentity(
            name=config.backend, version=config.version, rules_version="native-" + config.version
        )

    def environment(self, home: Path) -> dict[str, str]:
        return {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(home),
            "TMPDIR": str(home),
            "LANG": "C.UTF-8",
            "PYTHONPATH": str(Path(__file__).resolve().parents[3]),
            "OMP_NUM_THREADS": "2",
            "OPENBLAS_NUM_THREADS": "2",
            "GOMAXPROCS": "2",
            "HF_HUB_OFFLINE": "1",
            "NO_COLOR": "1",
        }

    def ready(self) -> bool:
        if time.monotonic() - self.last_ready < 60:
            return True
        try:
            with tempfile.TemporaryDirectory(prefix="sr-", dir="/tmp") as directory:
                args = [str(self.config.executable)]
                if self.config.backend == "credsweeper":
                    args += ["-m", "credsweeper", "--version"]
                else:
                    args += ["version"]
                completed = subprocess.run(  # noqa: S603
                    args,
                    env=self.environment(Path(directory)),
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                version_ok = (
                    completed.returncode == 0
                    and self.config.version in completed.stdout.decode(errors="replace")
                )
            if not version_ok:
                return False
            probe = self.scan(
                ScanRequest(
                    request_id="native-readiness",
                    files=(
                        SourceFile(
                            path="readiness.env",
                            content=SecretStr('password="SyntheticReadinessValueP4ss!42"'),
                        ),
                    ),
                )
            )
            if probe.status != "completed":
                return False
            self.last_ready = time.monotonic()
        except Exception:  # noqa: BLE001
            return False
        return True

    def command(self, source: Path, report: Path) -> list[str]:
        c = self.config
        if c.backend == "credsweeper":
            return [
                str(c.executable),
                "-m",
                "credsweeper",
                "--path",
                str(source),
                "--save-json",
                str(report),
                "--no-stdout",
                "--log",
                "CRITICAL",
                "--jobs",
                "1",
                "--ml_batch_size",
                "8",
                "--ml_threads_limit",
                "2",
                "--ml_providers",
                "CPUExecutionProvider",
            ]
        if c.rules_file is None:
            raise ValueError("trusted_betterleaks_rules_required")
        return [
            str(c.executable),
            "dir",
            str(source),
            "--config",
            str(c.rules_file),
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            "10",
            "--validation=false",
            "--no-banner",
            "--log-level",
            "error",
            "--max-archive-depth",
            "0",
            "--follow-symlinks=false",
        ]

    def run(self, source: Path, report: Path, home: Path) -> None:
        command = [
            sys.executable,
            "-m",
            "secret_scanner.infrastructure.scanners.child",
            *self.command(source, report),
        ]
        process = subprocess.Popen(  # noqa: S603
            command,
            cwd=home,
            env=self.environment(home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        start = time.monotonic()
        try:
            while process.poll() is None:
                if time.monotonic() - start > self.config.timeout_seconds:
                    raise TimeoutError("scanner_timeout")
                if report.exists() and report.stat().st_size > self.config.report_limit:
                    raise OverflowError("scanner_report_limit")
                time.sleep(0.02)
            accepted = {0} if self.config.backend == "credsweeper" else {0, 10}
            if process.returncode not in accepted:
                raise ValueError("scanner_execution_failed")
            if (
                not report.is_file()
                or report.is_symlink()
                or report.stat().st_size > self.config.report_limit
            ):
                raise ValueError("scanner_report_unavailable")
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

    def _findings(self, request: ScanRequest) -> tuple[Finding, ...]:
        with self.lock, tempfile.TemporaryDirectory(prefix="ss-", dir="/tmp") as directory:
            home = Path(directory).resolve()
            source = home / "input"
            source.mkdir(mode=0o700)
            for file in request.files:
                target = source / file.path
                if not target.resolve().is_relative_to(source):
                    raise ValueError("unsafe_scanner_path")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with target.open("x", encoding="utf-8", newline="") as stream:
                    stream.write(file.content.get_secret_value())
                target.chmod(0o600)
            report = home / "report.json"
            self.run(source, report, home)
            return report_findings(
                report.read_bytes(),
                self.config.backend,
                request,
                source,
                self.fingerprinter,
                self.rules,
            )

    def scan(self, request: ScanRequest) -> ScanResult:
        started = time.perf_counter()
        reason: Literal["backend_error", "timeout", "resource_limit"] = "backend_error"
        findings: tuple[Finding, ...] = ()
        skipped = {source.path: self.coverage.skip_reason(source) for source in request.files}
        eligible = tuple(source for source in request.files if skipped[source.path] is None)
        success = False
        try:
            if eligible:
                findings = self._findings(request.model_copy(update={"files": eligible}))
        except TimeoutError:
            reason = "timeout"
        except OverflowError:
            reason = "resource_limit"
        except Exception:  # noqa: BLE001
            reason = "backend_error"
        else:
            success = True
        coverage = tuple(
            FileCoverage(
                path=f.path,
                status="skipped" if skipped[f.path] else "scanned" if success else "failed",
                reason=skipped[f.path] or (None if success else reason),
            )
            for f in request.files
        )
        return scan_result(
            request.request_id,
            coverage,
            findings if success else (),
            self.identity,
            (time.perf_counter() - started) * 1000,
        )
