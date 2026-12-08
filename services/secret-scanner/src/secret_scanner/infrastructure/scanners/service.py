import hashlib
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
from secret_scanner.infrastructure.scanners.coverage import (
    NativeCoverage,
    NativeCoveragePolicy,
    confirmed_paths,
)
from secret_scanner.infrastructure.scanners.reports import report_findings


class ServiceConfig(ValueModel):
    backend: Literal["betterleaks"]
    executable: Path
    rules_file: Path
    rules_catalog: Path
    version: Literal["1.9.0"]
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
        policy = NativeCoveragePolicy.model_validate(catalog["coverage"])
        if hashlib.sha256(config.rules_file.read_bytes()).hexdigest() != policy.source_sha256:
            raise ValueError("scanner_rules_mismatch")
        self.coverage = NativeCoverage(policy)
        self.lock = threading.Lock()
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
            "GOMAXPROCS": "2",
            "NO_COLOR": "1",
        }

    def ready(self) -> bool:
        try:
            with tempfile.TemporaryDirectory(prefix="sr-", dir="/tmp") as directory:
                completed = subprocess.run(  # noqa: S603
                    [str(self.config.executable), "version"],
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
        except Exception:  # noqa: BLE001
            return False
        return True

    def command(self, source: Path, report: Path) -> list[str]:
        c = self.config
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
            env={**self.environment(home), "BETTERLEAKS_STAGING_COVERAGE": str(home / "coverage")},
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
            if process.returncode not in {0, 10}:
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

    def _scan_files(self, request: ScanRequest) -> tuple[tuple[Finding, ...], frozenset[str]]:
        with self.lock, tempfile.TemporaryDirectory(prefix="ss-", dir="/tmp") as directory:
            home = Path(directory).resolve()
            source = home / "input"
            source.mkdir(mode=0o700)
            for index, file in enumerate(request.files):
                root = source / str(index)
                target = root / file.path
                if not target.resolve().is_relative_to(root):
                    raise ValueError("unsafe_scanner_path")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with target.open("x", encoding="utf-8", newline="") as stream:
                    stream.write(file.content.get_secret_value())
                target.chmod(0o600)
            report = home / "report.json"
            self.run(source, report, home)
            confirmed = confirmed_paths(home / "coverage", request.files)
            findings = report_findings(
                report.read_bytes(),
                self.config.backend,
                request,
                source,
                self.fingerprinter,
                self.rules,
            )

            return tuple(f for f in findings if f.path in confirmed), confirmed

    def scan(self, request: ScanRequest) -> ScanResult:
        started = time.perf_counter()
        reason: Literal["backend_error", "timeout", "resource_limit"] = "backend_error"
        findings: tuple[Finding, ...] = ()
        skipped = {source.path: self.coverage.skip_reason(source) for source in request.files}
        eligible = tuple(source for source in request.files if skipped[source.path] is None)
        confirmed: frozenset[str] = frozenset()
        try:
            if eligible:
                findings, confirmed = self._scan_files(
                    request.model_copy(update={"files": eligible})
                )
        except TimeoutError:
            reason = "timeout"
        except OverflowError:
            reason = "resource_limit"
        except Exception:  # noqa: BLE001
            reason = "backend_error"
        coverage = tuple(
            FileCoverage(
                path=f.path,
                status="skipped"
                if skipped[f.path]
                else "scanned"
                if f.path in confirmed
                else "failed",
                reason=skipped[f.path] or (None if f.path in confirmed else reason),
            )
            for f in request.files
        )
        return scan_result(
            request.request_id,
            coverage,
            findings,
            self.identity,
            (time.perf_counter() - started) * 1000,
        )
