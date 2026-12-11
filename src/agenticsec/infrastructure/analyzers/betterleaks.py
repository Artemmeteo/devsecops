"""Project Scan adapter for Betterleaks clients with verified per-file coverage."""

import asyncio
import json
import tomllib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Literal
from unicodedata import category
from uuid import UUID, uuid4

from pydantic import BaseModel
from secret_scanner.application.errors import (
    ScanContractError,
    ScanTimeoutError,
    ScanUnavailableError,
)
from secret_scanner.application.ports.scanning import SecretScanClient
from secret_scanner.application.use_cases.scan import validate_result
from secret_scanner.domain.models import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    BackendIdentity,
    ScanRequest,
    ScanResult,
    SourceFile,
)
from secret_scanner.presentation.http.dto import MAX_BODY_BYTES

from agenticsec.application.ports.project_scan import TransientAnalysisError, VerifiedSnapshot
from agenticsec.project_inputs.models import Digest, SourceFileRef
from agenticsec.project_inputs.secret_scan import SecretScanInputError, source_file
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.project_pilot_profile import (
    BETTERLEAKS_RULES_VERSION,
    BETTERLEAKS_VERSION,
)
from agenticsec.project_runs.results import (
    AnalyzerResult,
    ComponentVersion,
    Coverage,
    FileLocation,
    Finding,
    FindingContext,
)
from agenticsec.project_runs.targets import SourceTreeTarget

_CATALOG_SHA256 = "a26302e36dd3f2b6f823e40e15a23ce77159e852dc97722ee56404b1b3bc502b"
_IDENTITY = BackendIdentity(
    name="betterleaks", version=BETTERLEAKS_VERSION, rules_version=BETTERLEAKS_RULES_VERSION
)


class _CatalogCoverage(BaseModel):
    source_sha256: Digest


class _Catalog(BaseModel):
    backend: Literal["betterleaks"]
    version: Literal["1.9.0"]
    rules: frozenset[str]
    coverage: _CatalogCoverage


class BetterleaksRulesError(ValueError):
    """The rules file does not match the catalog or cannot be read unambiguously."""


def _rule_description(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace("\r\n", "\n")
    if any(char != "\n" and category(char) in {"Cc", "Cf", "Cs"} for char in text):
        return None
    text = text.strip()
    return text if 0 < len(text) <= 1200 else None


def _load_rule_descriptions(path: Path, catalog: _Catalog) -> dict[str, str]:
    content = path.read_bytes()
    if sha256(content).hexdigest() != catalog.coverage.source_sha256:
        raise BetterleaksRulesError("betterleaks_rules_mismatch")
    try:
        document = tomllib.loads(content.decode("utf-8"))
    except UnicodeDecodeError, tomllib.TOMLDecodeError:
        raise BetterleaksRulesError("invalid_betterleaks_rules") from None
    rules: object = document.get("rules")
    if not isinstance(rules, list):
        raise BetterleaksRulesError("invalid_betterleaks_rules")
    seen: set[str] = set()
    descriptions: dict[str, str] = {}
    for rule in rules:
        if not isinstance(rule, dict):
            raise BetterleaksRulesError("invalid_betterleaks_rules")
        rule_id: object = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise BetterleaksRulesError("invalid_betterleaks_rules")
        if rule_id in seen:
            raise BetterleaksRulesError("duplicate_betterleaks_rule")
        seen.add(rule_id)
        if rule_id in catalog.rules and (description := _rule_description(rule.get("description"))):
            descriptions[rule_id] = description
    return descriptions


@dataclass
class _Progress:
    accepted_batches: int = 0
    checked: int = 0
    skipped: int = 0
    reasons: set[str] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)

    def skip(self, reason: str) -> None:
        self.skipped += 1
        self.reasons.add(reason)


def _json_size(value: object) -> int:
    # Same compact UTF-8 JSON representation as the client's httpx json= payload.
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def _check_deadline(deadline: float) -> None:
    if asyncio.get_running_loop().time() >= deadline:
        raise TimeoutError


async def _batches(
    snapshot: VerifiedSnapshot,
    scope: tuple[SourceFileRef, ...],
    prefix: str,
    progress: _Progress,
    deadline: float,
) -> AsyncIterator[ScanRequest]:
    revision = snapshot.manifest.revision
    number = 0
    files: list[SourceFile] = []
    content_size = 0
    empty_size = _json_size({"request_id": f"{prefix}-00000", "revision": revision, "files": []})
    body_size = empty_size

    def flush() -> ScanRequest:
        nonlocal number, content_size, body_size
        number += 1
        request = ScanRequest(
            request_id=f"{prefix}-{number:05d}", revision=revision, files=tuple(files)
        )
        files.clear()
        content_size, body_size = 0, empty_size
        return request

    for item in scope:
        _check_deadline(deadline)
        size = item.blob.size
        if size > MAX_FILE_BYTES:
            progress.skip("file_too_large")
            continue
        if files and (len(files) == MAX_FILES or content_size + size > MAX_TOTAL_BYTES):
            yield flush()
        data = await snapshot.read_blob(item.blob)
        if len(data) != size or sha256(data).hexdigest() != item.blob.sha256:
            raise SnapshotIntegrityError("snapshot_blob_mismatch")
        try:
            file = source_file(item.path, data)
        except SecretScanInputError as exc:
            progress.skip(str(exc))
            continue
        item_size = _json_size({"path": file.path, "content": file.content.get_secret_value()})
        if empty_size + item_size > MAX_BODY_BYTES:
            progress.skip("resource_limit")
            continue
        if files and body_size + 1 + item_size > MAX_BODY_BYTES:
            yield flush()
        body_size += item_size + int(bool(files))
        content_size += size
        files.append(file)
    if files:
        yield flush()


class BetterleaksAnalyzer:
    def __init__(
        self,
        client: SecretScanClient,
        *,
        catalog_path: Path,
        rules_path: Path,
        expected: BackendIdentity = _IDENTITY,
    ) -> None:
        if expected != _IDENTITY:
            raise ValueError("betterleaks_catalog_identity_mismatch")
        catalog = catalog_path.read_bytes()
        if sha256(catalog).hexdigest() != _CATALOG_SHA256:
            raise ValueError("betterleaks_catalog_mismatch")
        verified = _Catalog.model_validate_json(catalog)
        self._rules = verified.rules
        self._descriptions = _load_rule_descriptions(rules_path, verified)
        self._client = client

    def _validate_batch(
        self, request: ScanRequest, response: ScanResult
    ) -> tuple[ScanResult, list[Finding]]:
        # Revalidate even results supplied by in-process implementations of the port.
        if not isinstance(response, ScanResult):
            raise ScanContractError
        result = ScanResult.model_validate(response.model_dump(warnings=False))
        validate_result(request, result)
        if result.backend != _IDENTITY:
            raise ScanContractError
        findings = []
        for finding in result.findings:
            if finding.native is None or finding.native.rule_id not in self._rules:
                raise ScanContractError
            description = self._descriptions.get(finding.native.rule_id)
            findings.append(
                Finding(
                    finding_id=uuid4(),
                    rule_id=finding.native.rule_id,
                    severity="unknown",
                    location=FileLocation(
                        path=finding.path,
                        start_line=finding.span.start.line,
                        end_line=finding.span.end.line,
                    ),
                    context=FindingContext(origin="rule_bundle", description=description)
                    if description is not None
                    else None,
                )
            )
        return result, findings

    async def _scan_batch(self, request: ScanRequest, progress: _Progress, deadline: float) -> None:
        _check_deadline(deadline)
        try:
            response = await self._client.scan(request)
        except ScanContractError, ValueError:
            progress.reasons.add("invalid_scanner_response")
            return
        try:
            result, findings = await asyncio.to_thread(self._validate_batch, request, response)
        except ScanUnavailableError, ValueError:
            progress.reasons.add("invalid_scanner_response")
            return
        _check_deadline(deadline)
        progress.accepted_batches += 1
        progress.findings.extend(findings)
        for row in result.coverage.files:
            if row.status == "scanned":
                progress.checked += 1
            elif row.reason is not None:
                progress.reasons.add(row.reason)
                if row.status == "skipped":
                    progress.skipped += 1

    async def analyze(
        self, job: AnalyzerJob, snapshot: VerifiedSnapshot, *, attempt_id: UUID, result_id: UUID
    ) -> AnalyzerResult:
        if (
            not isinstance(job.target, SourceTreeTarget)
            or job.check_kind != CheckKind.secrets
            or job.worker_pool != WorkerPool.secret
        ):
            raise ValueError("unsupported_betterleaks_job")
        # Leave time for the worker to receive and persist a partial result.
        deadline = (
            asyncio.get_running_loop().time()
            + job.timeout_seconds
            - min(1.0, job.timeout_seconds / 10)
        )
        prefix = job.target.root + "/" if job.target.root else ""
        manifest = snapshot.manifest
        # Manifest.files is sorted by project-relative path and has unique paths.
        scope = tuple(item for item in manifest.files if item.path.startswith(prefix))
        expected = len(scope)
        progress = _Progress()
        try:
            async with asyncio.timeout_at(deadline):
                if (
                    manifest.project_id != job.project_id
                    or await asyncio.to_thread(lambda: manifest.snapshot_id) != job.snapshot_id
                ):
                    raise ValueError("betterleaks_snapshot_mismatch")
                async for request in _batches(
                    snapshot, scope, f"{attempt_id.hex}-{result_id.hex}", progress, deadline
                ):
                    await self._scan_batch(request, progress, deadline)
                    del request
        except SnapshotIntegrityError:
            raise ValueError("snapshot_integrity_error") from None
        except (ScanUnavailableError, OSError) as exc:
            if not progress.accepted_batches:
                raise TransientAnalysisError("betterleaks_unavailable") from None
            progress.reasons.add(
                "timeout"
                if isinstance(exc, (TimeoutError, ScanTimeoutError))
                else "backend_unavailable"
            )

        failed = expected - progress.checked - progress.skipped
        outcome: Literal["skipped", "completed", "partial", "failed"]
        reason: str | None = None
        if not expected:
            outcome, reason = "skipped", "no_matching_files"
        elif expected == progress.checked:
            outcome = "completed"
        elif failed and not progress.checked:
            outcome, reason = "failed", "betterleaks_failed"
        else:
            outcome, reason = "partial", "incomplete_betterleaks_coverage"
        return AnalyzerResult(
            run_id=job.run_id,
            execution_id=job.execution_id,
            attempt_id=attempt_id,
            result_id=result_id,
            snapshot_id=job.snapshot_id,
            analyzer_key=job.analyzer_key,
            target_id=job.target_id,
            target=job.target,
            outcome=outcome,
            reason_code=reason,
            findings=tuple(progress.findings),
            coverage=Coverage(
                unit="file",
                expected=expected,
                checked=progress.checked,
                skipped=progress.skipped,
                failed=failed,
                reason_codes=tuple(sorted(progress.reasons)),
            ),
            provenance=(
                ComponentVersion(kind="tool", name="betterleaks", version=_IDENTITY.version),
                ComponentVersion(kind="rules", name="betterleaks", version=_IDENTITY.rules_version),
            ),
        )
