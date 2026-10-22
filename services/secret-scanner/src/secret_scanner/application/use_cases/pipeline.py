from time import perf_counter
from typing import Protocol

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.application.ports.scanning import (
    CandidateExtractor,
    CandidateScorer,
    FeatureExtractor,
)
from secret_scanner.application.results import scan_result
from secret_scanner.domain.models import (
    BackendIdentity,
    Candidate,
    FileCoverage,
    Finding,
    ReasonCode,
    ScanRequest,
    ScanResult,
    SecretType,
)


class BypassRules(Protocol):
    def match(self, candidate: Candidate) -> tuple[str, SecretType] | None: ...


class CascadeBackend:
    def __init__(
        self,
        extractor: CandidateExtractor,
        features: FeatureExtractor,
        scorer: CandidateScorer,
        bypass: BypassRules,
        fingerprinter: Fingerprinter,
        identity: BackendIdentity,
        *,
        bypass_enabled: bool = True,
        max_candidates: int = 1000000,
    ) -> None:
        self.extractor = extractor
        self.features = features
        self.scorer = scorer
        self.bypass = bypass
        self.fingerprinter = fingerprinter
        self.identity = identity
        self.bypass_enabled = bypass_enabled
        self.max_candidates = max_candidates

    def scan(self, request: ScanRequest) -> ScanResult:
        started = perf_counter()
        coverage = []
        findings = []
        candidate_count = 0
        for source in request.files:
            if "\x00" in source.content.get_secret_value():
                coverage.append(
                    FileCoverage(path=source.path, status="skipped", reason="binary_content")
                )
                continue
            if candidate_count >= self.max_candidates:
                coverage.append(
                    FileCoverage(path=source.path, status="skipped", reason="resource_limit")
                )
                continue
            try:
                candidates = self.extractor.extract(source)
            except Exception as error:  # noqa: BLE001
                coverage.append(failure(source.path, error))
                continue
            if candidate_count + len(candidates) > self.max_candidates:
                coverage.append(
                    FileCoverage(path=source.path, status="skipped", reason="resource_limit")
                )
                continue
            try:
                candidate_count += len(candidates)
                current = self._classify(candidates)
            except Exception as error:  # noqa: BLE001
                coverage.append(failure(source.path, error))
                continue
            coverage.append(
                FileCoverage(
                    path=source.path,
                    status="scanned",
                    extraction_mode="syntax_and_text"
                    if any(c.extraction_quality == "syntax" for c in candidates)
                    else "text_fallback",
                )
            )
            findings.extend(current)
        unique = {(f.path, f.span): f for f in reversed(findings)}
        file_order = {source.path: index for index, source in enumerate(request.files)}
        ordered = sorted(
            unique.values(),
            key=lambda finding: (
                file_order[finding.path],
                finding.span.start.line,
                finding.span.start.column,
                finding.span.end.line,
                finding.span.end.column,
            ),
        )
        return scan_result(
            request.request_id,
            tuple(coverage),
            tuple(ordered),
            self.identity,
            (perf_counter() - started) * 1000,
        )

    def _classify(self, candidates: tuple[Candidate, ...]) -> list[Finding]:
        current = []
        remaining = []
        for candidate in candidates:
            match = self.bypass.match(candidate) if self.bypass_enabled else None
            if match is None:
                remaining.append(candidate)
            else:
                rule, kind = match
                current.append(
                    Finding(
                        path=candidate.path,
                        span=candidate.span,
                        secret_type=kind,
                        decision_source="rule",
                        reason_codes=(ReasonCode.rule_match,),
                        rule_id=rule,
                        rule_version=self.identity.rules_version,
                        fingerprint=self.fingerprinter.fingerprint(candidate.raw_value),
                    )
                )
        if remaining:
            batch = tuple(remaining)
            rows = self.features.extract(batch)
            if len(rows) != len(batch) or any(
                len(row) != len(self.features.feature_order) for row in rows
            ):
                raise ValueError("feature_shape")
            predictions = self.scorer.score(batch, rows)
            if len(predictions) != len(batch) or tuple(
                p.candidate_id for p in predictions
            ) != tuple(c.candidate_id for c in batch):
                raise ValueError("prediction_alignment")
            for candidate, prediction in zip(batch, predictions, strict=True):
                if prediction.decision == "non_secret":
                    continue
                kind = max(
                    (p for p in prediction.probabilities if p.secret_type != SecretType.non_secret),
                    key=lambda p: p.probability,
                ).secret_type
                current.append(
                    Finding(
                        path=candidate.path,
                        span=candidate.span,
                        secret_type=kind,
                        decision_source="model",
                        decision=prediction.decision,
                        score=prediction.p_secret,
                        reason_codes=prediction.reason_codes,
                        fingerprint=self.fingerprinter.fingerprint(candidate.raw_value),
                    )
                )
        return current


def failure(path: str, error: Exception) -> FileCoverage:
    if isinstance(error, OverflowError):
        return FileCoverage(path=path, status="skipped", reason="resource_limit")
    return FileCoverage(path=path, status="failed", reason="backend_error")
