"""Shared, synchronous extraction/rule/model cascade with safe result construction."""

from time import perf_counter
from typing import Literal, Protocol

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.application.ports.scanning import (
    CandidateExtractor,
    CandidateScorer,
    FeatureExtractor,
)
from secret_scanner.domain.models import (
    BackendIdentity,
    Candidate,
    FileCoverage,
    Finding,
    ReasonCode,
    ScanCoverage,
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
    ) -> None:
        self.extractor = extractor
        self.features = features
        self.scorer = scorer
        self.bypass = bypass
        self.fingerprinter = fingerprinter
        self.identity = identity
        self.bypass_enabled = bypass_enabled

    def scan(self, request: ScanRequest) -> ScanResult:
        started = perf_counter()
        coverage = []
        findings = []
        for source in request.files:
            current = []
            if "\x00" in source.content.get_secret_value():
                coverage.append(
                    FileCoverage(path=source.path, status="skipped", reason="binary_content")
                )
                continue
            try:
                candidates = self.extractor.extract(source)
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
                        raise ValueError("feature_shape")  # noqa: TRY301 - scrubbed boundary
                    predictions = self.scorer.score(batch, rows)
                    if len(predictions) != len(batch) or tuple(
                        p.candidate_id for p in predictions
                    ) != tuple(c.candidate_id for c in batch):
                        raise ValueError("prediction_alignment")  # noqa: TRY301 - scrubbed boundary
                    for candidate, prediction in zip(batch, predictions, strict=True):
                        if prediction.decision == "non_secret":
                            continue
                        kind = max(
                            (
                                p
                                for p in prediction.probabilities
                                if p.secret_type != SecretType.non_secret
                            ),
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
                coverage.append(
                    FileCoverage(
                        path=source.path,
                        status="scanned",
                        extraction_mode="syntax_and_text"
                        if source.path.endswith(".py")
                        else "text_fallback",
                    )
                )
                findings.extend(current)
            except OverflowError:
                coverage.append(
                    FileCoverage(path=source.path, status="skipped", reason="resource_limit")
                )
            except Exception:  # noqa: BLE001 - neither exception text nor source crosses boundary
                coverage.append(
                    FileCoverage(path=source.path, status="failed", reason="backend_error")
                )
        scanned = sum(c.status == "scanned" for c in coverage)
        status: Literal["completed", "partial", "failed"] = (
            "completed" if scanned == len(coverage) else "partial" if scanned else "failed"
        )
        # Same span cannot be counted twice when multiple rules match.
        unique = {(f.path, f.span): f for f in reversed(findings)}
        return ScanResult(
            request_id=request.request_id,
            status=status,
            findings=tuple(unique.values()),
            coverage=ScanCoverage(files=tuple(coverage)),
            warnings=() if status == "completed" else ("incomplete_scan",),
            duration_ms=(perf_counter() - started) * 1000,
            backend=self.identity,
        )
