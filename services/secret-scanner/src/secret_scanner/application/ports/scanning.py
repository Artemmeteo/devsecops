"""Async boundary for callers; all pipeline ports are synchronous/blocking."""

from typing import Protocol

from secret_scanner.domain.models import (
    Candidate,
    CandidatePrediction,
    ScanRequest,
    ScanResult,
    SourceFile,
)


class SecretScanClient(Protocol):
    async def scan(self, request: ScanRequest) -> ScanResult: ...


class ScannerBackend(Protocol):
    def scan(self, request: ScanRequest) -> ScanResult: ...


class CandidateExtractor(Protocol):
    def extract(self, source: SourceFile) -> tuple[Candidate, ...]: ...


class FeatureExtractor(Protocol):
    @property
    def feature_order(self) -> tuple[str, ...]: ...

    def extract(self, candidates: tuple[Candidate, ...]) -> tuple[tuple[float, ...], ...]: ...


class ContextEncoder(Protocol):
    def encode(self, candidates: tuple[Candidate, ...]) -> tuple[tuple[float, ...], ...]: ...


class CandidateScorer(Protocol):
    def score(
        self,
        candidates: tuple[Candidate, ...],
        features: tuple[tuple[float, ...], ...],
        embeddings: tuple[tuple[float, ...], ...] | None = None,
    ) -> tuple[CandidatePrediction, ...]: ...
