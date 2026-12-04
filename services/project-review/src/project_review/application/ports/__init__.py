"""Asynchronous boundaries for report access and project review roles."""

from typing import Literal, Protocol
from uuid import UUID

from project_review.models import (
    EvidenceVerdict,
    ExcerptRef,
    Recommendation,
    ReviewCoverageSummary,
    ReviewFinding,
    ReviewGroup,
    ReviewReport,
    RoleProvenance,
    ScanRef,
    SourceExcerpt,
)


class ReviewReportUnavailableError(Exception):
    """Report storage or transport failed. Safe to present at the application boundary."""

    def __init__(self) -> None:
        super().__init__("review_report_unavailable")


class ReviewReportReader(Protocol):
    async def get_report(
        self, run_id: UUID, allowed_projects: frozenset[str]
    ) -> ReviewReport | Literal["not_ready"] | None: ...


class EvidenceReader(Protocol):
    async def read_excerpt(self, scan: ScanRef, ref: ExcerptRef) -> SourceExcerpt | None: ...


class GroupExcerptAccess(Protocol):
    async def read_excerpt(
        self, ref: str, start_line: int, end_line: int
    ) -> SourceExcerpt | None: ...


class EvidenceVerifier(Protocol):
    async def verify(
        self, group: ReviewGroup, excerpts: GroupExcerptAccess | None
    ) -> tuple[EvidenceVerdict, RoleProvenance]: ...


class RecommendationWriter(Protocol):
    async def recommend(
        self,
        verdict: EvidenceVerdict,
        findings: tuple[ReviewFinding, ...],
        coverage: ReviewCoverageSummary,
    ) -> tuple[Recommendation, RoleProvenance]: ...
