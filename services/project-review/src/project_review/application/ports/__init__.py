from typing import TYPE_CHECKING, Literal, Protocol
from uuid import UUID

from project_review.models import (
    AssessedFinding,
    EvidenceVerdict,
    ExcerptRef,
    FileLocation,
    FindingRef,
    Recommendation,
    ReviewCoverageSummary,
    ReviewFinding,
    ReviewGroup,
    ReviewReport,
    RoleProvenance,
    ScanRef,
    SourceContextUnavailableReason,
    SourceExcerpt,
)

if TYPE_CHECKING:
    from project_review.application.budget import ReviewBudget
    from project_review.application.context import PreparedFinding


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


class SourceContextReader(Protocol):
    async def read_context(
        self, scan: ScanRef, finding_ref: FindingRef, location: FileLocation
    ) -> SourceExcerpt | SourceContextUnavailableReason: ...


class GroupExcerptAccess(Protocol):
    async def read_excerpt(
        self, ref: str, start_line: int, end_line: int
    ) -> SourceExcerpt | None: ...


class EvidenceVerifier(Protocol):
    async def verify(
        self, group: ReviewGroup, excerpts: GroupExcerptAccess | None
    ) -> tuple[EvidenceVerdict, RoleProvenance]: ...


class ContextEvidenceVerifier(Protocol):
    async def verify(
        self, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> tuple[tuple[AssessedFinding, ...], RoleProvenance]: ...


class RecommendationWriter(Protocol):
    async def recommend(
        self,
        verdict: EvidenceVerdict,
        findings: tuple[ReviewFinding, ...],
        coverage: ReviewCoverageSummary,
    ) -> tuple[Recommendation, RoleProvenance]: ...


class ContextRecommendationWriter(Protocol):
    async def recommend(
        self,
        group_id: str,
        supported: tuple[tuple[PreparedFinding, AssessedFinding], ...],
        coverage: ReviewCoverageSummary,
        *,
        budget: ReviewBudget,
    ) -> tuple[tuple[Recommendation, ...], RoleProvenance]: ...
