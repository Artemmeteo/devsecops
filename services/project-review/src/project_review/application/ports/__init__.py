from typing import TYPE_CHECKING, Literal, Protocol
from uuid import UUID

from project_review.models import (
    AssessedFinding,
    FileLocation,
    FindingRef,
    Recommendation,
    ReviewCoverageSummary,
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


class SourceContextReader(Protocol):
    async def read_context(
        self, scan: ScanRef, finding_ref: FindingRef, location: FileLocation
    ) -> SourceExcerpt | SourceContextUnavailableReason: ...


class ContextEvidenceVerifier(Protocol):
    async def verify(
        self, findings: tuple[PreparedFinding, ...], *, budget: ReviewBudget
    ) -> tuple[tuple[AssessedFinding, ...], RoleProvenance]: ...


class ContextRecommendationWriter(Protocol):
    async def recommend(
        self,
        group_id: str,
        supported: tuple[tuple[PreparedFinding, AssessedFinding], ...],
        coverage: ReviewCoverageSummary,
        *,
        budget: ReviewBudget,
    ) -> tuple[tuple[Recommendation, ...], RoleProvenance]: ...
