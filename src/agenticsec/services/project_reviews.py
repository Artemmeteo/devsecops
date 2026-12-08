"""Admission and scoped reads for manually requested project reviews."""

from uuid import UUID, uuid4

from project_review.application.ports import ReviewReportReader, ReviewReportUnavailableError

from agenticsec.application.ports.project_review import (
    ReviewReceipt,
    ReviewStore,
    ReviewSubmission,
    StoredReview,
)
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT


class ReviewRunNotFoundError(LookupError):
    """The run is missing or outside the caller's project scope."""

    def __init__(self) -> None:
        super().__init__("review_run_not_found")


class ReviewRunNotReadyError(Exception):
    """The run has yet to produce a reviewable report."""

    def __init__(self) -> None:
        super().__init__("review_run_not_ready")


class ReviewNotFoundError(LookupError):
    """The review is missing or outside the caller's project scope."""

    def __init__(self) -> None:
        super().__init__("review_not_found")


class ProjectReviews:
    def __init__(
        self,
        reader: ReviewReportReader,
        store: ReviewStore,
        workflow_version: int,
        *,
        excerpt_projects: frozenset[str] = frozenset(),
    ) -> None:
        if type(workflow_version) is not int or workflow_version < 1:
            raise ValueError("invalid_workflow_version")
        self._reader = reader
        self._store = store
        self._workflow_version = workflow_version
        self._excerpt_projects = excerpt_projects

    async def create(
        self, run_id: UUID, allowed_projects: frozenset[str], idempotency_key: str
    ) -> ReviewReceipt:
        report = await self._reader.get_report(run_id, allowed_projects)
        if report is None:
            raise ReviewRunNotFoundError()
        if report == "not_ready":
            raise ReviewRunNotReadyError()
        if report.scan.project_id not in allowed_projects:
            raise ReviewRunNotFoundError()
        if report.scan.run_id != run_id:
            raise ReviewReportUnavailableError()
        return await self._store.submit(
            ReviewSubmission(
                review_id=uuid4(),
                scan=report.scan,
                idempotency_key=idempotency_key,
                workflow_version=self._workflow_version,
                data_mode=(
                    "approved_excerpts"
                    if report.scan.profile_id != PROJECT_PILOT.profile_id
                    and report.scan.project_id in self._excerpt_projects
                    else "metadata_only"
                ),
            )
        )

    async def get(self, review_id: UUID, allowed_projects: frozenset[str]) -> StoredReview:
        review = await self._store.get_review(review_id, allowed_projects)
        if review is None:
            raise ReviewNotFoundError()
        return review
