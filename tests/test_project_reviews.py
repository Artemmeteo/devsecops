import json
from datetime import UTC, datetime
from unittest.mock import create_autospec
from uuid import UUID

import pytest
from project_review.application.ports import ReviewReportReader, ReviewReportUnavailableError
from project_review.models import ReviewReport, ScanRef
from pydantic import ValidationError

from agenticsec.application.ports.project_review import (
    ReviewAdmissionFullError,
    ReviewIdempotencyConflictError,
    ReviewJobMessage,
    ReviewReceipt,
    ReviewStore,
    ReviewSubmission,
    StoredReview,
)
from agenticsec.services.project_reviews import (
    ProjectReviews,
    ReviewNotFoundError,
    ReviewRunNotFoundError,
    ReviewRunNotReadyError,
)

SCAN = ScanRef(
    run_id=UUID(int=1),
    project_id="demo",
    snapshot_id="a" * 64,
    profile_id="project-analysis",
    profile_version=2,
)
REPORT = ReviewReport(scan=SCAN, outcome="partial", executions=())
ALLOWED_PROJECTS = frozenset({"demo"})
KEY = "request-1"
REVIEW_ID = UUID(int=2)


def test_job_wire_contract_requires_v1_uuid_and_positive_integer_generation():
    body = {"schema_version": 1, "review_id": str(REVIEW_ID), "dispatch_generation": 1}
    message = ReviewJobMessage.model_validate_json(json.dumps(body))
    assert message.review_id == REVIEW_ID and message.dispatch_generation == 1
    for invalid in (
        {"schema_version": True},
        {"schema_version": 1.0},
        {"schema_version": 2},
        {"dispatch_generation": False},
        {"dispatch_generation": 0},
        {"dispatch_generation": "1"},
        {"review_id": "invalid"},
        {"extra": "unexpected"},
    ):
        with pytest.raises(ValidationError):
            ReviewJobMessage.model_validate_json(json.dumps(body | invalid))
    for missing in body:
        with pytest.raises(ValidationError):
            ReviewJobMessage.model_validate_json(
                json.dumps({k: v for k, v in body.items() if k != missing})
            )


@pytest.fixture
def reader():
    return create_autospec(ReviewReportReader, instance=True)


@pytest.fixture
def store():
    return create_autospec(ReviewStore, instance=True)


@pytest.mark.parametrize("outcome", ["completed", "partial", "skipped", "failed"])
async def test_ready_report_uses_only_reader_and_store(reader, store, outcome):
    reader.get_report.return_value = REPORT.model_copy(update={"outcome": outcome})

    async def accept(submission: ReviewSubmission) -> ReviewReceipt:
        return ReviewReceipt(
            review_id=submission.review_id, status="pending_dispatch", replayed=False
        )

    store.submit.side_effect = accept
    receipt = await ProjectReviews(reader, store, workflow_version=3).create(
        SCAN.run_id, ALLOWED_PROJECTS, KEY
    )

    reader.get_report.assert_awaited_once_with(SCAN.run_id, ALLOWED_PROJECTS)
    store.submit.assert_awaited_once_with(
        ReviewSubmission(
            review_id=receipt.review_id,
            scan=SCAN,
            workflow_version=3,
            idempotency_key=KEY,
            data_mode="metadata_only",
        )
    )
    assert receipt.review_id.version == 4
    assert receipt.status == "pending_dispatch"
    store.get_review.assert_not_awaited()


@pytest.mark.parametrize(
    ("report", "error", "code"),
    [
        (None, ReviewRunNotFoundError, "review_run_not_found"),
        ("not_ready", ReviewRunNotReadyError, "review_run_not_ready"),
        (
            REPORT.model_copy(update={"scan": SCAN.model_copy(update={"project_id": "other"})}),
            ReviewRunNotFoundError,
            "review_run_not_found",
        ),
        (
            REPORT.model_copy(update={"scan": SCAN.model_copy(update={"run_id": UUID(int=9)})}),
            ReviewReportUnavailableError,
            "review_report_unavailable",
        ),
    ],
)
async def test_unavailable_or_mismatched_report_never_submits(reader, store, report, error, code):
    reader.get_report.return_value = report

    with pytest.raises(error) as caught:
        await ProjectReviews(reader, store, 1, excerpt_projects=ALLOWED_PROJECTS).create(
            SCAN.run_id, ALLOWED_PROJECTS, KEY
        )

    assert str(caught.value) == code
    store.submit.assert_not_awaited()


async def test_report_reader_failure_propagates_without_submission(reader, store):
    reader.get_report.side_effect = ReviewReportUnavailableError()

    with pytest.raises(ReviewReportUnavailableError, match=r"^review_report_unavailable$"):
        await ProjectReviews(reader, store, 1).create(SCAN.run_id, ALLOWED_PROJECTS, KEY)

    store.submit.assert_not_awaited()


async def test_replay_returns_original_id_and_current_status_from_store(reader, store):
    reader.get_report.return_value = REPORT
    replay = ReviewReceipt(review_id=REVIEW_ID, status="running", replayed=True)
    store.submit.return_value = replay
    service = ProjectReviews(reader, store, 2)

    assert await service.create(SCAN.run_id, ALLOWED_PROJECTS, KEY) is replay
    assert store.submit.await_args.args[0].review_id != replay.review_id
    store.submit.assert_awaited_once()


@pytest.mark.parametrize(
    ("profile_id", "projects", "mode"),
    [
        ("project-analysis", frozenset({"other"}), "metadata_only"),
        ("project-analysis", ALLOWED_PROJECTS, "approved_excerpts"),
        ("project-pilot", ALLOWED_PROJECTS, "metadata_only"),
        ("pilot", ALLOWED_PROJECTS, "approved_excerpts"),
    ],
)
async def test_ready_report_project_selects_saved_mode(reader, store, profile_id, projects, mode):
    scan = SCAN.model_copy(update={"profile_id": profile_id})
    reader.get_report.return_value = REPORT.model_copy(update={"scan": scan})
    await ProjectReviews(reader, store, 1, excerpt_projects=projects).create(
        SCAN.run_id, ALLOWED_PROJECTS, KEY
    )
    (submission,) = store.submit.await_args.args
    assert submission.scan == scan and submission.data_mode == mode


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ReviewIdempotencyConflictError, "review_idempotency_conflict"),
        (ReviewAdmissionFullError, "review_admission_full"),
    ],
)
async def test_store_resolves_admission_and_idempotency(reader, store, error, code):
    reader.get_report.return_value = REPORT
    store.submit.side_effect = error(code)

    with pytest.raises(error) as caught:
        await ProjectReviews(reader, store, 1).create(SCAN.run_id, ALLOWED_PROJECTS, KEY)

    assert str(caught.value) == code
    store.submit.assert_awaited_once()


async def test_get_returns_existing_review_without_result(reader, store):
    pending = StoredReview(
        review_id=REVIEW_ID,
        scan=SCAN,
        workflow_version=1,
        data_mode="metadata_only",
        status="pending_dispatch",
        dispatch_generation=1,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        finished_at=None,
        result=None,
        error_code=None,
    )
    store.get_review.return_value = pending
    service = ProjectReviews(reader, store, 1)

    assert await service.get(REVIEW_ID, ALLOWED_PROJECTS) is pending
    store.get_review.assert_awaited_once_with(REVIEW_ID, ALLOWED_PROJECTS)
    reader.get_report.assert_not_awaited()
    store.submit.assert_not_awaited()


async def test_get_missing_or_inaccessible_review_raises_not_found(reader, store):
    store.get_review.return_value = None
    scope = frozenset({"other"})

    with pytest.raises(ReviewNotFoundError, match=r"^review_not_found$"):
        await ProjectReviews(reader, store, 1).get(REVIEW_ID, scope)

    store.get_review.assert_awaited_once_with(REVIEW_ID, scope)


@pytest.mark.parametrize("version", [0, -1, True])
def test_workflow_version_must_be_a_positive_integer(reader, store, version):
    with pytest.raises(ValueError, match=r"^invalid_workflow_version$"):
        ProjectReviews(reader, store, version)
