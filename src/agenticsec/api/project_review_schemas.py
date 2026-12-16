from uuid import UUID

from project_review.models import Digest, ErrorCode, ReviewResultPayload, Version
from pydantic import BaseModel

from agenticsec.application.ports.project_review import ReviewStatus


class ReviewAccepted(BaseModel):
    review_id: UUID
    status: ReviewStatus


class ReviewStatusResponse(ReviewAccepted):
    run_id: UUID
    snapshot_id: Digest
    workflow_version: Version
    result: ReviewResultPayload | None = None
    error_code: ErrorCode | None = None
