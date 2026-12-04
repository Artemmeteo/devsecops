"""Stable application errors for review callers."""

from datetime import timedelta
from typing import Literal

type WorkflowErrorCode = Literal[
    "approved_excerpts_unavailable",
    "invalid_evidence_verdict",
    "invalid_recommendation",
    "invalid_role_provenance",
]


class ReviewWorkflowError(Exception):
    def __init__(self, code: WorkflowErrorCode) -> None:
        self.code = code
        super().__init__(code)


class EvidenceIntegrityError(Exception):
    """The snapshot manifest or source blob failed verification."""

    def __init__(self) -> None:
        super().__init__("review_evidence_integrity_error")


class TransientRoleError(Exception):
    """A retryable role failure with a bounded, parsed Retry-After hint."""

    def __init__(self, retry_after: timedelta | None = None) -> None:
        if retry_after is not None and (
            not isinstance(retry_after, timedelta) or retry_after < timedelta(0)
        ):
            raise ValueError("invalid_retry_after")
        self.retry_after = min(retry_after, timedelta(minutes=5)) if retry_after else retry_after
        super().__init__("review_role_unavailable")


class PermanentRoleError(Exception):
    def __init__(
        self,
        code: Literal["review_role_failed", "review_role_input_too_large"] = "review_role_failed",
    ) -> None:
        super().__init__(code)
