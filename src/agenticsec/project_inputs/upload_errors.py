from typing import Literal


class SnapshotUploadError(ValueError):
    """A public upload failure whose code contains no client-supplied data."""

    def __init__(
        self,
        code: Literal[
            "upload_limit_exceeded",
            "archive_sha256_mismatch",
            "invalid_archive",
            "sbom_sha256_mismatch",
            "invalid_sbom",
            "invalid_snapshot_metadata",
            "invalid_multipart",
            "upload_timeout",
        ],
    ) -> None:
        self.code = code
        super().__init__(code)
