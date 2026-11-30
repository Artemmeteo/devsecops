from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agenticsec.project_inputs.models import MAX_BLOB_BYTES, MAX_FILES, MAX_SNAPSHOT_BYTES

_MIB = 1024**2


class SnapshotUploadLimits(BaseModel):
    """Resource limits for one snapshot upload, with tunable development defaults."""

    model_config = ConfigDict(frozen=True, validate_default=True)

    max_body_bytes: int = Field(default=32 * _MIB, gt=0)
    max_archive_bytes: int = Field(default=24 * _MIB, gt=0)
    max_tar_bytes: int = Field(
        default=80 * _MIB, gt=0, description="Decompressed tar bytes including headers and padding"
    )
    max_snapshot_bytes: int = Field(
        default=64 * _MIB,
        gt=0,
        le=MAX_SNAPSHOT_BYTES,
        description="Total file and SBOM payload bytes",
    )
    max_file_bytes: int = Field(default=8 * _MIB, gt=0, le=MAX_BLOB_BYTES)
    max_files: int = Field(
        default=2000, gt=0, le=MAX_FILES, description="Combined file and SBOM count"
    )
    max_tar_entries: int = Field(default=4000, gt=0)
    max_sbom_bytes: int = Field(default=4 * _MIB, gt=0, le=MAX_BLOB_BYTES)
    max_sboms: int = Field(default=8, gt=0, le=MAX_FILES)
    max_metadata_bytes: int = Field(default=64 * 1024, gt=0)
    body_timeout_seconds: float = Field(default=30.0, gt=0, allow_inf_nan=False)
    max_concurrent_uploads: int = Field(default=2, gt=0)

    @model_validator(mode="after")
    def validate_bounds(self) -> Self:
        if self.max_archive_bytes > self.max_body_bytes:
            raise ValueError("max_archive_bytes cannot exceed max_body_bytes")
        if self.max_metadata_bytes > self.max_body_bytes:
            raise ValueError("max_metadata_bytes cannot exceed max_body_bytes")
        if self.max_sbom_bytes > self.max_body_bytes:
            raise ValueError("max_sbom_bytes cannot exceed max_body_bytes")
        if self.max_snapshot_bytes > self.max_tar_bytes:
            raise ValueError("max_snapshot_bytes cannot exceed max_tar_bytes")
        if self.max_file_bytes > self.max_snapshot_bytes:
            raise ValueError("max_file_bytes cannot exceed max_snapshot_bytes")
        if self.max_sbom_bytes > self.max_snapshot_bytes:
            raise ValueError("max_sbom_bytes cannot exceed max_snapshot_bytes")
        if self.max_sboms > self.max_files:
            raise ValueError("max_sboms cannot exceed max_files")
        return self
