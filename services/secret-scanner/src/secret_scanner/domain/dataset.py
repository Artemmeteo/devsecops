"""Canonical annotations: ground truth is separate from inference candidates."""

from typing import Literal

from pydantic import Field, SecretStr

from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.models import SecretType, Span


class CanonicalSample(ValueModel):
    source: Literal["creddata", "secretbench"]
    source_revision: str
    sample_id: str
    repository_id: str
    repository_group: str
    commit: str | None = None
    original_coordinates: tuple[int, int, int, int] | None = None
    original_crypto: str = ""
    original_predefined_pattern: str = ""
    path: str = Field(repr=False)
    span: Span | None = None
    raw_value: SecretStr = Field(default_factory=lambda: SecretStr(""), exclude=True, repr=False)
    context: SecretStr = Field(default_factory=lambda: SecretStr(""), exclude=True, repr=False)
    original_label: str
    original_binary_label: bool | None
    binary_label: bool | None
    normalized_label: SecretType | None
    original_category: str
    normalized_category: str
    label_provenance: str
    label_quality: Literal["binary_reviewed", "type_supported", "needs_review"]
    audit_reasons: tuple[str, ...] = ()
    context_status: Literal[
        "available", "missing_file", "invalid_span", "invalid_encoding", "line_annotation"
    ]
    split: Literal["train", "validation", "test", "excluded"] = "excluded"
    dedup_group: str = "unassigned"
    preprocessing_version: str = "canonical-2.1"
    label_mapping_version: str = "labels-2.1"


class LabelDecision(ValueModel):
    binary: bool | None
    label: SecretType | None
    category: str
    quality: Literal["binary_reviewed", "type_supported", "needs_review"]
    reasons: tuple[str, ...] = ()
