from datetime import datetime
from typing import Literal, Self

from pydantic import Field, model_validator

from secret_scanner.domain.base import Identifier, Probability, RelativePath, Sha256, ValueModel
from secret_scanner.domain.models import SecretType


class Component(ValueModel):
    role: Literal["extractor", "rules", "features", "scorer", "calibration"]
    path: RelativePath
    sha256: Sha256
    format: Identifier


class Feature(ValueModel):
    name: Identifier
    dtype: Literal["float32", "float64", "int64", "bool"]


class ClassMapping(ValueModel):
    label: Identifier
    secret_type: SecretType


class Thresholds(ValueModel):
    non_secret_max: Probability
    secret_min: Probability

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.non_secret_max >= self.secret_min:
            raise ValueError("overlapping_thresholds")
        return self


class Preprocessing(ValueModel):
    version: Identifier
    unicode_normalization: Literal["none", "NFC"]
    newline_normalization: Literal["none", "LF"]
    max_context_codepoints: int = Field(gt=0, le=65536)
    truncation: Literal["center_candidate", "head", "none"]


class Dependency(ValueModel):
    name: Identifier
    version: str = Field(min_length=1, max_length=64, pattern=r"^[0-9][A-Za-z0-9.+!-]*$")


class Provenance(ValueModel):
    created_at: datetime
    git_commit: str = Field(pattern=r"^[a-f0-9]{40}$")
    training_run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    dataset_fingerprints: tuple[Sha256, ...] = Field(min_length=1)
    dependency_lock_sha256: Sha256
    git_dirty: bool | None = None

    @model_validator(mode="after")
    def timezone_required(self) -> Self:
        if self.created_at.utcoffset() is None:
            raise ValueError("timezone_required")
        return self


class BundleManifest(ValueModel):
    schema_version: Literal["1.0"]
    variant: Literal["B0"] | None = None
    label_schema: Literal["binary-credential-v1"] | None = None
    pipeline_kind: Literal["b0"]
    components: tuple[Component, ...] = Field(min_length=1)
    feature_schema_version: Identifier
    feature_order: tuple[Feature, ...]
    class_order: tuple[ClassMapping, ...] = Field(min_length=2, max_length=5)
    thresholds: Thresholds
    extractor_version: Identifier
    rules_version: Identifier
    preprocessing: Preprocessing
    dependencies: tuple[Dependency, ...] = Field(min_length=1)
    provenance: Provenance

    @model_validator(mode="after")
    def coherent(self) -> Self:
        if self.variant is not None:
            if self.label_schema != "binary-credential-v1" or self.class_order != (
                ClassMapping(label="0", secret_type=SecretType.non_secret),
                ClassMapping(label="1", secret_type=SecretType.credential),
            ):
                raise ValueError("binary_class_order_required")
        roles = [c.role for c in self.components]
        if len({c.path for c in self.components}) != len(self.components):
            raise ValueError("duplicate_component")
        if "extractor" not in roles or "scorer" not in roles:
            raise ValueError("missing_pipeline_component")
        if self.feature_order and "features" not in roles:
            raise ValueError("missing_feature_component")
        labels = [c.label for c in self.class_order]
        types = [c.secret_type for c in self.class_order]
        if (
            len(set(labels)) != len(labels)
            or len(set(types)) != len(types)
            or SecretType.non_secret not in types
        ):
            raise ValueError("invalid_class_mapping")
        if len({f.name for f in self.feature_order}) != len(self.feature_order):
            raise ValueError("duplicate_feature")
        if len({d.name for d in self.dependencies}) != len(self.dependencies):
            raise ValueError("duplicate_dependency")
        return self
