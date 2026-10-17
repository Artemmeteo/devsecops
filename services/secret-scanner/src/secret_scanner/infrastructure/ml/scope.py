import hashlib
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr

from secret_scanner.domain.base import RelativePath, Sha256, ValueModel
from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import SourceFile
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor


class ProfileScope(ValueModel):
    schema_version: Literal["profile-scope-3.1"] = "profile-scope-3.1"
    snapshot_sha256: Sha256
    seed: int = 20261016
    count: Literal[64] = 64
    validation: tuple[RelativePath, ...] = Field(min_length=64, max_length=64)
    test: tuple[RelativePath, ...] = Field(min_length=64, max_length=64)


def ensure_scope(
    path: Path, records: list[CanonicalSample], files: dict[str, str], digest: str
) -> ProfileScope:
    if path.exists():
        scope = ProfileScope.model_validate_json(path.read_bytes())
        if scope.snapshot_sha256 != digest:
            raise ValueError("profile_snapshot_mismatch")
        return scope
    selected = {}
    extractor = TextCandidateExtractor()
    for split in ["validation", "test"]:
        paths = {r.path for r in records if r.split == split}
        ranked = sorted(
            paths, key=lambda p: hashlib.sha256(("20261016:profile:" + p).encode()).hexdigest()
        )
        eligible = []
        for name in ranked:
            if name not in files:
                continue
            try:
                extractor.extract(SourceFile(path=name, content=SecretStr(files[name])))
            except (ValueError, OverflowError):
                continue
            eligible.append(name)
            if len(eligible) == 64:
                break
        selected[split] = tuple(eligible)
    scope = ProfileScope(
        snapshot_sha256=digest, validation=selected["validation"], test=selected["test"]
    )
    path.write_text(scope.model_dump_json(indent=2))
    return scope


class TestSubset(ValueModel):
    schema_version: Literal["test-subset-3.1"] = "test-subset-3.1"
    snapshot_sha256: Sha256
    frozen_configs_sha256: Sha256
    fraction: float = Field(gt=0, le=1)
    seed: int = 20261016
    unit: Literal["files_with_all_annotations"] = "files_with_all_annotations"
    original_test_files: int = Field(gt=0)
    paths: tuple[RelativePath, ...] = Field(min_length=1)
    profile_paths: tuple[RelativePath, ...] = Field(min_length=1, max_length=64)
    test_history: str = (
        "User requested a smaller test after B0 full test and interrupted E0 test; "
        "model selection and thresholds remain frozen from validation."
    )


def ensure_test_subset(
    path: Path,
    records: list[CanonicalSample],
    files: dict[str, str],
    digest: str,
    frozen_digest: str,
    fraction: float,
) -> TestSubset:
    import math

    if path.exists():
        scope = TestSubset.model_validate_json(path.read_bytes())
        if (
            scope.snapshot_sha256 != digest
            or scope.frozen_configs_sha256 != frozen_digest
            or scope.fraction != fraction
            or len(scope.paths) != len(set(scope.paths))
            or not set(scope.paths) <= {r.path for r in records if r.split == "test"}
            or not set(scope.profile_paths) <= set(scope.paths)
        ):
            raise ValueError("test_subset_mismatch")
        return scope
    paths = {r.path for r in records if r.split == "test"}
    ranked = sorted(
        paths, key=lambda p: hashlib.sha256(("20261016:test-subset:" + p).encode()).hexdigest()
    )
    chosen = ranked[: max(1, math.ceil(len(paths) * fraction))]
    extractor = TextCandidateExtractor()
    profile = []
    for name in chosen:
        if name not in files:
            continue
        try:
            extractor.extract(SourceFile(path=name, content=SecretStr(files[name])))
        except (ValueError, OverflowError):
            continue
        profile.append(name)
        if len(profile) >= max(1, math.ceil(64 * fraction)):
            break
    scope = TestSubset(
        snapshot_sha256=digest,
        frozen_configs_sha256=frozen_digest,
        fraction=fraction,
        original_test_files=len(paths),
        paths=tuple(chosen),
        profile_paths=tuple(profile),
    )
    path.write_text(scope.model_dump_json(indent=2))
    return scope
