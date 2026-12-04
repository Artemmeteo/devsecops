import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from agenticsec.config import Environment, Settings
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_inputs.models import MAX_BLOB_BYTES, MAX_FILES, MAX_SNAPSHOT_BYTES
from agenticsec.project_runs.jobs import WorkerPool
from agenticsec.project_runs.project_analysis_profile import PROJECT_ANALYSIS
from tests.fakes import DATABASE_DSN


def test_project_profiles_default_to_empty_and_resolve_json_in_order(monkeypatch):
    settings = Settings(database_dsn=DATABASE_DSN)
    assert settings.enabled_project_profiles == settings.project_run_profiles == ()
    ids = ["project-pilot", "config-pilot", "code-pilot", "supply-chain-pilot"]
    refs = [{"profile_id": name, "profile_version": 1} for name in ids]
    monkeypatch.setenv("AGENTICSEC_ENABLED_PROJECT_PROFILES", json.dumps(refs))
    selected = Settings(database_dsn=DATABASE_DSN, environment="production").project_run_profiles
    assert [(p.profile_id, p.profile_version) for p in selected] == [(name, 1) for name in ids]


def test_project_analysis_v1_is_enabled_by_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "AGENTICSEC_ENABLED_PROJECT_PROFILES",
        '[{"profile_id":"project-analysis","profile_version":1}]',
    )

    settings = Settings(database_dsn=DATABASE_DSN, environment="production")

    assert settings.project_run_profiles == (PROJECT_ANALYSIS,)


@pytest.mark.parametrize(
    ("refs", "error"),
    [
        ([{"profile_id": "code-pilot", "profile_version": 1}] * 2, "Duplicate"),
        ([{"profile_id": "unknown", "profile_version": 1}], "Unknown"),
        ([{"profile_id": "code-pilot", "profile_version": 2}], "Unknown"),
        ([{"profile_id": "code-pilot", "profile_version": "1"}], "profile_version"),
        ([{"profile_id": "code-pilot", "profile_version": 0}], "profile_version"),
        ([{"profile_id": "code-pilot", "profile_version": 1, "steps": []}], "extra_forbidden"),
    ],
)
def test_invalid_project_profile_selection_is_rejected(refs, error):
    with pytest.raises(ValidationError, match=error):
        Settings(database_dsn=DATABASE_DSN, enabled_project_profiles=refs)


def test_explicit_smoke_and_legacy_flag_enable_one_development_profile(monkeypatch):
    monkeypatch.setenv("AGENTICSEC_FOUNDATION_SMOKE_ENABLED", "true")
    monkeypatch.setenv(
        "AGENTICSEC_ENABLED_PROJECT_PROFILES",
        '[{"profile_id":"foundation-smoke","profile_version":1}]',
    )
    (profile,) = Settings(database_dsn=DATABASE_DSN).project_run_profiles
    assert profile.profile_id == "foundation-smoke"
    with pytest.raises(ValidationError, match="requires development"):
        Settings(database_dsn=DATABASE_DSN, environment="production")


def test_settings_read_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Check that only variables with the app prefix are read."""
    monkeypatch.setenv("AGENTICSEC_ENVIRONMENT", "production")
    monkeypatch.setenv("AGENTICSEC_DATABASE_POOL_MAX_SIZE", "20")
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", DATABASE_DSN)

    settings = Settings(_env_file=None)

    assert settings.environment is Environment.production
    assert settings.database_pool_max_size == 20
    assert settings.database_dsn.unicode_string() == DATABASE_DSN


def test_settings_require_database_dsn() -> None:
    """Check that the DSN has no default value."""
    with pytest.raises(ValidationError, match="database_dsn"):
        Settings()


def test_settings_reject_non_positive_health_timeout() -> None:
    """Check early validation of an invalid timeout."""
    with pytest.raises(ValidationError):
        Settings(database_dsn=DATABASE_DSN, health_check_timeout_seconds=0)


def test_settings_reject_unknown_log_level() -> None:
    """Check early validation of the log level."""
    with pytest.raises(ValidationError):
        Settings(database_dsn=DATABASE_DSN, log_level="VERBOSE")


def test_settings_reject_inverted_pool_bounds() -> None:
    """Check consistency of the minimum and maximum pool size."""
    with pytest.raises(ValidationError, match="Minimum pool size"):
        Settings(database_dsn=DATABASE_DSN, database_pool_min_size=5, database_pool_max_size=4)


def test_settings_default_to_no_snapshot_root() -> None:
    settings = Settings(database_dsn=DATABASE_DSN)

    assert settings.snapshot_root is None
    assert settings.snapshot_upload_limits == SnapshotUploadLimits()


def test_settings_default_to_zero_capacity_for_new_project_pools() -> None:
    settings = Settings(database_dsn=DATABASE_DSN, _env_file=None)

    assert settings.project_pipeline.pool_limits == {
        WorkerPool.code: 1000,
        WorkerPool.config: 1000,
        WorkerPool.secret: 0,
        WorkerPool.dependencies: 0,
        WorkerPool.image: 0,
    }


def test_settings_read_project_pool_capacities_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__CODE_CAPACITY", "7")
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__CONFIG_CAPACITY", "8")
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__SECRET_CAPACITY", "9")
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__DEPENDENCIES_CAPACITY", "10")
    monkeypatch.setenv("AGENTICSEC_PROJECT_PIPELINE__IMAGE_CAPACITY", "11")

    settings = Settings(database_dsn=DATABASE_DSN, _env_file=None)

    assert settings.project_pipeline.pool_limits == {
        WorkerPool.code: 7,
        WorkerPool.config: 8,
        WorkerPool.secret: 9,
        WorkerPool.dependencies: 10,
        WorkerPool.image: 11,
    }


def test_settings_read_snapshot_upload_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    snapshot_root = tmp_path / "snapshots"
    monkeypatch.setenv("AGENTICSEC_SNAPSHOT_ROOT", str(snapshot_root))
    monkeypatch.setenv("AGENTICSEC_SNAPSHOT_UPLOAD_LIMITS__MAX_BODY_BYTES", "12582912")
    monkeypatch.setenv("AGENTICSEC_SNAPSHOT_UPLOAD_LIMITS__MAX_ARCHIVE_BYTES", "12582912")
    monkeypatch.setenv("AGENTICSEC_SNAPSHOT_UPLOAD_LIMITS__BODY_TIMEOUT_SECONDS", "12.5")

    settings = Settings(database_dsn=DATABASE_DSN)

    assert settings.snapshot_root == snapshot_root
    assert settings.snapshot_upload_limits == SnapshotUploadLimits(
        max_body_bytes=12 * 1024**2, max_archive_bytes=12 * 1024**2, body_timeout_seconds=12.5
    )


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"max_archive_bytes": 2, "max_body_bytes": 1}, "max_archive_bytes cannot exceed"),
        (
            {"max_archive_bytes": 1, "max_metadata_bytes": 2, "max_body_bytes": 1},
            "max_metadata_bytes cannot exceed",
        ),
        (
            {
                "max_archive_bytes": 1,
                "max_metadata_bytes": 1,
                "max_sbom_bytes": 2,
                "max_body_bytes": 1,
            },
            "max_sbom_bytes cannot exceed max_body_bytes",
        ),
        ({"max_snapshot_bytes": 2, "max_tar_bytes": 1}, "max_snapshot_bytes cannot exceed"),
        ({"max_snapshot_bytes": 1, "max_file_bytes": 2}, "max_file_bytes cannot exceed"),
        (
            {"max_snapshot_bytes": 1, "max_file_bytes": 1, "max_sbom_bytes": 2},
            "max_sbom_bytes cannot exceed max_snapshot_bytes",
        ),
        ({"max_files": 1, "max_sboms": 2}, "max_sboms cannot exceed"),
    ],
)
def test_settings_reject_conflicting_snapshot_upload_limits(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, int], message: str
) -> None:
    for field, value in overrides.items():
        monkeypatch.setenv(f"AGENTICSEC_SNAPSHOT_UPLOAD_LIMITS__{field.upper()}", str(value))

    with pytest.raises(ValidationError, match=message):
        Settings(database_dsn=DATABASE_DSN)


@pytest.mark.parametrize(
    ("field", "value", "error_type"),
    [
        ("max_files", MAX_FILES + 1, "less_than_equal"),
        ("max_sboms", MAX_FILES + 1, "less_than_equal"),
        ("max_file_bytes", MAX_BLOB_BYTES + 1, "less_than_equal"),
        ("max_sbom_bytes", MAX_BLOB_BYTES + 1, "less_than_equal"),
        ("max_snapshot_bytes", MAX_SNAPSHOT_BYTES + 1, "less_than_equal"),
        ("max_concurrent_uploads", 0, "greater_than"),
        ("body_timeout_seconds", 0, "greater_than"),
        ("body_timeout_seconds", "inf", "finite_number"),
    ],
)
def test_settings_reject_out_of_range_snapshot_upload_limits(
    monkeypatch: pytest.MonkeyPatch, field: str, value: int | str, error_type: str
) -> None:
    monkeypatch.setenv(f"AGENTICSEC_SNAPSHOT_UPLOAD_LIMITS__{field.upper()}", str(value))

    with pytest.raises(ValidationError) as exc_info:
        Settings(database_dsn=DATABASE_DSN)

    [error] = exc_info.value.errors()
    assert error["loc"] == ("snapshot_upload_limits", field)
    assert error["type"] == error_type
