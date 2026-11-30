from uuid import UUID

import pytest
from pydantic import ValidationError

from agenticsec.project_runs.jobs import (
    AnalyzerJob,
    CheckKind,
    Requirement,
    RuleBundleRef,
    WorkerPool,
)
from agenticsec.project_runs.profiles import Requirement as ProfileRequirement
from agenticsec.project_runs.targets import SourceTreeTarget, target_id


@pytest.fixture
def job() -> AnalyzerJob:
    target = SourceTreeTarget(root="src/app")
    return AnalyzerJob(
        project_id="test-project",
        run_id=UUID(int=1),
        execution_id=UUID(int=2),
        snapshot_id="a" * 64,
        profile_id="standard.v1",
        profile_version=1,
        step_key="scan-secrets",
        requirement="optional",
        analyzer_key="secrets.example",
        check_kind=CheckKind.secrets,
        worker_pool=WorkerPool.secret,
        target_id=target_id(target),
        target=target,
        timeout_seconds=60,
        rules=RuleBundleRef(bundle_id="standard", version="1.2.3", sha256="b" * 64),
    )


def test_analyzer_job_json_round_trip(job: AnalyzerJob) -> None:
    restored = AnalyzerJob.model_validate_json(job.model_dump_json())
    assert restored == job
    assert restored.schema_version == 1


def test_requirement_is_still_exported_from_profiles() -> None:
    assert ProfileRequirement is Requirement


def test_analyzer_job_defaults_to_required_when_reading_old_json(job: AnalyzerJob) -> None:
    restored = AnalyzerJob.model_validate_json(job.model_dump_json(exclude={"requirement"}))
    assert restored.requirement == "required"


def test_analyzer_job_rejects_unknown_requirement(job: AnalyzerJob) -> None:
    payload = job.model_dump(mode="json") | {"requirement": "recommended"}
    with pytest.raises(ValidationError) as error:
        AnalyzerJob.model_validate(payload)
    assert error.value.errors()[0]["loc"] == ("requirement",)


def test_analyzer_job_accepts_absent_rules(job: AnalyzerJob) -> None:
    restored = AnalyzerJob.model_validate_json(job.model_dump_json(exclude={"rules"}))
    assert restored.rules is None


def test_analyzer_job_rejects_a_digest_for_another_target(job: AnalyzerJob) -> None:
    payload = job.model_dump(mode="json")
    payload["target_id"] = target_id(SourceTreeTarget(root="src/other"))
    with pytest.raises(ValidationError, match="target_id_mismatch"):
        AnalyzerJob.model_validate(payload)


@pytest.mark.parametrize("version", [0, 2, True, 1.0])
def test_analyzer_job_rejects_an_unknown_schema_version(
    job: AnalyzerJob, version: int | float
) -> None:
    payload = job.model_dump(mode="json")
    payload["schema_version"] = version
    with pytest.raises(ValidationError) as error:
        AnalyzerJob.model_validate(payload)
    assert error.value.errors()[0]["loc"] == ("schema_version",)


def test_analyzer_job_rejects_extra_fields(job: AnalyzerJob) -> None:
    payload = job.model_dump(mode="json")
    payload["attempt_id"] = str(UUID(int=3))
    with pytest.raises(ValidationError) as error:
        AnalyzerJob.model_validate(payload)
    assert error.value.errors()[0]["type"] == "extra_forbidden"
    assert error.value.errors()[0]["loc"] == ("attempt_id",)


@pytest.mark.parametrize("field", ["profile_version", "timeout_seconds"])
@pytest.mark.parametrize("value", [0, -1, 1.5, True, "1"])
def test_analyzer_job_requires_positive_integers(
    job: AnalyzerJob, field: str, value: int | float | str
) -> None:
    payload = job.model_dump(mode="json")
    payload[field] = value
    with pytest.raises(ValidationError) as error:
        AnalyzerJob.model_validate(payload)
    assert error.value.errors()[0]["loc"] == (field,)


@pytest.mark.parametrize("field", ["profile_id", "step_key", "analyzer_key"])
def test_analyzer_job_rejects_invalid_keys(job: AnalyzerJob, field: str) -> None:
    payload = job.model_dump(mode="json")
    payload[field] = "invalid/key"
    with pytest.raises(ValidationError) as error:
        AnalyzerJob.model_validate(payload)
    assert error.value.errors()[0]["loc"] == (field,)


def test_analyzer_job_is_immutable(job: AnalyzerJob) -> None:
    with pytest.raises(ValidationError) as error:
        job.timeout_seconds = 30
    assert error.value.errors()[0]["type"] == "frozen_instance"
