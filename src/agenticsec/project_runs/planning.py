from collections.abc import Callable
from typing import Literal, Self
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from agenticsec.project_inputs.models import Digest, Manifest

from .jobs import AnalyzerJob, Requirement
from .models import AnalyzerKey, RunModel
from .profiles import AnalyzerProfile, ProfileStep, TargetKind
from .targets import (
    AnalyzerTarget,
    OciImageTarget,
    OciPlatform,
    SbomTarget,
    SourceTreeTarget,
    target_id,
)

type OmissionReason = Literal[
    "source_missing", "sbom_missing", "image_missing", "image_platform_missing"
]


class PlanError(ValueError):
    def __init__(self, code: Literal["project_mismatch", "image_platform_mismatch"]) -> None:
        self.code = code
        super().__init__(code)


class PlanOmission(RunModel):
    step_key: AnalyzerKey
    target_kind: TargetKind
    requirement: Requirement
    reason_code: OmissionReason


class RunPlan(RunModel):
    run_id: UUID
    project_id: str = Field(min_length=1)
    snapshot_id: Digest
    profile_id: AnalyzerKey
    profile_version: int = Field(ge=1, strict=True)
    jobs: tuple[AnalyzerJob, ...]
    omissions: tuple[PlanOmission, ...]

    @model_validator(mode="after")
    def check_jobs(self) -> Self:
        for job in self.jobs:
            if (
                job.run_id != self.run_id
                or job.project_id != self.project_id
                or job.snapshot_id != self.snapshot_id
                or job.profile_id != self.profile_id
                or job.profile_version != self.profile_version
            ):
                raise ValueError("job_plan_mismatch")
        if len({(job.step_key, job.target_id) for job in self.jobs}) != len(self.jobs):
            raise ValueError("duplicate_step_target")
        if len({job.execution_id for job in self.jobs}) != len(self.jobs):
            raise ValueError("duplicate_execution_id")
        return self


def _step_targets(
    step: ProfileStep, manifest: Manifest, image_platform: OciPlatform | None
) -> tuple[AnalyzerTarget, ...] | OmissionReason:
    if step.target_kind == "source_tree":
        prefix = "" if step.source_root is None else f"{step.source_root}/"
        if any(file.path.startswith(prefix) for file in manifest.files):
            return (SourceTreeTarget(root=step.source_root),)
        return "source_missing"

    if step.target_kind == "sbom":
        if not manifest.sboms:
            return "sbom_missing"
        keys = dict.fromkeys((sbom.media_type, sbom.blob.sha256) for sbom in manifest.sboms)
        return tuple(SbomTarget(media_type=media, blob_sha256=digest) for media, digest in keys)

    if manifest.image is None:
        return "image_missing"
    if image_platform is None:
        return "image_platform_missing"
    return (OciImageTarget(image=manifest.image, platform=image_platform),)


def plan_run(
    project_id: str,
    run_id: UUID,
    manifest: Manifest,
    profile: AnalyzerProfile,
    *,
    image_platform: OciPlatform | None = None,
    new_execution_id: Callable[[], UUID] = uuid4,
) -> RunPlan:
    if manifest.project_id != project_id:
        raise PlanError("project_mismatch")
    if manifest.origin is not None:
        if image_platform is not None and image_platform != manifest.origin.image_platform:
            raise PlanError("image_platform_mismatch")
        image_platform = manifest.origin.image_platform
    snapshot_id = manifest.snapshot_id
    jobs: list[AnalyzerJob] = []
    omissions: list[PlanOmission] = []
    for step in profile.steps:
        targets = _step_targets(step, manifest, image_platform)
        if isinstance(targets, str):
            omissions.append(
                PlanOmission(
                    step_key=step.step_key,
                    target_kind=step.target_kind,
                    requirement=step.requirement,
                    reason_code=targets,
                )
            )
            continue
        for target in targets:
            jobs.append(
                AnalyzerJob(
                    project_id=project_id,
                    run_id=run_id,
                    execution_id=new_execution_id(),
                    snapshot_id=snapshot_id,
                    profile_id=profile.profile_id,
                    profile_version=profile.profile_version,
                    step_key=step.step_key,
                    requirement=step.requirement,
                    analyzer_key=step.analyzer_key,
                    check_kind=step.check_kind,
                    worker_pool=step.worker_pool,
                    target_id=target_id(target),
                    target=target,
                    timeout_seconds=step.timeout_seconds,
                    rules=step.rules,
                )
            )
    return RunPlan(
        run_id=run_id,
        project_id=project_id,
        snapshot_id=snapshot_id,
        profile_id=profile.profile_id,
        profile_version=profile.profile_version,
        jobs=tuple(jobs),
        omissions=tuple(omissions),
    )
