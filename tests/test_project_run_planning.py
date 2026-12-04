from itertools import count
from typing import Never
from uuid import UUID

import pytest
from pydantic import ValidationError

from agenticsec.project_inputs.models import (
    BlobRef,
    Manifest,
    OciImageRef,
    SbomRef,
    SnapshotOrigin,
    SourceFileRef,
)
from agenticsec.project_runs.jobs import CheckKind, Requirement, RuleBundleRef, WorkerPool
from agenticsec.project_runs.planning import PlanError, PlanOmission, RunPlan, plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile, ProfileStep, TargetKind
from agenticsec.project_runs.project_analysis_profile import PROJECT_ANALYSIS
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT
from agenticsec.project_runs.semgrep_profile import CODE_PILOT
from agenticsec.project_runs.supply_chain_profile import SUPPLY_CHAIN_PILOT
from agenticsec.project_runs.targets import (
    OciImageTarget,
    OciPlatform,
    SbomTarget,
    SourceTreeTarget,
    target_id,
)
from agenticsec.project_runs.trivy_profile import CONFIG_PILOT

RUN_ID = UUID(int=10)
BLOB = BlobRef(sha256="a" * 64, size=1)
IMAGE = OciImageRef(reference="registry.example/demo@sha256:" + "b" * 64)
PLATFORM = OciPlatform(os="linux", architecture="arm64")
RULES = RuleBundleRef(bundle_id="demo", version="v2", sha256="f" * 64)


def step(
    key: str,
    kind: TargetKind,
    requirement: Requirement = "required",
    root: str | None = None,
) -> ProfileStep:
    return ProfileStep(
        step_key=key,
        analyzer_key="example",
        check_kind=CheckKind.vulnerabilities,
        worker_pool=WorkerPool.dependencies,
        timeout_seconds=35,
        rules=RULES,
        target_kind=kind,
        requirement=requirement,
        source_root=root,
    )


def profile(*steps: ProfileStep) -> AnalyzerProfile:
    return AnalyzerProfile(profile_id="standard", profile_version=2, steps=steps)


def unexpected_execution_id() -> Never:
    pytest.fail("execution ID requested without a job")


def test_step_order_sbom_identity_and_shared_engine_are_preserved() -> None:
    spdx = SbomRef(media_type="application/spdx+json", blob=BLOB)
    cyclonedx = SbomRef(media_type="application/vnd.cyclonedx+json", blob=BLOB)
    other = SbomRef(media_type=spdx.media_type, blob=BlobRef(sha256="c" * 64, size=2))
    manifest = Manifest(
        project_id="p",
        files=(SourceFileRef(path="app/lib/main.py", blob=BLOB),),
        sboms=(cyclonedx, other, spdx, spdx),
        image=IMAGE,
    )
    selected = profile(
        step("z", "sbom", "optional"),
        step("a", "source_tree", root="app"),
        step("y", "oci_image"),
        step("b", "source_tree", root="app"),
    )

    def build() -> RunPlan:
        sequence = count(100)
        return plan_run(
            "p",
            RUN_ID,
            manifest,
            selected,
            image_platform=PLATFORM,
            new_execution_id=lambda: UUID(int=next(sequence)),
        )

    plan = build()
    assert plan == build() == RunPlan.model_validate_json(plan.model_dump_json())
    assert not plan.omissions
    assert plan.snapshot_id == manifest.snapshot_id
    assert [(job.step_key, job.target) for job in plan.jobs] == [
        ("z", SbomTarget(media_type=spdx.media_type, blob_sha256=BLOB.sha256)),
        ("z", SbomTarget(media_type=other.media_type, blob_sha256=other.blob.sha256)),
        ("z", SbomTarget(media_type=cyclonedx.media_type, blob_sha256=BLOB.sha256)),
        ("a", SourceTreeTarget(root="app")),
        ("y", OciImageTarget(image=IMAGE, platform=PLATFORM)),
        ("b", SourceTreeTarget(root="app")),
    ]
    assert [job.requirement for job in plan.jobs] == ["optional"] * 3 + ["required"] * 3
    assert [job.execution_id for job in plan.jobs] == [UUID(int=i) for i in range(100, 106)]
    for job in plan.jobs:
        assert (
            job.analyzer_key,
            job.check_kind,
            job.worker_pool,
            job.timeout_seconds,
            job.rules,
        ) == (
            "example",
            CheckKind.vulnerabilities,
            WorkerPool.dependencies,
            35,
            RULES,
        )


def test_all_missing_inputs_keep_requirement_and_reason_in_step_order() -> None:
    manifest = Manifest(project_id="p", files=())
    selected = profile(
        step("image", "oci_image", "optional"), step("src", "source_tree"), step("deps", "sbom")
    )
    plan = plan_run("p", RUN_ID, manifest, selected, new_execution_id=unexpected_execution_id)
    assert plan.jobs == ()
    assert [(o.step_key, o.target_kind, o.requirement, o.reason_code) for o in plan.omissions] == [
        ("image", "oci_image", "optional", "image_missing"),
        ("src", "source_tree", "required", "source_missing"),
        ("deps", "sbom", "required", "sbom_missing"),
    ]


def test_missing_platform_and_directory_boundary_with_a_whole_tree_job() -> None:
    manifest = Manifest(
        project_id="p",
        image=IMAGE,
        files=(
            SourceFileRef(path="application/main.py", blob=BLOB),
            SourceFileRef(path="app", blob=BLOB),
        ),
    )
    selected = profile(
        step("scope", "source_tree", root="app"),
        step("all", "source_tree"),
        step("image", "oci_image"),
    )
    plan = plan_run("p", RUN_ID, manifest, selected, new_execution_id=lambda: UUID(int=1))
    assert [(job.step_key, job.target) for job in plan.jobs] == [("all", SourceTreeTarget())]
    assert [(o.step_key, o.reason_code) for o in plan.omissions] == [
        ("scope", "source_missing"),
        ("image", "image_platform_missing"),
    ]


def test_project_mismatch_precedes_id_allocation() -> None:
    manifest = Manifest(project_id="other", files=(SourceFileRef(path="main.py", blob=BLOB),))
    with pytest.raises(PlanError, match=r"^project_mismatch$") as error:
        plan_run(
            "p",
            RUN_ID,
            manifest,
            profile(step("src", "source_tree")),
            new_execution_id=unexpected_execution_id,
        )
    assert error.value.code == "project_mismatch"


def test_v2_plan_uses_stored_platform_and_rejects_conflicting_override() -> None:
    manifest = Manifest(
        version=2,
        project_id="p",
        revision="c" * 64,
        files=(),
        image=IMAGE,
        origin=SnapshotOrigin(repository_id="repo", image_platform=PLATFORM),
    )
    selected = profile(step("image", "oci_image"))
    for platform in (None, PLATFORM):
        plan = plan_run("p", RUN_ID, manifest, selected, image_platform=platform)
        [job] = plan.jobs
        assert job.target == OciImageTarget(image=IMAGE, platform=PLATFORM)

    with pytest.raises(PlanError) as error:
        plan_run(
            "p",
            RUN_ID,
            manifest,
            selected,
            image_platform=OciPlatform(os="linux", architecture="amd64"),
            new_execution_id=unexpected_execution_id,
        )
    assert error.value.code == "image_platform_mismatch"


@pytest.mark.parametrize("kind", ["sbom", "oci_image"])
def test_source_root_is_only_valid_for_a_source_step(kind: TargetKind) -> None:
    with pytest.raises(ValidationError, match="source_root_requires_source_tree"):
        step("invalid", kind, root="app")


def test_profile_validates_roots_and_requires_unique_ordered_steps() -> None:
    with pytest.raises(ValidationError, match="invalid_relative_path"):
        step("src", "source_tree", root="../app")
    with pytest.raises(ValidationError):
        profile()
    with pytest.raises(ValidationError, match="duplicate_step_key"):
        profile(step("src", "source_tree"), step("src", "sbom"))
    with pytest.raises(ValidationError, match="unordered_steps"):
        AnalyzerProfile.model_validate(
            {"profile_id": "p", "profile_version": 1, "steps": {step("src", "source_tree")}}
        )


@pytest.fixture
def single_job_plan() -> RunPlan:
    manifest = Manifest(project_id="p", files=(SourceFileRef(path="src/a.py", blob=BLOB),))
    return plan_run(
        "p",
        RUN_ID,
        manifest,
        profile(step("src", "source_tree")),
        new_execution_id=lambda: UUID(int=1),
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("run_id", UUID(int=9)),
        ("project_id", "other"),
        ("snapshot_id", "0" * 64),
        ("profile_id", "other"),
        ("profile_version", 3),
    ],
)
def test_plan_rejects_a_job_for_different_context(
    single_job_plan: RunPlan,
    field: str,
    value: UUID | str | int,
) -> None:
    payload = single_job_plan.model_dump() | {field: value}
    with pytest.raises(ValidationError, match="job_plan_mismatch"):
        RunPlan.model_validate(payload)


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"execution_id": UUID(int=9)}, "duplicate_step_target"),
        ({"step_key": "second"}, "duplicate_execution_id"),
    ],
)
def test_plan_rejects_duplicate_job_identities(
    single_job_plan: RunPlan,
    change: dict[str, object],
    error: str,
) -> None:
    job = single_job_plan.jobs[0].model_dump()
    with pytest.raises(ValidationError, match=error):
        RunPlan.model_validate(single_job_plan.model_dump() | {"jobs": [job, job | change]})


@pytest.fixture
def pilot_manifest() -> Manifest:
    return Manifest(
        version=1,
        project_id="p",
        files=(SourceFileRef(path="src/main.py", blob=BLOB),),
        sboms=(SbomRef(media_type="application/spdx+json", blob=BLOB),),
        image=IMAGE,
    )


def test_project_analysis_plans_five_required_jobs_in_four_pools(pilot_manifest: Manifest) -> None:
    sequence = count(100)
    plan = plan_run(
        "p",
        RUN_ID,
        pilot_manifest,
        PROJECT_ANALYSIS,
        image_platform=PLATFORM,
        new_execution_id=lambda: UUID(int=next(sequence)),
    )
    assert plan.omissions == ()
    assert (plan.profile_id, plan.profile_version) == ("project-analysis", 1)
    source = SourceTreeTarget()
    assert [(job.step_key, job.worker_pool, job.target) for job in plan.jobs] == [
        ("semgrep", WorkerPool.code, source),
        ("trivy-config", WorkerPool.config, source),
        ("lockfiles", WorkerPool.dependencies, source),
        (
            "submitted-sbom",
            WorkerPool.dependencies,
            SbomTarget(media_type="application/spdx+json", blob_sha256=BLOB.sha256),
        ),
        ("oci-image", WorkerPool.image, OciImageTarget(image=IMAGE, platform=PLATFORM)),
    ]
    assert {job.target_id for job in plan.jobs[:3]} == {target_id(source)}
    assert [job.execution_id for job in plan.jobs] == [UUID(int=i) for i in range(100, 105)]
    assert {(job.run_id, job.snapshot_id) for job in plan.jobs} == {
        (RUN_ID, pilot_manifest.snapshot_id)
    }
    assert all(job.requirement == "required" for job in plan.jobs)


def test_project_analysis_records_required_omissions_for_missing_inputs(
    pilot_manifest: Manifest,
) -> None:
    manifest = pilot_manifest.model_copy(update={"sboms": (), "image": None})
    plan = plan_run("p", RUN_ID, manifest, PROJECT_ANALYSIS)

    assert [job.step_key for job in plan.jobs] == ["semgrep", "trivy-config", "lockfiles"]
    assert plan.omissions == (
        PlanOmission(
            step_key="submitted-sbom",
            target_kind="sbom",
            requirement="required",
            reason_code="sbom_missing",
        ),
        PlanOmission(
            step_key="oci-image",
            target_kind="oci_image",
            requirement="required",
            reason_code="image_missing",
        ),
    )


def test_project_analysis_requires_image_platform_for_manifest_v1(pilot_manifest: Manifest) -> None:
    plan = plan_run("p", RUN_ID, pilot_manifest, PROJECT_ANALYSIS)

    assert [job.step_key for job in plan.jobs] == [
        "semgrep",
        "trivy-config",
        "lockfiles",
        "submitted-sbom",
    ]
    assert plan.omissions == (
        PlanOmission(
            step_key="oci-image",
            target_kind="oci_image",
            requirement="required",
            reason_code="image_platform_missing",
        ),
    )


def test_project_pilot_plans_six_required_jobs_in_five_pools(pilot_manifest: Manifest) -> None:
    sequence = count(100)
    plan = plan_run(
        "p",
        RUN_ID,
        pilot_manifest,
        PROJECT_PILOT,
        image_platform=PLATFORM,
        new_execution_id=lambda: UUID(int=next(sequence)),
    )
    assert plan.omissions == ()
    assert (plan.profile_id, plan.profile_version, plan.snapshot_id) == (
        "project-pilot",
        1,
        pilot_manifest.snapshot_id,
    )
    source = SourceTreeTarget()
    assert [(job.step_key, job.worker_pool, job.target) for job in plan.jobs] == [
        ("semgrep", WorkerPool.code, source),
        ("trivy-config", WorkerPool.config, source),
        ("lockfiles", WorkerPool.dependencies, source),
        (
            "submitted-sbom",
            WorkerPool.dependencies,
            SbomTarget(media_type="application/spdx+json", blob_sha256=BLOB.sha256),
        ),
        ("oci-image", WorkerPool.image, OciImageTarget(image=IMAGE, platform=PLATFORM)),
        ("betterleaks", WorkerPool.secret, source),
    ]
    assert [job.execution_id for job in plan.jobs] == [UUID(int=i) for i in range(100, 106)]
    for job in plan.jobs:
        assert job.run_id == RUN_ID
        assert job.snapshot_id == pilot_manifest.snapshot_id
        assert (job.profile_id, job.profile_version) == ("project-pilot", 1)
        assert job.target_id == target_id(job.target)
        assert job.requirement == "required"
    betterleaks = plan.jobs[-1]
    assert betterleaks.analyzer_key == "secret.betterleaks.v1"
    assert betterleaks.check_kind is CheckKind.secrets
    assert betterleaks.timeout_seconds == 300


@pytest.mark.parametrize(
    ("project_profile", "job_count"),
    [(PROJECT_PILOT, 7), (PROJECT_ANALYSIS, 6)],
    ids=["project-pilot", "project-analysis"],
)
def test_project_profiles_plan_independent_grype_executions(
    pilot_manifest: Manifest, project_profile: AnalyzerProfile, job_count: int
) -> None:
    other = SbomRef(media_type="application/spdx+json", blob=BlobRef(sha256="c" * 64, size=1))
    manifest = pilot_manifest.model_copy(update={"sboms": (*pilot_manifest.sboms, other)})
    plan = plan_run("p", RUN_ID, manifest, project_profile, image_platform=PLATFORM)
    first, second = [job for job in plan.jobs if job.analyzer_key == "grype-sbom"]
    assert len(plan.jobs) == job_count
    assert first.execution_id != second.execution_id
    assert first.target_id != second.target_id
    assert [first.target, second.target] == [
        SbomTarget(media_type=sbom.media_type, blob_sha256=sbom.blob.sha256)
        for sbom in manifest.sboms
    ]


def test_project_pilot_requires_sbom_and_image_platform(pilot_manifest: Manifest) -> None:
    manifest = pilot_manifest.model_copy(update={"sboms": ()})
    plan = plan_run("p", RUN_ID, manifest, PROJECT_PILOT)
    assert [job.step_key for job in plan.jobs] == [
        "semgrep",
        "trivy-config",
        "lockfiles",
        "betterleaks",
    ]
    assert plan.omissions == (
        PlanOmission(
            step_key="submitted-sbom",
            target_kind="sbom",
            requirement="required",
            reason_code="sbom_missing",
        ),
        PlanOmission(
            step_key="oci-image",
            target_kind="oci_image",
            requirement="required",
            reason_code="image_platform_missing",
        ),
    )


@pytest.mark.parametrize(
    "project_profile", [PROJECT_PILOT, PROJECT_ANALYSIS], ids=["project-pilot", "project-analysis"]
)
@pytest.mark.parametrize(
    ("pilot", "profile_id", "steps"),
    [
        (CODE_PILOT, "code-pilot", [("semgrep", "required")]),
        (CONFIG_PILOT, "config-pilot", [("trivy-config", "optional")]),
        (
            SUPPLY_CHAIN_PILOT,
            "supply-chain-pilot",
            [("lockfiles", "optional"), ("submitted-sbom", "optional"), ("oci-image", "optional")],
        ),
    ],
)
def test_individual_pilots_keep_v1_requirements(
    pilot: AnalyzerProfile,
    profile_id: str,
    steps: list[tuple[str, Requirement]],
    project_profile: AnalyzerProfile,
) -> None:
    assert (pilot.profile_id, pilot.profile_version) == (profile_id, 1)
    assert [(step.step_key, step.requirement) for step in pilot.steps] == steps
    project_steps = {step.step_key: step for step in project_profile.steps}
    for step in pilot.steps:
        assert project_steps[step.step_key] == step.model_copy(update={"requirement": "required"})
