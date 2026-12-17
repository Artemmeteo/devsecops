import asyncio
import json
import os
import shlex
import shutil
import subprocess
from datetime import timedelta
from importlib.resources import files
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock
from urllib.parse import quote
from uuid import UUID, uuid4

import asyncpg
import pytest

from agenticsec.app import create_app
from agenticsec.application.ports.project_execution import ClaimedExecution, ExecutionStore
from agenticsec.project_inputs.local_reader import project_snapshot_store
from agenticsec.project_inputs.models import (
    BlobRef,
    Manifest,
    OciImageRef,
    OciPlatform,
    SbomRef,
    SourceFileRef,
)
from agenticsec.project_inputs.store import SnapshotStore
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, Requirement, WorkerPool
from agenticsec.project_runs.migrate import main, migrate
from agenticsec.project_runs.models import ArtifactRef, AttemptOutcome
from agenticsec.project_runs.outbox import ProjectJobMessage, PublishOutcome
from agenticsec.project_runs.planning import PlanOmission, RunPlan, plan_run
from agenticsec.project_runs.port import ProjectRunStore, RunNotFoundError, RunStoreError
from agenticsec.project_runs.postgres import PostgresRunStore
from agenticsec.project_runs.postgres_execution import PostgresExecutionStore
from agenticsec.project_runs.postgres_outbox import PostgresOutboxStore
from agenticsec.project_runs.postgres_queries import PostgresRunQueries
from agenticsec.project_runs.postgres_submission import PostgresRunSubmissionStore
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT
from agenticsec.project_runs.results import AnalyzerResult, Coverage
from agenticsec.project_runs.submission import (
    IdempotencyConflictError,
    RunAdmissionFullError,
    RunSubmission,
    SubmissionReceipt,
)
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.services.project_outbox_sender import ProjectOutboxSender
from agenticsec.services.project_worker import ProjectWorker
from tests.conftest import serve_app
from tests.test_project_run_api import AUTH, HEADERS, OTHER, URL, run_settings

pytestmark = pytest.mark.skipif(
    os.getenv("PROJECT_RUNS_TEST_POSTGRES") != "1", reason="requires a temporary PostgreSQL cluster"
)


@pytest.fixture(scope="module")
def cluster():
    def command(name, *args):
        binary = shutil.which(name)
        assert binary, f"{name} is required for the PostgreSQL integration suite"
        subprocess.run(  # noqa: S603 - fixed PostgreSQL tools and test-owned paths.
            [binary, *args],
            check=True,
            timeout=45,
            stdout=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if not k.startswith("PG")},
        )

    with TemporaryDirectory(prefix="runs-") as directory:
        data = Path(directory) / "data"
        command("initdb", "-D", data, "-U", "run_test", "-A", "trust", "--no-locale", "-E", "UTF8")
        command(
            "pg_ctl",
            "-D",
            data,
            "-w",
            "-l",
            Path(directory) / "server.log",
            "-o",
            f"-h '' -p 5432 -k {shlex.quote(directory)}",
            "start",
        )
        try:
            yield f"postgresql://run_test@{quote(directory, safe='')}:5432/postgres"
        finally:
            command("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")


@pytest.fixture
async def pool(cluster):
    # Admission counts are database-wide, including executions belonging to other projects.
    database = "test_" + uuid4().hex
    admin = await asyncpg.connect(cluster)
    try:
        await admin.execute(f"CREATE DATABASE {database}")
    finally:
        await admin.close()
    dsn = cluster.rsplit("/", 1)[0] + "/" + database
    await migrate(dsn)
    async with asyncpg.create_pool(dsn, min_size=1, max_size=6) as pool:
        yield pool


async def test_two_analyzers_keep_separate_attempts_on_one_m6_snapshot(pool, tmp_path):
    snapshot = SnapshotStore(tmp_path).build("project", [("test.txt", BytesIO(b"synthetic"))])
    store: ProjectRunStore = PostgresRunStore(pool)
    run_id = await store.create_run("project", snapshot)
    first = await store.register_execution(run_id, "first")
    second = await store.register_execution(run_id, "second")
    initial = await store.get_run(run_id)
    assert initial and [e.attempts for e in initial.executions] == [(), ()]
    a = await store.start_attempt(first)
    b = await store.start_attempt(second)
    artifact = ArtifactRef(artifact_type="report", uri="urn:test:first", sha256="1" * 64)
    success = AttemptOutcome(status="succeeded", result={"counts": [1, 0]}, artifacts=(artifact,))
    failure = AttemptOutcome(
        status="failed", error_code="backend_timeout", result={"partial": True}
    )
    assert await store.finish_attempt(a, success)
    assert await store.finish_attempt(b, failure)
    assert not await store.finish_attempt(b, success)
    retry = await store.start_attempt(second)
    other_artifact = ArtifactRef(artifact_type="report", uri="urn:test:retry", sha256="2" * 64)
    assert await store.finish_attempt(
        retry,
        AttemptOutcome(
            status="succeeded",
            result=[],
            artifacts=(other_artifact,),
        ),
    )
    run = await store.get_run(run_id)
    assert run and (run.id, run.project_id, run.snapshot_id) == (run_id, "project", snapshot)
    left, right = run.executions
    assert (left.id, right.id) == (first, second)
    assert left.run_id == right.run_id == run_id
    assert [e.analyzer_key for e in run.executions] == ["first", "second"]
    (ok,) = left.attempts
    failed, retried = right.attempts
    assert (ok.id, ok.execution_id, ok.number, ok.status, ok.result) == (
        a,
        first,
        1,
        "succeeded",
        {"counts": [1, 0]},
    )
    assert (failed.id, failed.execution_id, failed.number, failed.status, failed.result) == (
        b,
        second,
        1,
        "failed",
        {"partial": True},
    )
    assert (retried.id, retried.execution_id, retried.number, retried.status, retried.result) == (
        retry,
        second,
        2,
        "succeeded",
        [],
    )
    assert failed.error_code == "backend_timeout" and failed.artifacts == ()
    assert ok.error_code is retried.error_code is None
    for attempt, ref in [(ok, artifact), (retried, other_artifact)]:
        (saved,) = attempt.artifacts
        assert (saved.attempt_id, saved.uri, saved.sha256, saved.artifact_type) == (
            attempt.id,
            ref.uri,
            ref.sha256,
            ref.artifact_type,
        )
    assert all(t.finished_at >= t.started_at for t in (ok, failed, retried))


async def test_concurrent_registration_allocation_and_terminal_writes(pool):
    store = PostgresRunStore(pool)
    run = await store.create_run("parallel", "0" * 64)
    execution_ids = await asyncio.gather(
        *(store.register_execution(run, "analysis") for _ in range(6))
    )
    (execution,) = set(execution_ids)
    attempts = await asyncio.gather(*(store.start_attempt(execution) for _ in range(8)))
    assert len(set(attempts)) == 8
    outcomes = [
        AttemptOutcome(
            status="succeeded",
            result=i,
            artifacts=(ArtifactRef(artifact_type="log", uri=f"urn:test:{i}", sha256="3" * 64),),
        )
        for i in range(6)
    ]
    writes = await asyncio.gather(*(store.finish_attempt(attempts[0], o) for o in outcomes))
    assert writes.count(True) == 1
    winner = writes.index(True)
    history = (await store.get_run(run)).executions[0].attempts
    assert [t.number for t in history] == list(range(1, 9))
    (terminal,) = (t for t in history if t.status == "succeeded")
    assert terminal.id == attempts[0] and terminal.result == winner
    assert [ref.uri for ref in terminal.artifacts] == [outcomes[winner].artifacts[0].uri]
    assert all(t.finished_at is None and t.result is None for t in history if t.id != terminal.id)


async def test_database_constraints_and_rollback_of_artifact_write(pool):
    store = PostgresRunStore(pool)
    run = await store.create_run("constraints", "0" * 64)
    execution = await store.register_execution(run, "a")
    attempt = await store.start_attempt(execution)
    with pytest.raises(asyncpg.UniqueViolationError):
        await pool.execute(
            "INSERT INTO analyzer_executions (id,run_id,analyzer_key) VALUES ($1,$2,'a')",
            uuid4(),
            run,
        )
    with pytest.raises(asyncpg.UniqueViolationError):
        await pool.execute(
            "INSERT INTO analyzer_attempts (id,execution_id,number) VALUES ($1,$2,1)",
            uuid4(),
            execution,
        )
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await pool.execute(
            "UPDATE analyzer_attempts SET execution_id=$1 WHERE id=$2", uuid4(), attempt
        )
    with pytest.raises(RunNotFoundError):
        await store.register_execution(uuid4(), "missing")
    with pytest.raises(RunNotFoundError):
        await store.start_attempt(uuid4())
    with pytest.raises(RunNotFoundError):
        await store.finish_attempt(uuid4(), AttemptOutcome(status="succeeded"))
    assert await store.get_run(uuid4()) is None
    # The second text parameter cannot be stored in PostgreSQL. Both writes must roll back.
    bad = ArtifactRef(artifact_type="synthetic-private\x00", uri="urn:test:bad", sha256="1" * 64)
    good = ArtifactRef(artifact_type="report", uri="urn:test:ok", sha256="2" * 64)
    with pytest.raises(RunStoreError) as caught:
        await store.finish_attempt(
            attempt,
            AttemptOutcome(
                status="succeeded",
                result={"value": "synthetic-private"},
                artifacts=(good, bad),
            ),
        )
    assert "synthetic-private" not in str(caught.value)
    saved = (await store.get_run(run)).executions[0].attempts[0]
    assert saved.status == "running" and saved.result is None and saved.artifacts == ()


def test_migration_command_upgrades_v1_history_and_parallel_replay_keeps_it(cluster, monkeypatch):
    dsn = cluster.rsplit("/", 1)[0] + "/upgrade"
    run, execution, attempt, artifact = (uuid4() for _ in range(4))

    async def seed_version_one():
        async with asyncpg.create_pool(cluster, min_size=1) as admin:
            await admin.execute("CREATE DATABASE upgrade")
        async with asyncpg.create_pool(dsn, min_size=1) as pool:
            migration = files("agenticsec.project_runs").joinpath(
                "migrations/0001_project_runs.sql"
            )
            await pool.execute(migration.read_text(encoding="utf-8"))
            await pool.execute(
                "CREATE TABLE project_run_schema_migrations (version integer PRIMARY KEY);"
                "INSERT INTO project_run_schema_migrations VALUES (1)"
            )
            await pool.execute("INSERT INTO project_runs VALUES ($1, 'keep', $2)", run, "1" * 64)
            await pool.execute(
                "INSERT INTO analyzer_executions VALUES ($1, $2, 'scan', 1)", execution, run
            )
            await pool.execute(
                """INSERT INTO analyzer_attempts
                   (id, execution_id, number, status, finished_at, result)
                   VALUES ($1, $2, 1, 'succeeded', clock_timestamp(), '{"count": 0}')""",
                attempt,
                execution,
            )
            await pool.execute(
                "INSERT INTO result_artifacts VALUES ($1, $2, 'report', 'urn:test:keep', $3)",
                artifact,
                attempt,
                "2" * 64,
            )

    asyncio.run(seed_version_one())
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", dsn)
    assert main() == 0

    async def replay():
        await asyncio.gather(migrate(dsn), migrate(dsn))
        async with asyncpg.create_pool(dsn, min_size=1) as pool:
            assert await pool.fetchval(
                "SELECT array_agg(version ORDER BY version) FROM project_run_schema_migrations"
            ) == [1, 2, 3, 4, 5, 6, 7]
            store: ProjectRunStore = PostgresRunStore(pool)
            assert await store.register_execution(run, "scan") == execution
            assert not await store.finish_attempt(
                attempt, AttemptOutcome(status="failed", error_code="late")
            )
            retry = await store.start_attempt(execution)
            history = await store.get_run(run)
            assert (history.project_id, history.snapshot_id) == ("keep", "1" * 64)
            original, new = history.executions[0].attempts
            assert (original.id, original.status, original.result) == (
                attempt,
                "succeeded",
                {"count": 0},
            )
            assert original.artifacts[0].id == artifact
            assert (new.id, new.number, new.status) == (retry, 2, "running")

    asyncio.run(replay())


async def test_parallel_upgrade_from_v2_preserves_existing_run(cluster):
    database = "upgrade_v2"
    dsn = cluster.rsplit("/", 1)[0] + "/" + database
    async with asyncpg.create_pool(cluster, min_size=1) as admin:
        await admin.execute("CREATE DATABASE upgrade_v2")
    async with asyncpg.create_pool(dsn, min_size=1) as pool:
        directory = files("agenticsec.project_runs").joinpath("migrations")
        for name in ("0001_project_runs.sql", "0002_project_run_dispatch.sql"):
            await pool.execute(directory.joinpath(name).read_text(encoding="utf-8"))
        await pool.execute(
            "CREATE TABLE project_run_schema_migrations (version integer PRIMARY KEY);"
            "INSERT INTO project_run_schema_migrations VALUES (1), (2)"
        )
        run = uuid4()
        await pool.execute(
            """INSERT INTO project_runs (id, project_id, snapshot_id, profile_id,
                profile_version, ci_run_id, idempotency_key, request_hash, accepted_at, omissions)
               VALUES ($1,'keep',$2,'pilot',1,'ci','old-key',$2,now(),'[]')""",
            run,
            "a" * 64,
        )
        previous = await pool.fetchrow("SELECT * FROM project_runs WHERE id=$1", run)
        await asyncio.gather(migrate(dsn), migrate(dsn), migrate(dsn))
        assert await pool.fetchrow("SELECT * FROM project_runs WHERE id=$1", run) == previous
        assert await pool.fetchval(
            "SELECT array_agg(version ORDER BY version) FROM project_run_schema_migrations"
        ) == [1, 2, 3, 4, 5, 6, 7]
        assert await pool.fetchval("SELECT count(*) FROM project_reviews") == 0
        assert await pool.fetchval("SELECT count(*) FROM project_review_outbox") == 0


@pytest.fixture
async def planned_run(pool):
    run = uuid4()
    await pool.execute(
        """INSERT INTO project_runs
           (id, project_id, snapshot_id, profile_id, profile_version, ci_run_id,
            idempotency_key, request_hash, accepted_at, omissions)
           VALUES ($1, 'project', $2, 'pilot', 1, 'ci-1', $4, $3, now(), '[]')""",
        run,
        "1" * 64,
        "2" * 64,
        str(uuid4()),
    )

    return run


async def test_admission_key_is_unique_within_project(pool, planned_run):
    repeat = """INSERT INTO project_runs
                (id, project_id, snapshot_id, profile_id, profile_version, ci_run_id,
                 idempotency_key, request_hash, accepted_at, omissions)
                SELECT $2, $3, snapshot_id, profile_id, profile_version, ci_run_id,
                       idempotency_key, request_hash, accepted_at, omissions
                FROM project_runs WHERE id=$1"""
    with pytest.raises(asyncpg.UniqueViolationError):
        await pool.execute(repeat, planned_run, uuid4(), "project")
    await pool.execute(repeat, planned_run, uuid4(), "other")


async def test_planned_targets_outbox_and_final_attempt_ownership(pool, planned_run):
    def make_job(root: str) -> AnalyzerJob:
        target = SourceTreeTarget(root=root)
        return AnalyzerJob(
            project_id="project",
            run_id=planned_run,
            snapshot_id="1" * 64,
            profile_id="pilot",
            profile_version=1,
            execution_id=uuid4(),
            analyzer_key="scan",
            step_key="source",
            worker_pool=WorkerPool.code,
            check_kind=CheckKind.sast,
            timeout_seconds=30,
            target=target,
            target_id=target_id(target),
        )

    async def insert_job(job: AnalyzerJob, order: int) -> None:
        await pool.execute(
            """INSERT INTO analyzer_executions
               (id, run_id, analyzer_key, step_key, target_id, worker_pool, plan_order, job, status)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending_dispatch')""",
            job.execution_id,
            job.run_id,
            job.analyzer_key,
            job.step_key,
            job.target_id,
            job.worker_pool,
            order,
            job.model_dump_json(),
        )

    jobs = [make_job("src"), make_job("examples")]
    for order, job in enumerate(jobs):
        await insert_job(job, order)
    rows = await pool.fetch(
        "SELECT job FROM analyzer_executions WHERE run_id=$1 ORDER BY plan_order", planned_run
    )
    assert [AnalyzerJob.model_validate_json(row["job"]) for row in rows] == jobs
    with pytest.raises(asyncpg.UniqueViolationError):
        await insert_job(make_job("src"), 2)
    with pytest.raises(asyncpg.CheckViolationError):
        await pool.execute(
            "UPDATE analyzer_executions SET job=$1 WHERE id=$2",
            jobs[0].model_dump_json(),
            jobs[1].execution_id,
        )

    store = PostgresRunStore(pool)
    legacy = await store.register_execution(planned_run, "scan")
    first, second = (job.execution_id for job in jobs)
    assert legacy not in (first, second)
    assert await store.register_execution(planned_run, "scan") == legacy
    attempt = uuid4()
    assert await pool.fetchval(
        """INSERT INTO analyzer_attempts (id, execution_id, number, status, finished_at)
           VALUES ($1, $2, 1, 'succeeded', clock_timestamp()) RETURNING result_id""",
        attempt,
        first,
    )
    finish = "UPDATE analyzer_executions SET status='finished', final_attempt_id=$1 WHERE id=$2"
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await pool.execute(finish, attempt, second)
    await pool.execute(finish, attempt, first)

    enqueue = """INSERT INTO project_scan_outbox
                 (execution_id, dispatch_generation, worker_pool, available_at, dispatch_deadline)
                 VALUES ($1, $2, $3, now(), now() + interval '1 minute')"""
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await pool.execute(enqueue, second, 0, "secret")
    await pool.execute(enqueue, second, 0, "code")
    with pytest.raises(asyncpg.UniqueViolationError):
        await pool.execute(enqueue, second, 1, "code")
    await pool.execute(
        "UPDATE project_scan_outbox SET closed_at=now() WHERE execution_id=$1", second
    )
    await pool.execute(enqueue, second, 1, "code")


def make_submission(
    *pools: WorkerPool,
    key: str = "key",
    project: str = "project",
    requirement: Requirement = "required",
) -> RunSubmission:
    run_id = uuid4()
    target = SourceTreeTarget(root="src")
    jobs = tuple(
        AnalyzerJob(
            project_id=project,
            run_id=run_id,
            execution_id=uuid4(),
            snapshot_id="a" * 64,
            profile_id="pilot",
            profile_version=2,
            step_key=f"step-{i}",
            requirement=requirement,
            analyzer_key="scan",
            check_kind=CheckKind.sast,
            worker_pool=worker_pool,
            target_id=target_id(target),
            target=target,
            timeout_seconds=30,
        )
        for i, worker_pool in enumerate(pools)
    )
    plan = RunPlan(
        project_id=project,
        run_id=run_id,
        snapshot_id="a" * 64,
        profile_id="pilot",
        profile_version=2,
        jobs=jobs,
        omissions=(
            PlanOmission(
                step_key="image",
                target_kind="oci_image",
                requirement="optional",
                reason_code="image_missing",
            ),
        ),
    )
    return RunSubmission(plan=plan, ci_run_id="ci-123", idempotency_key=key, request_hash="b" * 64)


async def test_parallel_submissions_replay_before_capacity_and_detect_changed_hash(pool):
    store = PostgresRunSubmissionStore(pool, {WorkerPool.code: 1}, timedelta(seconds=45))
    requests = [make_submission(WorkerPool.code) for _ in range(6)]
    receipts = await asyncio.gather(*(store.submit(request) for request in requests))
    (run_id,) = {receipt.run_id for receipt in receipts}
    (winner,) = [
        request for request, receipt in zip(requests, receipts, strict=True) if not receipt.replayed
    ]
    assert run_id == winner.plan.run_id
    assert await store.find_submission("other", winner.idempotency_key, winner.request_hash) is None
    assert await store.find_submission(
        winner.plan.project_id, winner.idempotency_key, winner.request_hash
    ) == (SubmissionReceipt(run_id=run_id, replayed=True))
    with pytest.raises(IdempotencyConflictError):
        await store.find_submission(winner.plan.project_id, winner.idempotency_key, "c" * 64)
    changed = winner.model_copy(update={"request_hash": "c" * 64})
    with pytest.raises(IdempotencyConflictError):
        await store.submit(changed)
    assert await pool.fetchval("SELECT count(*) FROM project_runs") == 1
    assert await pool.fetchval("SELECT count(*) FROM analyzer_executions") == 1
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 1


async def test_submission_persists_job_order_identity_and_first_delivery(pool):
    window = timedelta(minutes=3)
    store = PostgresRunSubmissionStore(pool, {WorkerPool.code: 2, WorkerPool.secret: 1}, window)
    request = make_submission(
        WorkerPool.code, WorkerPool.secret, WorkerPool.code, requirement="optional"
    )
    receipt = await store.submit(request)
    assert receipt == SubmissionReceipt(run_id=request.plan.run_id, replayed=False)
    rows = await pool.fetch(
        """SELECT e.id, e.job, e.status, e.plan_order, e.dispatch_generation, o.worker_pool,
                  o.dispatch_generation AS outbox_generation, o.available_at, o.dispatch_deadline
           FROM analyzer_executions e JOIN project_scan_outbox o ON e.id=o.execution_id
           WHERE e.run_id=$1 ORDER BY e.plan_order""",
        receipt.run_id,
    )
    for order, (row, job) in enumerate(zip(rows, request.plan.jobs, strict=True)):
        assert json.loads(row["job"])["requirement"] == "optional"
        assert AnalyzerJob.model_validate_json(row["job"]) == job
        assert (row["id"], row["plan_order"], row["status"]) == (
            job.execution_id,
            order,
            "pending_dispatch",
        )
        assert (row["worker_pool"], row["dispatch_generation"], row["outbox_generation"]) == (
            job.worker_pool,
            1,
            1,
        )
        assert row["dispatch_deadline"] - row["available_at"] == window


async def test_empty_plan_keeps_admission_metadata_and_omissions_without_outbox(pool):
    store = PostgresRunSubmissionStore(pool, {}, timedelta(minutes=1))
    for project in ("left", "right"):
        request = make_submission(project=project)
        receipt = await store.submit(request)
        assert receipt == SubmissionReceipt(
            run_id=request.plan.run_id, replayed=False, initial_status="finished"
        )
        row = await pool.fetchrow("SELECT * FROM project_runs WHERE id=$1", receipt.run_id)
        assert (
            row["project_id"],
            row["profile_id"],
            row["profile_version"],
            row["snapshot_id"],
        ) == (project, "pilot", 2, "a" * 64)
        assert (row["ci_run_id"], row["idempotency_key"], row["request_hash"]) == (
            request.ci_run_id,
            request.idempotency_key,
            request.request_hash,
        )
        assert row["accepted_at"] is not None
        assert json.loads(row["omissions"]) == [
            item.model_dump() for item in request.plan.omissions
        ]
        assert (await store.submit(request)).replayed
    assert await pool.fetchval("SELECT count(*) FROM analyzer_executions") == 0
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 0


async def test_outbox_failure_on_second_job_rolls_back_entire_submission(pool):
    store = PostgresRunSubmissionStore(
        pool, {WorkerPool.code: 1, WorkerPool.secret: 1}, timedelta(minutes=1)
    )
    await pool.execute("ALTER TABLE project_scan_outbox ADD CHECK (worker_pool <> 'secret')")
    request = make_submission(WorkerPool.code, WorkerPool.secret)
    with pytest.raises(RunStoreError, match="storage_error"):
        await store.submit(request)
    assert await pool.fetchval("SELECT count(*) FROM project_runs") == 0
    assert await pool.fetchval("SELECT count(*) FROM analyzer_executions") == 0
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 0


async def test_competing_projects_cannot_overbook_and_full_pool_rejects_whole_plan(pool):
    store = PostgresRunSubmissionStore(
        pool, {WorkerPool.code: 1, WorkerPool.secret: 1}, timedelta(minutes=1)
    )
    contenders = [make_submission(WorkerPool.code, project=f"p{i}") for i in range(6)]
    results = await asyncio.gather(
        *(store.submit(item) for item in contenders), return_exceptions=True
    )
    assert sum(isinstance(result, SubmissionReceipt) for result in results) == 1
    assert sum(isinstance(result, RunAdmissionFullError) for result in results) == 5
    with pytest.raises(RunAdmissionFullError):
        await store.submit(make_submission(WorkerPool.secret, WorkerPool.code))
    assert await pool.fetchval("SELECT count(*) FROM project_runs") == 1
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 1
    assert not (await store.submit(make_submission(WorkerPool.secret))).replayed


@pytest.fixture
def executions(pool) -> ExecutionStore:
    return PostgresExecutionStore(
        pool,
        max_attempts=2,
        lease_duration=timedelta(minutes=1),
        dispatch_timeout=timedelta(minutes=3),
    )


def completed(claim: ClaimedExecution) -> AnalyzerResult:
    job = claim.job
    return AnalyzerResult(
        result_id=claim.result_id,
        attempt_id=claim.attempt_id,
        execution_id=job.execution_id,
        run_id=job.run_id,
        snapshot_id=job.snapshot_id,
        analyzer_key=job.analyzer_key,
        target=job.target,
        target_id=job.target_id,
        outcome="completed",
        coverage=Coverage(unit="file", expected=1, checked=1, skipped=0, failed=0),
    )


async def test_retries_share_execution_capacity_and_finish_releases_it(pool, executions):
    store = PostgresRunSubmissionStore(pool, {WorkerPool.code: 2}, timedelta(minutes=1))
    first = make_submission(WorkerPool.code)
    await store.submit(first)
    execution_id = first.plan.jobs[0].execution_id
    attempt = await executions.claim(execution_id, 1, WorkerPool.code)
    assert isinstance(attempt, ClaimedExecution)
    assert (
        await executions.schedule_retry(execution_id, attempt.lease_token, "timeout", timedelta(0))
        == "retry_scheduled"
    )
    retry = await executions.claim(execution_id, 2, WorkerPool.code)
    assert isinstance(retry, ClaimedExecution)
    await store.submit(make_submission(WorkerPool.code, key="second"))
    third = make_submission(WorkerPool.code, key="third")
    with pytest.raises(RunAdmissionFullError):
        await store.submit(third)
    assert (
        await executions.complete(execution_id, retry.lease_token, completed(retry)) == "finished"
    )
    assert not (await store.submit(third)).replayed


@pytest.fixture
async def execution_job(pool):
    submission = make_submission(WorkerPool.code)
    store = PostgresRunSubmissionStore(pool, {WorkerPool.code: 1}, timedelta(minutes=3))
    await store.submit(submission)
    return submission.plan.jobs[0]


async def expire(pool, job):
    await pool.execute(
        """UPDATE analyzer_executions SET lease_expires_at=clock_timestamp()-interval '1 second'
           WHERE id=$1""",
        job.execution_id,
    )


async def stored_final(pool, job) -> AnalyzerResult:
    row = await pool.fetchrow(
        """SELECT a.id, a.result_id, a.result FROM analyzer_executions e
           JOIN analyzer_attempts a ON a.id=e.final_attempt_id AND a.execution_id=e.id
           WHERE e.id=$1 AND e.status='finished'""",
        job.execution_id,
    )
    result = AnalyzerResult.model_validate_json(row["result"])
    assert (result.attempt_id, result.result_id) == (row["id"], row["result_id"])
    return result


async def test_claim_race_renewal_expired_takeover_and_late_writes(pool, executions, execution_job):
    job = execution_job
    eid = job.execution_id
    claims = await asyncio.gather(*(executions.claim(eid, 1, job.worker_pool) for _ in range(6)))
    assert claims.count("busy") == 5
    (old,) = [claim for claim in claims if isinstance(claim, ClaimedExecution)]
    assert old.job == job
    prior = await pool.fetchval(
        """UPDATE analyzer_executions SET lease_expires_at=clock_timestamp()+interval '20 seconds'
           WHERE id=$1 RETURNING lease_expires_at""",
        eid,
    )
    assert await executions.renew(eid, old.lease_token) == "renewed"
    assert (
        await pool.fetchval("SELECT lease_expires_at FROM analyzer_executions WHERE id=$1", eid)
        > prior
    )
    assert await executions.finalize_dead_letter(eid, 1, job.worker_pool) == "busy"
    await expire(pool, job)
    assert await executions.renew(eid, old.lease_token) == "lease_lost"
    assert await executions.complete(eid, old.lease_token, completed(old)) == "lease_lost"

    new = await executions.claim(eid, 1, job.worker_pool)
    assert isinstance(new, ClaimedExecution)
    assert old.attempt_id != new.attempt_id and old.result_id != new.result_id
    assert old.lease_token != new.lease_token
    assert await executions.renew(eid, old.lease_token) == "lease_lost"
    assert (
        await executions.schedule_retry(eid, old.lease_token, "timeout", timedelta(0))
        == "lease_lost"
    )
    assert await executions.complete(eid, old.lease_token, completed(old)) == "lease_lost"
    assert await executions.complete(eid, new.lease_token, completed(old)) == "invalid_result"
    legacy = PostgresRunStore(pool)
    with pytest.raises(RunNotFoundError):
        await legacy.start_attempt(eid)
    with pytest.raises(RunNotFoundError):
        await legacy.finish_attempt(new.attempt_id, AttemptOutcome(status="succeeded"))
    assert await executions.complete(eid, new.lease_token, completed(new)) == "finished"
    assert (await stored_final(pool, job)) == completed(new)
    assert await executions.claim(eid, 1, job.worker_pool) == "finished"
    old_result = await pool.fetchval(
        "SELECT result FROM analyzer_attempts WHERE id=$1", old.attempt_id
    )
    assert AnalyzerResult.model_validate_json(old_result).reason_code == "lease_expired"


@pytest.mark.parametrize("last_action", ["retry", "takeover"])
async def test_retry_and_expiry_share_budget_and_do_not_create_third_attempt(
    pool,
    executions,
    execution_job,
    last_action,
):
    job = execution_job
    eid = job.execution_id
    first = await executions.claim(eid, 1, job.worker_pool)
    delay = timedelta(seconds=15)
    before = await pool.fetchval("SELECT clock_timestamp()")
    assert (
        await executions.schedule_retry(eid, first.lease_token, "timeout", delay)
        == "retry_scheduled"
    )
    row = await pool.fetchrow(
        """SELECT available_at, dispatch_deadline, worker_pool, dispatch_generation
           FROM project_scan_outbox WHERE execution_id=$1 AND closed_at IS NULL""",
        eid,
    )
    assert row["dispatch_generation"] == 2 and row["worker_pool"] == job.worker_pool
    assert row["available_at"] >= before + delay
    assert row["dispatch_deadline"] - row["available_at"] == timedelta(minutes=3)
    assert await executions.claim(eid, 1, job.worker_pool) == "superseded"
    assert await executions.finalize_dead_letter(eid, 1, job.worker_pool) == "superseded"
    second = await executions.claim(eid, 2, job.worker_pool)
    if last_action == "retry":
        assert (
            await executions.schedule_retry(eid, second.lease_token, "timeout", delay) == "finished"
        )
        reason = "timeout"
    else:
        await expire(pool, job)
        assert await executions.claim(eid, 2, job.worker_pool) == "finished"
        reason = "attempts_exhausted"
    final = await stored_final(pool, job)
    assert final.attempt_id == second.attempt_id
    assert (final.reason_code, final.outcome) == (reason, "failed")
    assert await pool.fetchval("SELECT count(*) FROM analyzer_attempts") == 2
    assert (
        await pool.fetchval("SELECT count(*) FROM project_scan_outbox WHERE closed_at IS NULL") == 0
    )


@pytest.mark.parametrize("reason", ["dead_letter", "dispatch_failed"])
async def test_delivery_failure_before_first_claim_and_parallel_replay(
    pool, executions, execution_job, reason
):
    job = execution_job
    eid = job.execution_id
    assert (
        await executions.finalize_dead_letter(eid, 2, job.worker_pool, reason) == "invalid_delivery"
    )
    assert await executions.claim(eid, 1, WorkerPool.secret) == "invalid_delivery"
    assert await executions.claim(uuid4(), 1, job.worker_pool) == "invalid_delivery"
    assert (
        await asyncio.gather(
            *(executions.finalize_dead_letter(eid, 1, job.worker_pool, reason) for _ in range(4))
        )
        == ["finished"] * 4
    )
    final = await stored_final(pool, job)
    assert (final.reason_code, final.outcome, final.execution_id) == (reason, "failed", eid)
    assert final.coverage.expected is None
    assert await executions.finalize_dead_letter(eid, 1, job.worker_pool) == "finished"
    assert await stored_final(pool, job) == final
    assert await pool.fetchval("SELECT count(*) FROM analyzer_attempts") == 1
    assert (
        await pool.fetchval("SELECT count(*) FROM project_scan_outbox WHERE closed_at IS NULL") == 0
    )


async def test_dead_letter_after_crash_finalizes_the_existing_reserved_result(
    pool, executions, execution_job
):
    job = execution_job
    claim = await executions.claim(job.execution_id, 1, job.worker_pool)
    await expire(pool, job)
    assert await executions.finalize_dead_letter(job.execution_id, 1, job.worker_pool) == "finished"
    assert (
        await executions.complete(job.execution_id, claim.lease_token, completed(claim))
        == "lease_lost"
    )
    final = await stored_final(pool, job)
    assert (final.attempt_id, final.result_id) == (claim.attempt_id, claim.result_id)
    assert (final.reason_code, final.outcome) == ("dead_letter", "failed")
    assert await pool.fetchval("SELECT count(*) FROM analyzer_attempts") == 1


async def test_retry_rolls_back_attempt_and_lease_when_outbox_write_fails(
    pool, executions, execution_job
):
    job = execution_job
    claim = await executions.claim(job.execution_id, 1, job.worker_pool)
    await pool.execute("ALTER TABLE project_scan_outbox ADD CHECK (dispatch_generation < 2)")
    with pytest.raises(RunStoreError):
        await executions.schedule_retry(
            job.execution_id, claim.lease_token, "timeout", timedelta(0)
        )
    assert await executions.renew(job.execution_id, claim.lease_token) == "renewed"
    assert (
        await executions.complete(job.execution_id, claim.lease_token, completed(claim))
        == "finished"
    )


@pytest.fixture
def outbox(pool):
    return PostgresOutboxStore(pool, lease_duration=timedelta(seconds=30), max_attempts=2)


async def test_outbox_restart_fences_late_settle_and_preserves_delivery(
    pool, outbox, execution_job
):
    first = await outbox.claim_next(WorkerPool.code)
    assert await outbox.claim_next(WorkerPool.code) is None
    await pool.execute("UPDATE project_scan_outbox SET lease_expires_at=clock_timestamp()")
    assert await outbox.settle(first, "confirmed", timedelta(0)) == "stale"

    restarted = PostgresOutboxStore(pool, lease_duration=timedelta(seconds=30), max_attempts=2)
    again = await restarted.claim_next(WorkerPool.code)
    assert first.message == again.message and first.lease_token != again.lease_token
    assert (first.publish_count, again.publish_count) == (1, 2)
    assert await outbox.settle(first, "unroutable", timedelta(seconds=10)) == "stale"
    assert await restarted.settle(again, "unknown", timedelta(0)) == "retry_scheduled"
    final = await restarted.claim_next(WorkerPool.code)
    assert final.message == again.message and final.publish_count == 3
    assert await restarted.settle(final, "confirmed", timedelta(0)) == "confirmed"
    assert await outbox.settle(again, "confirmed", timedelta(0)) == "stale"
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 0
    assert await pool.fetchval("SELECT status FROM analyzer_executions") == "queued"


@pytest.mark.parametrize("advanced", ["running", "finished"])
async def test_worker_before_confirm_keeps_progress_and_matching_confirm_deletes_row(
    pool,
    outbox,
    executions,
    execution_job,
    advanced,
):
    job = execution_job
    sending = await outbox.claim_next(job.worker_pool)
    owner = await executions.claim(job.execution_id, 1, job.worker_pool)
    if advanced == "finished":
        assert (
            await executions.complete(job.execution_id, owner.lease_token, completed(owner))
            == "finished"
        )
    await pool.execute("UPDATE project_scan_outbox SET dispatch_deadline=clock_timestamp()")
    assert await outbox.settle(sending, "unknown", timedelta(0)) == "stale"
    assert await outbox.settle(sending, "confirmed", timedelta(0)) == "confirmed"
    assert await pool.fetchval("SELECT status FROM analyzer_executions") == advanced
    assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 0


async def test_late_confirm_cannot_remove_next_generation(pool, outbox, executions, execution_job):
    old = await outbox.claim_next(WorkerPool.code)
    job = execution_job
    owner = await executions.claim(job.execution_id, 1, job.worker_pool)
    assert (
        await executions.schedule_retry(
            job.execution_id, owner.lease_token, "timeout", timedelta(0)
        )
        == "retry_scheduled"
    )
    assert await outbox.settle(old, "confirmed", timedelta(0)) == "stale"
    assert (await outbox.claim_next(WorkerPool.code)).message.dispatch_generation == 2
    assert await pool.fetchval("SELECT status FROM analyzer_executions") == "pending_dispatch"


async def test_unroutable_retry_clamps_to_deadline_then_records_one_failure(
    pool, outbox, execution_job
):
    first = await outbox.claim_next(WorkerPool.code)
    assert await outbox.settle(first, "unroutable", timedelta(days=1)) == "retry_scheduled"
    assert await pool.fetchval("SELECT available_at=dispatch_deadline FROM project_scan_outbox")
    assert await outbox.claim_next(WorkerPool.code) is None
    await pool.execute("UPDATE project_scan_outbox SET available_at=now(), dispatch_deadline=now()")
    expired = await outbox.claim_next(WorkerPool.code)
    assert expired.publish_window == timedelta(0)
    assert expired.publish_count == first.publish_count
    assert await outbox.settle(expired, "expired", timedelta(0)) == "failed"
    assert await outbox.settle(expired, "expired", timedelta(0)) == "stale"
    result = await stored_final(pool, execution_job)
    assert (result.outcome, result.reason_code) == ("failed", "dispatch_failed")
    assert await pool.fetchval("SELECT count(*) FROM analyzer_attempts") == 1
    assert await outbox.claim_next(WorkerPool.code) is None


async def test_outbox_claim_skips_locked_ready_row(pool, outbox):
    request = make_submission(WorkerPool.code, WorkerPool.code)
    await PostgresRunSubmissionStore(pool, {WorkerPool.code: 2}, timedelta(minutes=2)).submit(
        request
    )
    first, second = request.plan.jobs
    async with pool.acquire() as conn, conn.transaction():
        await conn.fetchval(
            "SELECT execution_id FROM project_scan_outbox WHERE execution_id=$1 FOR UPDATE",
            first.execution_id,
        )
        async with asyncio.timeout(1):
            assert (
                await outbox.claim_next(WorkerPool.code)
            ).message.execution_id == second.execution_id
    assert (await outbox.claim_next(WorkerPool.code)).message.execution_id == first.execution_id


async def test_sender_continues_to_healthy_pool_after_broker_rejects_full_queue(pool, outbox):
    request = make_submission(WorkerPool.code, WorkerPool.secret)
    await PostgresRunSubmissionStore(
        pool, {WorkerPool.code: 1, WorkerPool.secret: 1}, timedelta(minutes=2)
    ).submit(request)

    class Publisher:
        async def publish(
            self, message: ProjectJobMessage, *, worker_pool: WorkerPool
        ) -> PublishOutcome:
            if worker_pool == WorkerPool.code:
                assert message.execution_id == request.plan.jobs[0].execution_id
                return "rejected"
            assert (
                worker_pool == WorkerPool.secret
                and message.execution_id == request.plan.jobs[1].execution_id
            )
            return "confirmed"

    sender = ProjectOutboxSender(outbox, Publisher(), [WorkerPool.code, WorkerPool.secret])
    assert (await sender.send_once()).settlement == "retry_scheduled"
    assert (await sender.send_once()).settlement == "confirmed"
    rows = await pool.fetch(
        "SELECT worker_pool, status FROM analyzer_executions ORDER BY plan_order"
    )
    assert [tuple(row) for row in rows] == [("code", "pending_dispatch"), ("secret", "queued")]
    assert await pool.fetchval("SELECT worker_pool FROM project_scan_outbox") == WorkerPool.code


async def test_run_projections_scope_authorization_and_include_empty_plan(pool):
    submission = make_submission(project="visible")
    await PostgresRunSubmissionStore(pool, {}, timedelta(minutes=1)).submit(submission)
    run_id = submission.plan.run_id
    queries = PostgresRunQueries(pool)

    status = await queries.get_status(run_id, {"another", "visible"})
    assert status is not None
    assert (status.status, status.executions, status.profile_version) == ("finished", (), 2)
    report = await queries.get_report(run_id, {"visible"})
    assert report.outcome == "skipped" and report.results == ()
    assert report.omissions == submission.plan.omissions

    old_id = await PostgresRunStore(pool).create_run("visible", "b" * 64)
    for read in (queries.get_status, queries.get_report):
        assert await read(run_id, {"another"}) is None
        assert await read(run_id, set()) is None
        assert await read(uuid4(), {"visible"}) is None
        assert await read(old_id, {"visible"}) is None


async def test_run_projections_read_only_final_attempts_in_plan_order(pool, executions):
    submission = make_submission(WorkerPool.config, WorkerPool.code)
    await PostgresRunSubmissionStore(
        pool, {WorkerPool.config: 1, WorkerPool.code: 1}, timedelta(minutes=1)
    ).submit(submission)
    run_id = submission.plan.run_id
    allowed = {"project"}
    queries = PostgresRunQueries(pool)
    config, code = submission.plan.jobs

    initial = await queries.get_status(run_id, allowed)
    assert initial.status == "pending_dispatch"
    assert await queries.get_report(run_id, allowed) == "not_ready"

    first = await executions.claim(code.execution_id, 1, code.worker_pool)
    assert (
        await executions.schedule_retry(
            code.execution_id, first.lease_token, "timeout", timedelta(0)
        )
        == "retry_scheduled"
    )
    retry = await executions.claim(code.execution_id, 2, code.worker_pool)
    code_result = completed(retry)
    assert (
        await executions.complete(code.execution_id, retry.lease_token, code_result) == "finished"
    )
    progress = await queries.get_status(run_id, allowed)
    assert progress.status == "running"
    assert [item.status for item in progress.executions] == ["pending_dispatch", "finished"]
    assert await queries.get_report(run_id, allowed) == "not_ready"

    assert (
        await executions.finalize_dead_letter(config.execution_id, 1, config.worker_pool)
        == "finished"
    )
    # A later attempt number must not override the explicit final attempt pointer.
    await pool.execute(
        "INSERT INTO analyzer_attempts (id, execution_id, number) VALUES ($1, $2, 99)",
        uuid4(),
        code.execution_id,
    )
    terminal = await queries.get_status(run_id, allowed)
    assert terminal.status == "finished"
    assert [entry.execution_id for entry in terminal.executions] == [
        config.execution_id,
        code.execution_id,
    ]
    report = await queries.get_report(run_id, allowed)
    config_result = await stored_final(pool, config)
    assert report.outcome == "partial"
    assert config_result.outcome == "failed"
    assert report.results == (config_result, code_result)
    assert report.omissions == submission.plan.omissions


@pytest.mark.parametrize(
    ("requirement", "with_completed", "expected"),
    [
        ("required", False, "failed"),
        ("required", True, "partial"),
        ("optional", False, "skipped"),
        ("optional", True, "completed"),
        (None, False, "failed"),
        (None, True, "partial"),
    ],
)
async def test_report_uses_saved_requirement_for_skipped_execution(
    pool, executions, requirement, with_completed, expected
):
    pools = (WorkerPool.config, WorkerPool.code) if with_completed else (WorkerPool.config,)
    submission = make_submission(*pools, requirement=requirement or "optional")
    store = PostgresRunSubmissionStore(pool, dict.fromkeys(pools, 1), timedelta(minutes=1))
    await store.submit(submission)
    config, *remaining = submission.plan.jobs
    if requirement is None:
        await pool.execute(
            "UPDATE analyzer_executions SET job=job - 'requirement' WHERE id=$1",
            config.execution_id,
        )

    claim = await executions.claim(config.execution_id, 1, config.worker_pool)
    assert isinstance(claim, ClaimedExecution)
    skipped = completed(claim).model_copy(
        update={
            "outcome": "skipped",
            "reason_code": "unsupported_input",
            "coverage": Coverage(unit="file", expected=1, checked=0, skipped=1, failed=0),
        }
    )
    assert await executions.complete(config.execution_id, claim.lease_token, skipped) == "finished"
    results = [skipped]
    for job in remaining:
        claim = await executions.claim(job.execution_id, 1, job.worker_pool)
        assert isinstance(claim, ClaimedExecution)
        result = completed(claim)
        assert await executions.complete(job.execution_id, claim.lease_token, result) == "finished"
        results.append(result)

    report = await PostgresRunQueries(pool).get_report(config.run_id, {config.project_id})
    assert report.outcome == expected
    assert report.results == tuple(results)


@pytest.mark.parametrize(
    "corruption", ["missing", "malformed", "wrong_attempt", "wrong_run", "raw_output"]
)
async def test_bad_final_result_fails_report_but_status_is_independent(
    pool, executions, corruption
):
    submission = make_submission(WorkerPool.code)
    await PostgresRunSubmissionStore(pool, {WorkerPool.code: 1}, timedelta(minutes=1)).submit(
        submission
    )
    (job,) = submission.plan.jobs
    claim = await executions.claim(job.execution_id, 1, job.worker_pool)
    result = completed(claim)
    assert await executions.complete(job.execution_id, claim.lease_token, result) == "finished"
    bad = {
        "missing": None,
        "malformed": '{"private":true}',
        "raw_output": json.dumps(result.model_dump(mode="json") | {"raw_output": "private"}),
        "wrong_attempt": result.model_copy(update={"attempt_id": uuid4()}).model_dump_json(),
        "wrong_run": result.model_copy(update={"run_id": uuid4()}).model_dump_json(),
    }[corruption]
    await pool.execute("UPDATE analyzer_attempts SET result=$1 WHERE id=$2", bad, claim.attempt_id)

    queries = PostgresRunQueries(pool)
    assert (await queries.get_status(job.run_id, {job.project_id})).status == "finished"
    with pytest.raises(RunStoreError, match="project_run_storage_error") as failure:
        await queries.get_report(job.run_id, {job.project_id})
    assert "private" not in str(failure.value)
    assert await queries.get_report(job.run_id, {"another"}) is None


async def test_run_api_replays_committed_receipt_and_scopes_reads(pool, executions, tmp_path):
    async def pool_factory(settings):
        return pool

    store = project_snapshot_store(tmp_path, "demo")
    snapshot_id = store.build("demo", [("app.py", BytesIO(b"# synthetic"))])
    app = create_app(run_settings(tmp_path), pool_factory)
    body = dict(
        snapshot_id=snapshot_id, profile_id="foundation-smoke", profile_version=1, ci_run_id="ci-1"
    )
    async with serve_app(app) as client:
        first, concurrent = await asyncio.gather(
            *(client.post(URL, json=body, headers=HEADERS) for _ in range(2))
        )
        assert first.status_code == concurrent.status_code == 202
        assert first.json() == concurrent.json()
        location = first.headers["location"]
        status = await client.get(location, headers=AUTH)
        assert status.status_code == 200 and status.json()["status"] == "pending_dispatch"
        assert [e["step_key"] for e in status.json()["executions"]] == ["code", "config"]
        assert (await client.get(location + "/report", headers=AUTH)).json() == {
            "code": "report_not_ready"
        }
        for suffix in ("", "/report", "/report/coverage"):
            hidden = await client.get(location + suffix, headers=OTHER)
            assert hidden.status_code == 404 and hidden.json() == {"code": "run_not_found"}

        (store.manifests / snapshot_id).unlink()
        replay = await client.post(URL, json=body, headers=HEADERS)
        assert replay.status_code == 202 and replay.json() == first.json()
        assert replay.headers["location"] == location
        assert await pool.fetchval("SELECT count(*) FROM project_scan_outbox") == 2

        code_id, config_id = (UUID(e["execution_id"]) for e in status.json()["executions"])
        attempt = await executions.claim(code_id, 1, WorkerPool.code)
        assert isinstance(attempt, ClaimedExecution)
        assert (
            await executions.complete(code_id, attempt.lease_token, completed(attempt))
            == "finished"
        )
        assert await executions.finalize_dead_letter(config_id, 1, WorkerPool.config) == "finished"
        report = await client.get(location + "/report", headers=AUTH)
        assert report.status_code == 200 and report.json()["outcome"] == "partial"
        assert [r["outcome"] for r in report.json()["results"]] == ["completed", "failed"]


def pilot_result(claim: ClaimedExecution) -> AnalyzerResult:
    job = claim.job
    payload = completed(claim).model_dump()
    payload["provenance"] = [{"kind": "tool", "name": job.analyzer_key, "version": "synthetic"}]
    if job.step_key == "semgrep":
        payload["coverage_detail"] = {
            "languages": {
                "python": {"expected": 1, "checked": 1, "skipped": 0, "failed": 0, "reasons": {}}
            },
            "policy_exclusions": {"outside_scope": {"count": 1, "sample_paths": ["uv.lock"]}},
        }
    elif job.step_key == "trivy-config":
        reason = "inline_suppressions_unobservable"
        payload.update(outcome="partial", reason_code=reason)
        payload["coverage"]["limitations"] = [reason]
    elif job.step_key == "lockfiles":
        payload["findings"] = [
            {
                "finding_id": uuid4(),
                "rule_id": "TEST-1",
                "severity": "medium",
                "location": {"kind": "package", "name": "example", "version": "1.0"},
                "vulnerability": {"lockfile_path": "uv.lock", "fixed_versions": ["1.1"]},
            }
        ]
    elif job.target.kind == "sbom":
        payload["coverage"]["unit"] = "component"
    elif job.target.kind == "oci_image":
        payload["coverage"]["unit"] = "image"
        payload["scanned_image"] = {
            "platform": job.target.platform,
            "upstream_manifest_digest": "sha256:" + "b" * 64,
            "local_manifest_digest": "sha256:" + "c" * 64,
        }
    return AnalyzerResult.model_validate(payload)


async def test_pilot_results_survive_worker_jsonb_and_both_reports(
    pool, executions, tmp_path, monkeypatch
):
    blob = BlobRef(sha256="a" * 64, size=1)
    manifest = Manifest(
        project_id="demo",
        files=tuple(
            SourceFileRef(path=path, blob=blob) for path in ("app.py", "uv.lock", "Dockerfile")
        ),
        sboms=(SbomRef(media_type="application/spdx+json", blob=blob),),
        image=OciImageRef(reference="registry.example/demo@sha256:" + "b" * 64),
    )
    plan = plan_run(
        "demo",
        uuid4(),
        manifest,
        PROJECT_PILOT,
        image_platform=OciPlatform(os="linux", architecture="arm64"),
    )
    submission = RunSubmission(
        plan=plan, ci_run_id="pilot", idempotency_key="pilot", request_hash="d" * 64
    )
    await PostgresRunSubmissionStore(
        pool, dict.fromkeys(WorkerPool, 2), timedelta(minutes=1)
    ).submit(submission)
    expected = {}
    for job in reversed(plan.jobs):
        claim = await executions.claim(job.execution_id, 1, job.worker_pool)
        assert isinstance(claim, ClaimedExecution)
        result = pilot_result(claim)
        adapter = AsyncMock()
        adapter.analyze.return_value = result
        worker = ProjectWorker(
            executions,
            AsyncMock(),
            {job.analyzer_key: adapter},
            job.worker_pool,
            renew_interval=timedelta(seconds=5),
            retry_delay=timedelta(seconds=1),
        )
        checked = await worker._analyze(claim)
        assert checked == result
        if job.step_key == "semgrep":
            with monkeypatch.context() as patch:
                patch.setattr(
                    "agenticsec.project_runs.postgres_execution._finish",
                    AsyncMock(side_effect=RunStoreError("finish_failed")),
                )
                with pytest.raises(RunStoreError):
                    await executions.complete(job.execution_id, claim.lease_token, checked)
            assert await pool.fetchval(
                "SELECT status='running' AND result IS NULL FROM analyzer_attempts WHERE id=$1",
                claim.attempt_id,
            )
            assert await PostgresRunQueries(pool).get_report(plan.run_id, {"demo"}) == "not_ready"
        assert await executions.complete(job.execution_id, claim.lease_token, checked) == "finished"
        assert await stored_final(pool, job) == result
        expected[job.execution_id] = result

    ordered = tuple(expected[job.execution_id] for job in plan.jobs)
    report = await PostgresRunQueries(pool).get_report(plan.run_id, {"demo"})
    assert report.outcome == "partial" and report.results == ordered
    app = create_app(run_settings(tmp_path), AsyncMock(return_value=pool))
    path = f"/api/v1/runs/{plan.run_id}/report"
    async with serve_app(app) as client:
        full = await client.get(path, headers=AUTH)
        detail = await client.get(path + "/coverage", headers=AUTH)
        assert full.status_code == detail.status_code == 200
        assert full.json()["outcome"] == "partial"
        assert full.json()["results"] == [result.model_dump(mode="json") for result in ordered]
        assert detail.json() == {
            "run_id": str(plan.run_id),
            "snapshot_id": plan.snapshot_id,
            "results": [
                {
                    "execution_id": str(result.execution_id),
                    "result_id": str(result.result_id),
                    "coverage_detail": result.model_dump(mode="json").get("coverage_detail"),
                }
                for result in ordered
            ],
        }
