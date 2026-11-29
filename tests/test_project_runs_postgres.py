import asyncio
import os
import shlex
import shutil
import subprocess
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from uuid import uuid4

import asyncpg
import pytest

from agenticsec.project_inputs.store import SnapshotStore
from agenticsec.project_runs.migrate import main, migrate
from agenticsec.project_runs.models import ArtifactRef, AttemptOutcome
from agenticsec.project_runs.port import ProjectRunStore, RunNotFoundError, RunStoreError
from agenticsec.project_runs.postgres import PostgresRunStore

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
    await migrate(cluster)
    async with asyncpg.create_pool(cluster, min_size=1, max_size=6) as pool:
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


def test_migration_command_and_parallel_replay_keep_run_data(cluster, monkeypatch):
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", cluster)
    assert main() == 0

    async def replay():
        async with asyncpg.create_pool(cluster, min_size=1) as pool:
            store = PostgresRunStore(pool)
            identifier = await store.create_run("keep", "1" * 64)
            await asyncio.gather(migrate(cluster), migrate(cluster))
            assert await pool.fetchval("SELECT count(*) FROM project_run_schema_migrations") == 1
            assert (await store.get_run(identifier)).project_id == "keep"

    asyncio.run(replay())
