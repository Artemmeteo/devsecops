from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import asyncpg
import pytest
from pydantic import ValidationError

from agenticsec.project_runs import migrate
from agenticsec.project_runs.models import ArtifactRef, AttemptOutcome, ProjectRun
from agenticsec.project_runs.port import RunNotFoundError, RunStoreError
from agenticsec.project_runs.postgres import PostgresRunStore


@pytest.mark.parametrize(
    "status,code",
    [
        ("running", None),
        ("failed", None),
        ("succeeded", "timeout"),
        ("failed", "exception with synthetic-private details"),
        ("failed", "x" * 65),
    ],
)
def test_outcome_requires_a_terminal_status_and_a_safe_error_code(status, code):
    with pytest.raises(ValidationError) as error:
        AttemptOutcome(status=status, error_code=code)
    assert "synthetic-private" not in str(error.value)


@pytest.mark.parametrize("uri,digest", [("relative/path", "0" * 64), ("urn:test:report", "short")])
def test_artifact_requires_uri_and_sha256(uri, digest):
    with pytest.raises(ValidationError):
        ArtifactRef(artifact_type="report", uri=uri, sha256=digest)


async def test_registration_validates_inputs_and_preserves_the_storage_identity():
    pool = AsyncMock()
    store = PostgresRunStore(pool)
    with pytest.raises(ValidationError):
        await store.create_run("p", "../invalid")
    pool.execute.assert_not_awaited()
    run_id = await store.create_run("p", "1" * 64)
    with pytest.raises(ValidationError):
        await store.register_execution(run_id, "two words")
    pool.fetchval.assert_not_awaited()
    execution = uuid4()
    pool.fetchval.return_value = execution
    assert await store.register_execution(run_id, "analyzer.one") == execution
    pool.fetchval.side_effect = asyncpg.ForeignKeyViolationError("private")
    with pytest.raises(RunNotFoundError, match="run_parent_not_found"):
        await store.register_execution(uuid4(), "analyzer.one")


async def test_start_attempt_distinguishes_missing_execution_from_storage_failure():
    pool = AsyncMock()
    store = PostgresRunStore(pool)
    attempt = uuid4()
    pool.fetchval.side_effect = [attempt, None, OSError("synthetic-private")]
    assert await store.start_attempt(uuid4()) == attempt
    with pytest.raises(RunNotFoundError, match="execution_not_found"):
        await store.start_attempt(uuid4())
    with pytest.raises(RunStoreError, match="storage_error") as error:
        await store.start_attempt(uuid4())
    assert "synthetic-private" not in str(error.value)


async def test_read_validates_the_response_and_distinguishes_absent_run():
    run = ProjectRun(id=uuid4(), project_id="p", snapshot_id="0" * 64)
    pool = AsyncMock()
    pool.fetchval.side_effect = [run.model_dump_json(), None, "synthetic-private"]
    store = PostgresRunStore(pool)
    assert await store.get_run(run.id) == run
    assert await store.get_run(uuid4()) is None
    with pytest.raises(RunStoreError) as error:
        await store.get_run(run.id)
    assert "synthetic-private" not in str(error.value)


@pytest.mark.parametrize("responses,expected", [([None, True], False), ([None, False], None)])
async def test_replayed_or_missing_attempt_never_inserts_artifacts(responses, expected):
    pool = MagicMock()
    connection = pool.acquire.return_value.__aenter__.return_value
    connection.transaction = MagicMock()
    connection.fetchval = AsyncMock(side_effect=responses)
    store = PostgresRunStore(pool)
    outcome = AttemptOutcome(
        status="succeeded",
        artifacts=[ArtifactRef(artifact_type="report", uri="urn:test:report", sha256="1" * 64)],
    )
    if expected is False:
        assert not await store.finish_attempt(uuid4(), outcome)
    else:
        with pytest.raises(RunNotFoundError):
            await store.finish_attempt(uuid4(), outcome)
    connection.executemany.assert_not_called()


@pytest.mark.parametrize(
    "versions",
    [
        pytest.param([2], id="missing-first"),
        pytest.param([1, 3], id="gap"),
        pytest.param(list(range(1, len(migrate._MIGRATIONS) + 2)), id="future-version"),
    ],
)
async def test_migration_refuses_unknown_versions_and_closes_connection(monkeypatch, versions):
    conn = AsyncMock()
    conn.transaction = MagicMock()
    conn.fetch.return_value = [{"version": version} for version in versions]
    monkeypatch.setattr(migrate.asyncpg, "connect", AsyncMock(return_value=conn))
    with pytest.raises(migrate.SchemaVersionError):
        await migrate.migrate("unused")
    conn.close.assert_awaited_once()
    conn.transaction.return_value.__aexit__.assert_awaited_once()
    assert conn.transaction.return_value.__aexit__.await_args.args[0] is migrate.SchemaVersionError


def test_cli_reports_safe_configuration_and_driver_errors(monkeypatch, capsys):
    assert migrate.main() == 1
    assert "settings" in capsys.readouterr().err
    monkeypatch.setenv("AGENTICSEC_DATABASE_DSN", "postgresql://test@invalid.example/test")
    for exc in [migrate.SchemaVersionError("private"), OSError("private")]:
        monkeypatch.setattr(migrate, "migrate", AsyncMock(side_effect=exc))
        assert migrate.main() == 1
        assert "private" not in capsys.readouterr().err
