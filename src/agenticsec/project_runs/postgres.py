import json
from collections.abc import Generator
from contextlib import contextmanager
from uuid import UUID, uuid4

import asyncpg

from agenticsec.project_inputs.models import Digest

from .models import AnalyzerExecution, AnalyzerKey, AttemptOutcome, ProjectRun
from .port import RunNotFoundError, RunStoreError

# One statement gives the entire tree a common PostgreSQL read snapshot.
_READ_RUN = """
SELECT jsonb_build_object(
    'id', r.id, 'project_id', r.project_id, 'snapshot_id', r.snapshot_id,
    'executions', ARRAY(
        SELECT jsonb_build_object(
            'id', e.id, 'run_id', e.run_id, 'analyzer_key', e.analyzer_key,
            'attempts', ARRAY(
                SELECT jsonb_build_object(
                    'id', a.id, 'execution_id', a.execution_id, 'number', a.number,
                    'status', a.status, 'started_at', a.started_at, 'finished_at', a.finished_at,
                    'error_code', a.error_code, 'result', a.result,
                    'artifacts', ARRAY(
                        SELECT to_jsonb(ref)
                        FROM result_artifacts ref WHERE ref.attempt_id = a.id ORDER BY ref.id
                    )
                )
                FROM analyzer_attempts a WHERE a.execution_id = e.id ORDER BY a.number
            )
        )
        FROM analyzer_executions e WHERE e.run_id = r.id ORDER BY e.plan_order, e.analyzer_key
    )
)::text
FROM project_runs r WHERE r.id = $1
"""


@contextmanager
def _database_errors() -> Generator[None]:
    try:
        yield
    except asyncpg.ForeignKeyViolationError:
        raise RunNotFoundError("run_parent_not_found") from None
    except asyncpg.PostgresError, asyncpg.InterfaceError, OSError, ValueError, OverflowError:
        # Driver details can include bound JSON or a full failing row.
        raise RunStoreError("project_run_storage_error") from None


class PostgresRunStore:
    """The caller owns the asyncpg pool for the main AgenticSec database."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create_run(self, project_id: str, snapshot_id: Digest) -> UUID:
        run = ProjectRun(id=uuid4(), project_id=project_id, snapshot_id=snapshot_id)
        with _database_errors():
            await self._pool.execute(
                "INSERT INTO project_runs (id, project_id, snapshot_id) VALUES ($1, $2, $3)",
                run.id,
                run.project_id,
                run.snapshot_id,
            )
        return run.id

    async def register_execution(self, run_id: UUID, analyzer_key: AnalyzerKey) -> UUID:
        execution = AnalyzerExecution(id=uuid4(), run_id=run_id, analyzer_key=analyzer_key)
        with _database_errors():
            return await self._pool.fetchval(
                """INSERT INTO analyzer_executions (id, run_id, analyzer_key) VALUES ($1, $2, $3)
                   ON CONFLICT (run_id, analyzer_key) WHERE step_key IS NULL
                   DO UPDATE SET analyzer_key = EXCLUDED.analyzer_key
                   RETURNING id""",
                execution.id,
                execution.run_id,
                execution.analyzer_key,
            )

    async def start_attempt(self, execution_id: UUID) -> UUID:
        with _database_errors():
            attempt_id = await self._pool.fetchval(
                """WITH allocated AS (
                       UPDATE analyzer_executions SET attempt_count = attempt_count + 1
                       WHERE id = $1 AND step_key IS NULL RETURNING attempt_count
                   )
                   INSERT INTO analyzer_attempts (id, execution_id, number)
                   SELECT $2, $1, attempt_count FROM allocated RETURNING id""",
                execution_id,
                uuid4(),
            )
        if attempt_id is None:
            raise RunNotFoundError("execution_not_found")
        return attempt_id

    async def finish_attempt(self, attempt_id: UUID, outcome: AttemptOutcome) -> bool:
        with _database_errors():
            async with self._pool.acquire() as conn, conn.transaction():
                updated = await conn.fetchval(
                    """UPDATE analyzer_attempts
                       SET status = $2, finished_at = clock_timestamp(), error_code = $3,
                           result = $4::jsonb
                       WHERE id = $1 AND status = 'running' AND EXISTS (
                           SELECT 1 FROM analyzer_executions e
                           WHERE e.id = analyzer_attempts.execution_id AND e.step_key IS NULL
                       ) RETURNING id""",
                    attempt_id,
                    outcome.status,
                    outcome.error_code,
                    None if outcome.result is None else json.dumps(outcome.result, allow_nan=False),
                )
                if updated is None:
                    if not await conn.fetchval(
                        """SELECT EXISTS(SELECT FROM analyzer_attempts a
                           JOIN analyzer_executions e ON e.id=a.execution_id
                           WHERE a.id=$1 AND e.step_key IS NULL)""",
                        attempt_id,
                    ):
                        raise RunNotFoundError("attempt_not_found")
                    return False
                if outcome.artifacts:
                    await conn.executemany(
                        """INSERT INTO result_artifacts (id, attempt_id, artifact_type, uri, sha256)
                           VALUES ($1, $2, $3, $4, $5)""",
                        [
                            (uuid4(), attempt_id, ref.artifact_type, str(ref.uri), ref.sha256)
                            for ref in outcome.artifacts
                        ],
                    )
        return True

    async def get_run(self, run_id: UUID) -> ProjectRun | None:
        with _database_errors():
            document = await self._pool.fetchval(_READ_RUN, run_id)
            return ProjectRun.model_validate_json(document) if document is not None else None
