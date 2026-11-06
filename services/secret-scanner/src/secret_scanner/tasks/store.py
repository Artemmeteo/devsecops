import json
from datetime import datetime
from typing import TYPE_CHECKING, TypedDict
from uuid import UUID

from pydantic import JsonValue

if TYPE_CHECKING:
    import asyncpg

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_tasks (
    task_id uuid PRIMARY KEY,
    status text NOT NULL,
    submitted_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    result jsonb
)
"""


class TaskRecord(TypedDict):
    task_id: str
    status: str
    submitted_at: str
    started_at: str | None
    finished_at: str | None
    result: JsonValue


class TaskStore:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    @classmethod
    async def connect(cls, dsn: str) -> TaskStore:
        import asyncpg

        pool = await asyncpg.create_pool(dsn, min_size=1, max_size=4)
        await pool.execute(SCHEMA)
        return cls(pool)

    async def close(self) -> None:
        await self.pool.close()

    async def queued(self, task_id: UUID) -> None:
        await self.pool.execute(
            "INSERT INTO scan_tasks (task_id, status) VALUES ($1, 'queued') "
            "ON CONFLICT (task_id) DO NOTHING",
            task_id,
        )

    async def finish(
        self, task_id: UUID, status: str, started_at: datetime, result: dict[str, JsonValue]
    ) -> None:
        await self.pool.execute(
            "INSERT INTO scan_tasks (task_id, status, started_at, finished_at, result) "
            "VALUES ($1, $2, $3, now(), $4::jsonb) ON CONFLICT (task_id) DO UPDATE SET "
            "status = EXCLUDED.status, started_at = EXCLUDED.started_at, "
            "finished_at = EXCLUDED.finished_at, result = EXCLUDED.result "
            "WHERE scan_tasks.finished_at IS NULL",
            task_id,
            status,
            started_at,
            json.dumps(result),
        )

    async def get(self, task_id: UUID) -> TaskRecord | None:
        row = await self.pool.fetchrow("SELECT * FROM scan_tasks WHERE task_id = $1", task_id)
        if row is None:
            return None
        return {
            "task_id": str(row["task_id"]),
            "status": row["status"],
            "submitted_at": row["submitted_at"].isoformat(),
            "started_at": row["started_at"].isoformat() if row["started_at"] else None,
            "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
            "result": json.loads(row["result"]) if row["result"] else None,
        }

    async def mean_seconds(self) -> float | None:
        return await self.pool.fetchval(
            "SELECT avg(extract(epoch FROM finished_at - started_at))::float FROM ("
            "SELECT finished_at, started_at FROM scan_tasks WHERE finished_at IS NOT NULL "
            "ORDER BY finished_at DESC LIMIT 50) AS recent"
        )
