"""Apply project run migrations with python -m agenticsec.project_runs.migrate."""

import asyncio
import sys
from importlib.resources import files

import asyncpg
from pydantic import ValidationError

from agenticsec.config import Settings

_MIGRATIONS = (
    "0001_project_runs.sql",
    "0002_project_run_dispatch.sql",
    "0003_project_reviews.sql",
    "0004_project_review_dispatch.sql",
    "0005_project_review_context_result.sql",
    "0006_project_review_budget.sql",
    "0007_project_review_remove_data_mode.sql",
)
_LOCK_ID = 0x50726F6A52756E73


class SchemaVersionError(RuntimeError):
    """The recorded migrations are not a prefix of this package's versions."""


async def migrate(dsn: str) -> None:
    connection = await asyncpg.connect(dsn)
    try:
        async with connection.transaction(isolation="read_committed"):
            await connection.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
            await connection.execute(
                "CREATE TABLE IF NOT EXISTS project_run_schema_migrations "
                "(version integer PRIMARY KEY)"
            )
            rows = await connection.fetch(
                "SELECT version FROM project_run_schema_migrations ORDER BY version"
            )
            versions = [row["version"] for row in rows]
            if versions != list(range(1, len(_MIGRATIONS) + 1))[: len(versions)]:
                raise SchemaVersionError("unsupported_project_run_schema")
            directory = files("agenticsec.project_runs").joinpath("migrations")
            for version, name in enumerate(_MIGRATIONS, start=1):
                if version > len(versions):
                    await connection.execute(directory.joinpath(name).read_text(encoding="utf-8"))
                    await connection.execute(
                        "INSERT INTO project_run_schema_migrations (version) VALUES ($1)", version
                    )
    finally:
        await connection.close()


def main() -> int:
    try:
        settings = Settings()
        asyncio.run(migrate(settings.database_dsn.unicode_string()))
    except ValidationError:
        print("Invalid AgenticSec database settings.", file=sys.stderr)
    except SchemaVersionError:
        print("Unsupported project run schema version.", file=sys.stderr)
    except asyncpg.PostgresError, asyncpg.InterfaceError, OSError, ValueError:
        print("Project run migration failed.", file=sys.stderr)
    else:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
