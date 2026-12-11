import os

from fastapi import FastAPI

from agenticsec.app import create_app
from agenticsec.config import Environment, ProjectReviewSettings, Settings
from tests.fakes import DATABASE_DSN, create_healthy_pool


def _create_demo_app(review: ProjectReviewSettings | None) -> FastAPI:
    for name in tuple(os.environ):
        if name.upper().startswith("AGENTICSEC_"):
            del os.environ[name]
    return create_app(
        Settings(
            _env_file=None,
            environment=Environment.test,
            database_dsn=DATABASE_DSN,
            project_demo_enabled=True,
            project_review=review,
        ),
        create_healthy_pool,
    )


def get_app() -> FastAPI:
    return _create_demo_app(None)


def get_review_app() -> FastAPI:
    return _create_demo_app(ProjectReviewSettings())
