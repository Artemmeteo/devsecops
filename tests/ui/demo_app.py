import os

from fastapi import FastAPI

from agenticsec.app import create_app
from agenticsec.config import Environment, ProjectPipelineSettings, ProjectReviewSettings, Settings
from agenticsec.project_runs.profiles import ProfileRef
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT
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
            enabled_project_profiles=(
                ProfileRef(
                    profile_id=PROJECT_PILOT.profile_id,
                    profile_version=PROJECT_PILOT.profile_version,
                ),
            ),
            project_pipeline=ProjectPipelineSettings(
                secret_capacity=1, dependencies_capacity=1, image_capacity=1
            ),
        ),
        create_healthy_pool,
    )


def get_app() -> FastAPI:
    return _create_demo_app(None)


def get_review_app() -> FastAPI:
    return _create_demo_app(ProjectReviewSettings())
