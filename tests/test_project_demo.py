import pytest

from agenticsec.app import create_app
from agenticsec.config import Environment, ProjectPipelineSettings, ProjectReviewSettings, Settings
from agenticsec.project_inputs.limits import SnapshotUploadLimits
from agenticsec.project_runs.profiles import ProfileRef
from agenticsec.services.project_access import ProjectUploadGrant
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN, create_healthy_pool

_ASSETS = {
    "/demo/assets/app.js": {"text/javascript", "application/javascript"},
    "/demo/assets/styles.css": {"text/css"},
}


@pytest.mark.parametrize(
    ("environment", "enable_demo"),
    [
        (Environment.development, None),
        (Environment.test, False),
        (Environment.staging, True),
        (Environment.production, True),
    ],
)
async def test_demo_routes_are_absent_when_disabled_or_outside_dev_and_test(
    environment: Environment, enable_demo: bool | None
) -> None:
    settings = Settings(
        _env_file=None,
        environment=environment,
        database_dsn=DATABASE_DSN,
        **({} if enable_demo is None else {"project_demo_enabled": enable_demo}),
    )
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        for path in ("/demo", "/demo/config", *_ASSETS):
            assert (await client.get(path)).status_code == 404, path


@pytest.mark.parametrize("environment", [Environment.development, Environment.test])
async def test_enabled_demo_serves_page_and_assets(environment: Environment) -> None:
    settings = Settings(
        _env_file=None,
        environment=environment,
        database_dsn=DATABASE_DSN,
        project_demo_enabled=True,
    )
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        page = await client.get("/demo")
        assert page.status_code == 200
        assert page.headers["content-type"].startswith("text/html")
        assert page.headers["cache-control"] == "no-store"
        assert dict(
            directive.strip().split(maxsplit=1)
            for directive in page.headers["content-security-policy"].split(";")
        ) == {
            "default-src": "'none'",
            "script-src": "'self'",
            "style-src": "'self'",
            "connect-src": "'self'",
            "worker-src": "'self'",
            "base-uri": "'none'",
            "form-action": "'none'",
            "frame-ancestors": "'none'",
        }
        for path, content_types in _ASSETS.items():
            assert path in page.text
            asset = await client.get(path)
            assert asset.status_code == 200
            assert asset.headers["content-type"].split(";")[0] in content_types
            assert asset.content
        assert (await client.get("/demo/assets/index.html")).status_code == 404
        assert (await client.get("/demo/assets/%2e%2e/index.html")).status_code == 404


@pytest.mark.parametrize("review_enabled", [False, True])
@pytest.mark.parametrize(
    ("enabled_profiles", "expected_profile"),
    [
        ((), None),
        (("project-analysis",), None),
        (
            ("project-analysis", "project-pilot"),
            {"profile_id": "project-pilot", "profile_version": 1},
        ),
    ],
)
async def test_demo_config_exposes_upload_limits_review_flag_and_pilot(
    review_enabled: bool,
    enabled_profiles: tuple[str, ...],
    expected_profile: dict[str, str | int] | None,
) -> None:
    settings = Settings(
        _env_file=None,
        environment=Environment.test,
        database_dsn=DATABASE_DSN,
        project_demo_enabled=True,
        project_review=ProjectReviewSettings() if review_enabled else None,
        enabled_project_profiles=tuple(
            ProfileRef(profile_id=profile_id, profile_version=1) for profile_id in enabled_profiles
        ),
        project_pipeline=ProjectPipelineSettings(
            secret_capacity=1, dependencies_capacity=1, image_capacity=1
        ),
        snapshot_upload_grants=(ProjectUploadGrant(project_id="fixture", token_sha256="1" * 64),),
        snapshot_upload_limits=SnapshotUploadLimits(
            max_archive_bytes=12_000,
            max_body_bytes=20_000_000,
            max_metadata_bytes=4_000,
            max_sbom_bytes=2_000,
            max_tar_bytes=16_000_000,
            max_snapshot_bytes=12_000_000,
            max_file_bytes=5_000_000,
            max_files=10,
            max_tar_entries=13,
        ),
    )
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        config = await client.get("/demo/config")
        assert config.status_code == 200
        assert config.json() == {
            "review_enabled": review_enabled,
            "scan_profile": expected_profile,
            "max_archive_bytes": 12_000,
            "max_body_bytes": 20_000_000,
            "max_metadata_bytes": 4_000,
            "max_sbom_bytes": 2_000,
            "max_tar_bytes": 16_000_000,
            "max_snapshot_bytes": 12_000_000,
            "max_file_bytes": 5_000_000,
            "max_files": 10,
            "max_tar_entries": 13,
        }

        schema = await client.get("/openapi.json")
        assert schema.status_code == 200
        paths = schema.json()["paths"]
        assert all(not path.startswith("/demo") for path in paths)
        assert "get" in paths["/healthz"]
        assert "get" in paths["/api/v1/health"]
        assert "get" in paths["/api/v1/version"]
        assert "post" in paths["/api/v1/projects/{project_id}/snapshots"]
        assert "post" in paths["/api/v1/projects/{project_id}/runs"]
        assert "get" in paths["/api/v1/runs/{run_id}"]
        assert "get" in paths["/api/v1/runs/{run_id}/report"]
        assert "get" in paths["/api/v1/runs/{run_id}/report/coverage"]
        assert ("/api/v1/runs/{run_id}/reviews" in paths) is review_enabled
        assert ("/api/v1/reviews/{review_id}" in paths) is review_enabled

        report = await client.get("/api/v1/runs/00000000-0000-0000-0000-000000000001/report")
        assert report.status_code == 401
        assert report.headers["www-authenticate"] == "Bearer"
