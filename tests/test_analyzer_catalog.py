from contextlib import asynccontextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from agenticsec.app import create_app
from agenticsec.bootstrap.analyzer_catalog import (
    AnalyzerCatalog,
    AnalyzerCatalogError,
    AnalyzerRegistration,
)
from agenticsec.config import Settings
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE
from agenticsec.project_runs.jobs import CheckKind, WorkerPool
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN
from tests.test_project_scan_contract_flow import FakeTextAnalyzer, MemorySnapshot


@pytest.fixture
def registration():
    return AnalyzerRegistration(
        worker_pool=WorkerPool.code,
        analyzer_key="test.text",
        check_kind=CheckKind.sast,
        target_kinds=frozenset({"source_tree"}),
        factory=Mock(side_effect=AssertionError("unexpected adapter construction")),
    )


@pytest.fixture
def profile(registration):
    step = FOUNDATION_CODE.model_copy(update={"analyzer_key": registration.analyzer_key})
    return AnalyzerProfile(profile_id="test", profile_version=1, steps=(step,))


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"analyzer_key": "unknown"}, "Unknown analyzer"),
        ({"worker_pool": WorkerPool.config}, "Unknown analyzer"),
        ({"target_kind": "sbom"}, "does not support target"),
        ({"check_kind": CheckKind.secrets}, "does not support check"),
    ],
)
def test_profile_requires_a_compatible_registration(registration, profile, change, error):
    step = profile.steps[0].model_copy(update=change)
    invalid = profile.model_copy(update={"steps": (step,)})
    limits = dict.fromkeys(WorkerPool, 1)
    with pytest.raises(AnalyzerCatalogError, match=error):
        AnalyzerCatalog([registration]).validate_profiles([invalid], limits.keys(), limits)


@pytest.mark.parametrize(
    ("routes", "limits", "error"),
    [
        (set(), {WorkerPool.code: 1}, "No route"),
        ({WorkerPool.code}, {WorkerPool.code: 0}, "No capacity"),
        ({WorkerPool.code}, {}, "No capacity"),
    ],
)
def test_profile_requires_routed_pool_with_capacity(registration, profile, routes, limits, error):
    with pytest.raises(AnalyzerCatalogError, match=error):
        AnalyzerCatalog([registration]).validate_profiles([profile], routes, limits)


def test_analyzer_keys_are_unique_within_a_pool(registration):
    with pytest.raises(AnalyzerCatalogError, match="Duplicate analyzer"):
        AnalyzerCatalog([registration, registration])
    AnalyzerCatalog([registration, replace(registration, worker_pool=WorkerPool.config)])


def test_profile_identity_includes_version(registration, profile):
    catalog = AnalyzerCatalog([registration])
    limits = {WorkerPool.code: 1}
    catalog.validate_profiles(
        [profile, profile.model_copy(update={"profile_version": 2})], limits.keys(), limits
    )
    with pytest.raises(AnalyzerCatalogError, match="Duplicate profile"):
        catalog.validate_profiles([profile, profile], limits.keys(), limits)


async def test_registered_adapter_handles_new_profile_step_and_releases_resource(
    registration, profile
):
    adapter = FakeTextAnalyzer()
    closed = AsyncMock()

    @asynccontextmanager
    async def managed():
        try:
            yield adapter
        finally:
            await closed()

    factory = Mock(side_effect=managed)
    catalog = AnalyzerCatalog(
        [
            replace(registration, factory=factory),
            replace(
                registration,
                analyzer_key="test.other",
                factory=lambda: nullcontext(FakeTextAnalyzer()),
            ),
            replace(registration, worker_pool=WorkerPool.config),
        ]
    )
    limits = {WorkerPool.code: 1}
    catalog.validate_profiles([profile], limits.keys(), limits)
    factory.assert_not_called()
    ref = BlobRef(sha256=sha256(b"").hexdigest(), size=0)
    manifest = Manifest(project_id="demo", files=(SourceFileRef(path="empty.txt", blob=ref),))
    (job,) = plan_run("demo", uuid4(), manifest, profile).jobs
    async with catalog.open_pool(job.worker_pool) as analyzers:
        assert set(analyzers) == {"test.text", "test.other"}
        assert analyzers["test.text"] is adapter and analyzers["test.other"] is not adapter
        result = await analyzers[job.analyzer_key].analyze(
            job, MemorySnapshot(manifest, {ref.sha256: b""}), attempt_id=uuid4(), result_id=uuid4()
        )
        assert result.outcome == "completed" and result.analyzer_key == "test.text"
        factory.assert_called_once_with()
        closed.assert_not_awaited()
    closed.assert_awaited_once_with()


async def test_factory_failure_closes_previously_opened_adapter(registration):
    closed = AsyncMock()

    @asynccontextmanager
    async def managed():
        try:
            yield FakeTextAnalyzer()
        finally:
            await closed()

    catalog = AnalyzerCatalog(
        [
            replace(registration, factory=managed),
            replace(registration, analyzer_key="broken", factory=Mock(side_effect=OSError)),
        ]
    )
    with pytest.raises(OSError):
        async with catalog.open_pool(WorkerPool.code):
            pytest.fail("partially initialized pool")
    closed.assert_awaited_once_with()


async def test_api_rejects_enabled_profile_with_disabled_pool_before_serving():
    settings = Settings(
        database_dsn=DATABASE_DSN,
        foundation_smoke_enabled=True,
        project_pipeline={"code_capacity": 0},
    )
    pool_factory = AsyncMock()
    with pytest.raises(AnalyzerCatalogError, match="No capacity for worker pool 'code'"):
        async with serve_app(create_app(settings, pool_factory)):
            pytest.fail("served requests with an invalid profile")
    pool_factory.assert_not_awaited()
