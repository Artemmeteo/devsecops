import asyncio
import sys
from contextlib import asynccontextmanager, nullcontext
from dataclasses import replace
from functools import partial
from hashlib import sha256
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from agenticsec.app import create_app
from agenticsec.bootstrap import project_pipeline
from agenticsec.bootstrap.analyzer_catalog import (
    AnalyzerCatalog,
    AnalyzerCatalogError,
    AnalyzerRegistration,
    build_analyzer_catalog,
)
from agenticsec.config import BetterleaksSettings, RabbitSettings, Settings
from agenticsec.infrastructure.rabbitmq.project_scan import ROUTES
from agenticsec.project_inputs.models import BlobRef, Manifest, SourceFileRef
from agenticsec.project_runs.foundation_profile import FOUNDATION_CODE
from agenticsec.project_runs.jobs import CheckKind, WorkerPool
from agenticsec.project_runs.planning import plan_run
from agenticsec.project_runs.profiles import AnalyzerProfile
from agenticsec.project_runs.project_pilot_profile import PROJECT_PILOT
from agenticsec.project_runs.semgrep_profile import CODE_PILOT, SEMGREP_RULES
from tests.conftest import serve_app
from tests.fakes import DATABASE_DSN, create_healthy_pool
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


@pytest.fixture
def pilot_registrations():
    return [
        AnalyzerRegistration(
            worker_pool=step.worker_pool,
            analyzer_key=step.analyzer_key,
            check_kind=step.check_kind,
            target_kinds=frozenset({step.target_kind}),
            rules=step.rules,
        )
        for step in PROJECT_PILOT.steps
    ]


def test_catalog_rejects_a_different_rule_bundle_version(pilot_registrations):
    rules = SEMGREP_RULES.model_copy(update={"version": "other"})
    catalog = AnalyzerCatalog([replace(pilot_registrations[0], rules=rules)])
    with pytest.raises(AnalyzerCatalogError, match="Rule bundle mismatch"):
        catalog.validate_profiles([CODE_PILOT], {WorkerPool.code}, {WorkerPool.code: 1})


def test_code_pilot_requires_the_registered_bundle_pin():
    settings = Settings(database_dsn=DATABASE_DSN)
    step = CODE_PILOT.steps[0].model_copy(
        update={"rules": SEMGREP_RULES.model_copy(update={"sha256": "0" * 64})}
    )
    profile = CODE_PILOT.model_copy(update={"steps": (step,)})
    with pytest.raises(AnalyzerCatalogError, match="Rule bundle mismatch"):
        build_analyzer_catalog(settings).validate_profiles(
            [profile], {WorkerPool.code}, {WorkerPool.code: 1}
        )


@pytest.mark.parametrize("image_capacity", [1, 0], ids=["four-pools", "image-disabled"])
def test_project_analysis_catalog_validates_metadata_without_scanner_runtime(
    image_capacity: int,
) -> None:
    settings = Settings(
        database_dsn=DATABASE_DSN,
        enabled_project_profiles=[{"profile_id": "project-analysis", "profile_version": 1}],
        project_pipeline={
            "code_capacity": 1,
            "config_capacity": 1,
            "dependencies_capacity": 1,
            "image_capacity": image_capacity,
            "secret_capacity": 0,
        },
    )
    catalog = build_analyzer_catalog(settings)
    expected = (
        nullcontext()
        if image_capacity > 0
        else pytest.raises(AnalyzerCatalogError, match="No capacity for worker pool 'image'")
    )

    with expected:
        catalog.validate_profiles(
            settings.project_run_profiles, ROUTES.keys(), settings.project_pipeline.pool_limits
        )


async def test_api_serves_supply_chain_pilot_without_scanner_runtime(monkeypatch):
    monkeypatch.setitem(sys.modules, "supply_chain_analyzer", None)
    monkeypatch.setitem(sys.modules, "agenticsec.bootstrap.supply_chain_worker", None)
    settings = Settings(
        database_dsn=DATABASE_DSN,
        enabled_project_profiles=[{"profile_id": "supply-chain-pilot", "profile_version": 1}],
        project_pipeline={"dependencies_capacity": 1, "image_capacity": 1},
    )
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        assert (await client.get("/healthz")).status_code == 200


async def test_api_serves_code_and_config_pilots_without_scanner_runtime(monkeypatch):
    monkeypatch.setitem(sys.modules, "code_analyzer", None)
    monkeypatch.setitem(sys.modules, "agenticsec.bootstrap.semgrep_worker", None)
    monkeypatch.setitem(sys.modules, "config_analyzer", None)
    monkeypatch.setitem(sys.modules, "agenticsec.bootstrap.trivy_worker", None)
    settings = Settings(
        database_dsn=DATABASE_DSN,
        enabled_project_profiles=[
            {"profile_id": "code-pilot", "profile_version": 1},
            {"profile_id": "config-pilot", "profile_version": 1},
        ],
    )
    assert settings.semgrep is None
    assert settings.trivy_config is None
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        assert (await client.get("/healthz")).status_code == 200


@pytest.mark.parametrize(
    ("field", "value", "code", "location"),
    [
        ("CLI_PATH", None, "missing", ("cli_path",)),
        ("STAGING_ROOT", None, "missing", ("staging_root",)),
        ("CLI_PATH", "semgrep", "value_error", ("cli_path",)),
        ("STAGING_ROOT", "staging", "value_error", ("staging_root",)),
        ("CLI_LIMITS__TIMEOUT_SECONDS", "0", "greater_than", ("cli_limits", "timeout_seconds")),
        (
            "WORKSPACE_LIMITS__MAX_FILES",
            "-1",
            "greater_than_equal",
            ("workspace_limits", "max_files"),
        ),
    ],
)
def test_semgrep_runtime_rejects_invalid_env_settings(
    monkeypatch, tmp_path, field, value, code, location
):
    monkeypatch.setenv("AGENTICSEC_SEMGREP__CLI_PATH", str(tmp_path / "semgrep"))
    monkeypatch.setenv("AGENTICSEC_SEMGREP__STAGING_ROOT", str(tmp_path))
    name = f"AGENTICSEC_SEMGREP__{field}"
    if value is None:
        monkeypatch.delenv(name)
    else:
        monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError) as exc_info:
        Settings(database_dsn=DATABASE_DSN)
    [error] = exc_info.value.errors()
    assert error["loc"] == ("semgrep", *location)
    assert error["type"] == code


@pytest.fixture
def pilot_settings():
    return Settings(
        database_dsn=DATABASE_DSN,
        enabled_project_profiles=[{"profile_id": "project-pilot", "profile_version": 1}],
        project_pipeline={"secret_capacity": 1, "dependencies_capacity": 1, "image_capacity": 1},
    )


async def test_api_validates_pilot_metadata_without_opening_engines(
    monkeypatch, pilot_settings, pilot_registrations
):
    factory = Mock(side_effect=AssertionError("unexpected adapter construction"))
    pilot_registrations[0] = replace(pilot_registrations[0], factory=factory)
    catalog = AnalyzerCatalog(
        pilot_registrations, pool_factories={WorkerPool.dependencies: factory}
    )
    build = Mock(return_value=catalog)
    monkeypatch.setattr("agenticsec.app.build_analyzer_catalog", build)
    async with serve_app(create_app(pilot_settings, create_healthy_pool)):
        build.assert_called_once_with(pilot_settings)
    factory.assert_not_called()


async def test_api_validates_registered_pilot_without_scanner(pilot_settings, monkeypatch):
    monkeypatch.setitem(sys.modules, "secret_scanner", None)
    monkeypatch.setitem(sys.modules, "secret_scanner.infrastructure.clients.http", None)
    monkeypatch.setitem(sys.modules, "agenticsec.bootstrap.betterleaks_worker", None)
    settings = pilot_settings.model_copy(
        update={"betterleaks": BetterleaksSettings(origin="http://scanner.invalid:8001")}
    )
    async with serve_app(create_app(settings, create_healthy_pool)) as client:
        assert (await client.get("/healthz")).status_code == 200


async def test_api_rejects_pilot_without_secret_capacity(pilot_settings):
    pipeline = pilot_settings.project_pipeline.model_copy(update={"secret_capacity": 0})
    settings = pilot_settings.model_copy(update={"project_pipeline": pipeline})
    pool_factory = AsyncMock()
    with pytest.raises(AnalyzerCatalogError, match="No capacity for worker pool 'secret'"):
        async with serve_app(create_app(settings, pool_factory)):
            pytest.fail("served requests without secret capacity")
    pool_factory.assert_not_awaited()


@pytest.mark.parametrize(
    "origin",
    [
        "http://synthetic:private@scanner.invalid",
        "http://@scanner.invalid",
        "http://scanner.invalid?probe=1",
        "http://scanner.invalid/#",
        "http://scanner.invalid?",
        "http://scanner.invalid/unexpected",
        "http://scanner.invalid/unexpected/..",
        "ftp://scanner.invalid",
    ],
)
def test_betterleaks_requires_bare_http_origin(origin):
    with pytest.raises(ValidationError) as error:
        BetterleaksSettings(origin=origin)
    assert "private" not in str(error.value)


@pytest.mark.parametrize(
    "mode", ["missing", "foreign", "wrong_rules", "unready", "timeout", "ready"]
)
async def test_secret_worker_validates_startup_and_closes_client(
    pilot_settings, monkeypatch, tmp_path, mode
):
    from agenticsec.bootstrap import betterleaks_worker

    calls = []

    async def send(request):
        calls.append(request.url.path)
        if request.url.path == "/readyz":
            if mode == "timeout":
                await asyncio.Event().wait()
            if mode == "unready":
                return httpx.Response(503, json={"status": "not_ready"})
            return httpx.Response(200, json={"status": "ready"})
        assert request.url.path == "/model-info"
        return httpx.Response(
            200,
            json={
                "backend": {
                    "name": "custom" if mode == "foreign" else "betterleaks",
                    "version": "1.9.0",
                    "rules_version": "other" if mode == "wrong_rules" else "native-1.9.0",
                },
                "variant": None,
            },
        )

    transport = httpx.MockTransport(send)
    close = AsyncMock(wraps=transport.aclose)
    monkeypatch.setattr(transport, "aclose", close)
    factory = Mock(wraps=partial(betterleaks_worker.HttpSecretScanClient, transport=transport))
    consume = AsyncMock()
    database = Mock(return_value=nullcontext(None))
    monkeypatch.setattr(project_pipeline, "_database", database)
    monkeypatch.setattr(project_pipeline, "_broker", Mock(return_value=nullcontext(None)))
    monkeypatch.setattr(project_pipeline, "consume_worker", consume)
    monkeypatch.setattr(betterleaks_worker, "HttpSecretScanClient", factory)
    settings = pilot_settings.model_copy(
        update={
            "betterleaks": None
            if mode == "missing"
            else BetterleaksSettings(origin="http://scanner.invalid:8001"),
            "snapshot_root": tmp_path,
            "project_pipeline": pilot_settings.project_pipeline.model_copy(
                update={"startup_timeout_seconds": 0.1 if mode == "timeout" else 30}
            ),
        }
    )
    rabbit = RabbitSettings(url="amqp://guest:guest@localhost/", _env_file=None)
    if mode == "ready":
        await project_pipeline.run_worker(
            settings, rabbit, asyncio.Event(), worker_pool=WorkerPool.secret
        )
        consume.assert_awaited_once()
        assert consume.await_args.args[2] == WorkerPool.secret
    else:
        expected = (
            "Missing required adapters" if mode == "missing" else "betterleaks_startup_failed"
        )
        with pytest.raises(AnalyzerCatalogError, match=expected):
            await project_pipeline.run_worker(
                settings, rabbit, asyncio.Event(), worker_pool=WorkerPool.secret
            )
        database.assert_not_called()
        consume.assert_not_awaited()
    if mode == "missing":
        factory.assert_not_called()
        assert calls == []
        close.assert_not_awaited()
    else:
        factory.assert_called_once()
        assert calls == (
            ["/readyz"] if mode in {"unready", "timeout"} else ["/readyz", "/model-info"]
        )
        close.assert_awaited_once()


@pytest.mark.parametrize("result_status", [200, 503])
@pytest.mark.parametrize("header", ["confirmed", "missing", "wrong"])
async def test_pilot_http_client_requires_coverage_header(result_status, header):
    from pydantic import SecretStr
    from secret_scanner.application.errors import ScanContractError, ScanUnavailableError
    from secret_scanner.application.results import scan_result
    from secret_scanner.domain.models import BackendIdentity, FileCoverage, ScanRequest, SourceFile
    from secret_scanner.infrastructure.clients.http import HttpSecretScanClient
    from secret_scanner.presentation.http.dto import COVERAGE_HEADER, NATIVE_COVERAGE_V1

    request = ScanRequest(
        request_id="test", files=(SourceFile(path="clean.txt", content=SecretStr("clean")),)
    )
    failed = result_status == 503
    result = scan_result(
        request.request_id,
        (
            FileCoverage(
                path="clean.txt",
                status="failed" if failed else "scanned",
                reason="backend_error" if failed else None,
            ),
        ),
        (),
        BackendIdentity(name="betterleaks", version="1.9.0", rules_version="native-1.9.0"),
        0,
    )
    headers = (
        {}
        if header == "missing"
        else {COVERAGE_HEADER: NATIVE_COVERAGE_V1 if header == "confirmed" else "other"}
    )

    def send(message):
        assert message.url.path == "/process"
        return httpx.Response(result_status, headers=headers, json=result.model_dump(mode="json"))

    for semantics in (None, NATIVE_COVERAGE_V1):
        client = HttpSecretScanClient(
            "http://scanner.invalid",
            coverage_semantics=semantics,
            transport=httpx.MockTransport(send),
        )
        try:
            if semantics is not None and header != "confirmed":
                with pytest.raises(ScanContractError):
                    await client.scan(request)
            else:
                assert await client.scan(request) == result
        finally:
            await client.aclose()

    # Error-only responses remain transport failures and are eligible for retry.
    client = HttpSecretScanClient(
        "http://scanner.invalid",
        coverage_semantics=NATIVE_COVERAGE_V1,
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                503, json={"code": "scan_unavailable", "message": "Scan unavailable"}
            )
        ),
    )
    try:
        with pytest.raises(ScanUnavailableError) as error:
            await client.scan(request)
        assert not isinstance(error.value, ScanContractError)
    finally:
        await client.aclose()


def test_catalog_rejects_mixed_factory_modes(registration):
    with pytest.raises(AnalyzerCatalogError, match="Conflicting factories"):
        AnalyzerCatalog([registration], pool_factories={WorkerPool.code: Mock()})


@pytest.mark.parametrize(
    ("keys", "required", "error"),
    [
        (("trivy-lockfiles", "grype-sbom"), {"grype-sbom"}, None),
        (("trivy-lockfiles",), set(), "Invalid analyzer adapters"),
        (("trivy-lockfiles", "grype-sbom", "extra"), set(), "Invalid analyzer adapters"),
        (("trivy-lockfiles", "grype-sbom"), {"unknown"}, "Missing required adapters"),
    ],
)
async def test_shared_pool_checks_keys_and_releases_resources(
    pilot_registrations, keys, required, error
):
    closed = Mock()
    adapters = {key: FakeTextAnalyzer() for key in keys}

    @asynccontextmanager
    async def shared():
        try:
            yield adapters
        finally:
            closed()

    pool = WorkerPool.dependencies
    catalog = AnalyzerCatalog(pilot_registrations, pool_factories={pool: shared})
    if error:
        with pytest.raises(AnalyzerCatalogError, match=error):
            async with catalog.open_pool(pool, required_keys=required):
                pytest.fail("invalid pool opened")
    else:
        async with catalog.open_pool(pool, required_keys=required) as opened:
            assert opened == adapters
            closed.assert_not_called()
    closed.assert_called_once_with()
