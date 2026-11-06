import asyncio
import subprocess
import sys
import threading
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from secret_scanner.application.errors import (
    ScanContractError,
    ScanOverloadedError,
    ScanTimeoutError,
    ScanUnavailableError,
)
from secret_scanner.application.use_cases.scan import LocalSecretScanClient, ScanService
from secret_scanner.bootstrap.runtime import Runtime, load_runtime
from secret_scanner.bootstrap.settings import Settings
from secret_scanner.domain.models import (
    BackendIdentity,
    FileCoverage,
    ScanCoverage,
    ScanRequest,
    ScanResult,
)
from secret_scanner.infrastructure.clients.http import HttpSecretScanClient
from secret_scanner.presentation.http.app import create_app

PAYLOAD = {"request_id": "test", "files": [{"path": "a.env", "content": "SENTINEL-private-input"}]}
IDENTITY = BackendIdentity(name="custom", version="test", rules_version="test")


class Backend:
    calls = 0

    def scan(self, request):
        self.calls += 1
        return ScanResult(
            request_id=request.request_id,
            status="completed",
            duration_ms=0,
            backend=IDENTITY,
            coverage=ScanCoverage(
                files=tuple(FileCoverage(path=f.path, status="scanned") for f in request.files)
            ),
        )


def app_for(backend=None, **settings):
    return create_app(
        settings=Settings(**settings),
        runtime_factory=lambda _: Runtime(backend or Backend(), IDENTITY),
    )


def test_loaded_once_repeated_requests_and_cleanup():
    loads, closes = [], []
    backend = Backend()

    def factory(settings):
        loads.append(1)
        return Runtime(backend, IDENTITY, "B0", lambda: closes.append(1))

    app = create_app(settings=Settings(), runtime_factory=factory)
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        assert client.get("/model-info").json()["variant"] == "B0"
        for _ in range(2):
            assert client.post("/process", json=PAYLOAD).json()["status"] == "completed"
    assert not app.state.ready
    assert loads == closes == [1]
    assert backend.calls == 2


async def test_local_http_parity_and_partial():
    class PartialBackend(Backend):
        def scan(self, request):
            result = super().scan(request)
            return result.model_copy(
                update={
                    "status": "partial",
                    "warnings": ("incomplete_scan",),
                    "coverage": ScanCoverage(
                        files=(
                            FileCoverage(path="a.env", status="scanned"),
                            FileCoverage(path="b", status="failed", reason="timeout"),
                        )
                    ),
                }
            )

    backend = PartialBackend()
    request = ScanRequest.model_validate(
        {**PAYLOAD, "files": [*PAYLOAD["files"], {"path": "b", "content": "x"}]}
    )
    local = LocalSecretScanClient(ScanService(backend))
    app = app_for(backend)
    async with app.router.lifespan_context(app):
        client = HttpSecretScanClient("http://test", transport=httpx.ASGITransport(app=app))
        assert await local.scan(request) == await client.scan(request)
        assert (await client.scan(request)).status == "partial"
        await client.aclose()
    await local.aclose()


async def test_timeout_and_cancellation_keep_worker_busy_and_shutdown_waits():
    entered, release = threading.Event(), threading.Event()

    class Blocking(Backend):
        def scan(self, request):
            entered.set()
            release.wait(3)
            return super().scan(request)

    client = LocalSecretScanClient(ScanService(Blocking()), timeout=0.03)
    request = ScanRequest.model_validate(PAYLOAD)
    with pytest.raises(ScanTimeoutError):
        await client.scan(request)
    assert entered.is_set()
    with pytest.raises(ScanOverloadedError):
        await client.scan(request)
    closing = asyncio.create_task(client.aclose())
    await asyncio.sleep(0.02)
    assert not closing.done()
    release.set()
    await closing
    with pytest.raises(ScanUnavailableError):
        await client.scan(request)

    entered.clear()
    release.clear()
    client = LocalSecretScanClient(ScanService(Blocking()), timeout=2)
    task = asyncio.create_task(client.scan(request))
    await asyncio.to_thread(entered.wait, 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    with pytest.raises(ScanOverloadedError):
        await client.scan(request)
    release.set()
    await client.aclose()


def test_http_timeout_overload_and_liveness():
    release = threading.Event()

    class Blocking(Backend):
        def scan(self, request):
            release.wait(2)
            return super().scan(request)

    with TestClient(app_for(Blocking(), request_timeout=0.02)) as client:
        try:
            assert client.post("/process", json=PAYLOAD).status_code == 504
            assert client.post("/process", json=PAYLOAD).status_code == 429
            assert client.get("/healthz").status_code == 200
        finally:
            release.set()


def test_safe_errors_and_body_limits(monkeypatch, caplog):
    from secret_scanner.presentation.http import limits

    monkeypatch.setattr(limits, "MAX_BODY_BYTES", 1000)
    with TestClient(app_for()) as client:
        for payload in [
            {"SENTINEL-private-input": {}},
            {**PAYLOAD, "files": [{"path": "../SENTINEL-private-input", "content": "x"}]},
        ]:
            result = client.post("/process", json=payload)
            assert result.status_code == 422 and "SENTINEL" not in result.text
        assert (
            client.post(
                "/process", content=b"x" * 1001, headers={"content-type": "application/json"}
            ).status_code
            == 413
        )
        assert (
            client.post(
                "/process",
                content=b"x",
                headers={"content-type": "application/json", "content-length": "1001"},
            ).status_code
            == 413
        )
    assert "SENTINEL" not in caplog.text


async def test_chunked_limit_stops_reading_before_json(monkeypatch):
    import secret_scanner.presentation.http.limits as limits
    from secret_scanner.presentation.http.limits import RequestLimits

    monkeypatch.setattr(limits, "MAX_BODY_BYTES", 4)
    called, sent = [], []

    async def downstream(*args):
        called.append(1)

    async def receive():
        return {"type": "http.request", "body": b"XXXXX", "more_body": True}

    async def send(message):
        sent.append(message)

    await RequestLimits(downstream)(
        {
            "type": "http",
            "path": "/process",
            "method": "POST",
            "headers": [(b"content-type", b"application/json")],
        },
        receive,
        send,
    )
    assert not called and sent[0]["status"] == 413


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (429, {"code": "scan_overloaded", "message": "Scan overloaded"}, ScanOverloadedError),
        (504, {"code": "scan_timeout", "message": "Scan timed out"}, ScanTimeoutError),
        (503, {"code": "scan_unavailable", "message": "Scan unavailable"}, ScanUnavailableError),
        (200, {"secret": "SENTINEL-private-input"}, ScanContractError),
        (503, {"code": "wrong", "message": "SENTINEL-private-input"}, ScanContractError),
    ],
)
async def test_client_errors_and_no_retry(status, body, error):
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(status, json=body)

    client = HttpSecretScanClient("http://test", transport=httpx.MockTransport(handle))
    with pytest.raises(error) as caught:
        await client.scan(ScanRequest.model_validate(PAYLOAD))
    assert "SENTINEL" not in str(caught.value) and len(calls) == 1
    await client.aclose()


def test_external_settings_ignore_unused_mlflow():
    Settings(backend="betterleaks", mlflow_tracking_uri="invalid-unselected", fingerprint_key=None)


def test_client_imports_do_not_load_ml():
    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import secret_scanner.infrastructure.clients.http; "
                "assert not set(sys.modules) & "
                '{"mlflow","torch","catboost","transformers","fastapi"}'
            ),
        ],
        check=True,
    )


def test_startup_pins_alias_before_download_and_warmup(monkeypatch, tmp_path, manifest):
    import secret_scanner.infrastructure.ml.b0 as b0
    import secret_scanner.infrastructure.ml.bundles as bundles
    import secret_scanner.infrastructure.registry.mlflow as registry
    from secret_scanner.domain.models import ModelIdentity

    calls = []
    identity = ModelIdentity(name="family", version="7", run_id="b" * 32, bundle_sha256="c" * 64)
    pinned = SimpleNamespace(identity=identity)

    class Registry:
        def __init__(self, uri):
            pass

        def resolve(self, name, **kwargs):
            calls.append(kwargs)
            return pinned

    class Loader:
        def __init__(self, uri):
            pass

        def download(self, model, directory):
            assert model is pinned
            calls.append("download")
            return SimpleNamespace(
                identity=identity,
                directory=tmp_path,
                manifest=manifest.model_copy(update={"variant": "B0"}),
            )

    monkeypatch.setattr(registry, "MlflowModelRegistry", Registry)
    monkeypatch.setattr(registry, "MlflowModelLoader", Loader)
    monkeypatch.setattr(
        bundles,
        "load",
        lambda *a, **kw: (SimpleNamespace(), manifest.model_copy(update={"variant": "B0"})),
    )
    backend = Backend()
    monkeypatch.setattr(b0, "build_backend", lambda *a, **kw: backend)
    runtime = load_runtime(Settings(fingerprint_key=SecretStr("x" * 32)))
    assert calls == [{"alias": "champion"}, "download"] and backend.calls == 1
    assert runtime.identity.model.version == "7"
    runtime.close()


def test_candidate_budgets_preserve_partial_coverage():
    from test_extraction_training import RecordingScorer, pipeline

    from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor

    backend = pipeline(RecordingScorer())
    backend.extractor = TextCandidateExtractor(max_candidates=2)
    backend.max_candidates = 2
    request = ScanRequest.model_validate(
        {
            "request_id": "limits",
            "files": [
                {"path": "a.env", "content": 'password="abc"'},
                {"path": "b.env", "content": 'a="one"\nb="two"\nc="three"'},
                {"path": "c.env", "content": 'password="xyz"'},
                {"path": "d.env", "content": 'password="ijk"'},
            ],
        }
    )
    result = backend.scan(request)
    assert result.status == "partial"
    assert [(f.status, f.reason) for f in result.coverage.files] == [
        ("scanned", None),
        ("skipped", "resource_limit"),
        ("scanned", None),
        ("skipped", "resource_limit"),
    ]
    assert {f.path for f in result.findings} == {"a.env", "c.env"}


async def test_body_timeout_and_http_admission():
    from secret_scanner.presentation.http.limits import RequestLimits

    entered = asyncio.Event()
    release = asyncio.Event()
    messages = []

    async def downstream(*args):
        raise AssertionError("JSON parsing must not start")

    async def slow_receive():
        entered.set()
        await release.wait()
        return {"type": "http.request", "body": b"{}"}

    async def send(message):
        messages.append(message)

    middleware = RequestLimits(downstream, body_timeout=0.03, capacity=1)
    scope = {
        "type": "http",
        "path": "/process",
        "method": "POST",
        "headers": [(b"content-type", b"application/json")],
    }
    first = asyncio.create_task(middleware(scope, slow_receive, send))
    await entered.wait()
    await middleware(scope, slow_receive, send)
    await first
    assert [m["status"] for m in messages if m["type"] == "http.response.start"] == [429, 408]
    assert middleware.active == 0
