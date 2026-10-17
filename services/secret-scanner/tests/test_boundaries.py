import ast
import asyncio
import importlib
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from secret_scanner.application.errors import ScanUnavailableError
from secret_scanner.application.use_cases.scan import LocalSecretScanClient, ScanService
from secret_scanner.bootstrap.settings import load_settings, resolve_device
from secret_scanner.domain.models import ScanRequest
from secret_scanner.presentation.http.app import create_app
from secret_scanner.presentation.http.dto import ProcessRequestDTO


def test_architecture_and_optional_import_boundaries():
    root = Path(__file__).parents[1] / "src/secret_scanner"
    forbidden = {"fastapi", "mlflow", "catboost", "transformers", "torch", "credsweeper"}
    for layer in ("domain", "application"):
        for file in (root / layer).rglob("*.py"):
            for node in ast.walk(ast.parse(file.read_text())):
                modules = (
                    [node.module or ""]
                    if isinstance(node, ast.ImportFrom)
                    else [n.name for n in node.names]
                    if isinstance(node, ast.Import)
                    else []
                )
                for module in modules:
                    assert module.split(".")[0] not in forbidden
                    assert not module.startswith(
                        (
                            "secret_scanner.infrastructure",
                            "secret_scanner.presentation",
                            "secret_scanner.bootstrap",
                        )
                    )
    code = (
        "import sys; import secret_scanner.application.use_cases.scan; "
        "import secret_scanner.bootstrap.settings; assert not set(sys.modules) & "
        "{'torch','mlflow','fastapi','catboost','transformers','credsweeper'}"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603


def test_health_never_claims_inference_ready_and_validation_never_echoes():
    app = create_app()

    @app.post("/test-only")
    async def test_route(body: ProcessRequestDTO):
        return {"request_id": body.request_id}

    # Without lifespan, liveness remains available but no inference is ready.
    client = TestClient(app, raise_server_exceptions=False)
    assert client.get("/healthz").json() == {"status": "alive"}
    assert client.get("/readyz").status_code == 503
    response = client.post("/test-only", json={"files": "sensitive-sentinel"})
    assert response.status_code == 422
    assert response.json() == {"code": "invalid_request", "message": "Request rejected"}
    with pytest.raises(RuntimeError, match="selected_backend_startup_failed"):
        with TestClient(app):
            pass


async def test_blocking_backend_is_offloaded_and_failure_is_not_empty_result():
    entered = threading.Event()
    release = threading.Event()
    main_thread = threading.get_ident()

    class Backend:
        def scan(self, request):
            assert threading.get_ident() != main_thread
            entered.set()
            release.wait(3)
            raise ValueError("sensitive-sentinel")

    request = ScanRequest.model_validate(
        {"request_id": "r1", "files": [{"path": "a", "content": "sensitive-sentinel"}]}
    )
    client = LocalSecretScanClient(ScanService(Backend()))
    task = asyncio.create_task(client.scan(request))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered.is_set()
    finally:
        release.set()
    with pytest.raises(ScanUnavailableError, match=r"^scan_unavailable$"):
        await task


def test_device_selection_checks_availability_and_container_limit(monkeypatch):
    settings = importlib.import_module("secret_scanner.bootstrap.settings")
    torch = SimpleNamespace(
        cuda=SimpleNamespace(is_available=lambda: False),
        backends=SimpleNamespace(
            mps=SimpleNamespace(is_built=lambda: True, is_available=lambda: True)
        ),
    )
    monkeypatch.setattr(settings.importlib, "import_module", lambda _: torch)
    monkeypatch.setattr(settings.platform, "system", lambda: "Darwin")
    assert resolve_device("auto") == "mps"
    assert resolve_device("auto", in_container=True) == "cpu"
    with pytest.raises(ValueError, match="requested_device_unavailable"):
        resolve_device("mps", in_container=True)
    with pytest.raises(ValueError):
        resolve_device("cuda")
    torch.cuda.is_available = lambda: True
    assert resolve_device("auto") == "cuda"
    assert resolve_device("cpu") == "cpu"


def test_settings_safe_failure(monkeypatch):
    monkeypatch.setenv("SECRET_SCANNER_BACKEND", "sensitive-sentinel")
    with pytest.raises(ValueError, match=r"^invalid_scanner_settings$"):
        load_settings()
