# ruff: noqa: S101, S603, BLE001
import argparse
import asyncio
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

from pydantic import SecretStr

from secret_scanner.domain.models import ScanRequest, SourceFile
from secret_scanner.infrastructure.scanners.http import HttpScannerBackend


async def api_parity(backend: str, port: int, request: ScanRequest, expected: dict) -> None:
    import httpx

    from secret_scanner.bootstrap.settings import Settings
    from secret_scanner.infrastructure.clients.http import HttpSecretScanClient
    from secret_scanner.presentation.http.app import create_app

    app = create_app(
        settings=Settings(
            backend=backend,
            scanner_service_url=f"http://127.0.0.1:{port}",
            mlflow_tracking_uri="unused-invalid",
        )
    )
    async with app.router.lifespan_context(app):
        client = HttpSecretScanClient("http://scanner", transport=httpx.ASGITransport(app=app))
        try:
            result = await client.scan(request)
            assert result.model_dump(mode="json", exclude={"duration_ms"}) == expected
            assert not {"mlflow", "torch", "catboost", "transformers"} & set(sys.modules)
        finally:
            await client.aclose()


parser = argparse.ArgumentParser()
parser.add_argument("--containers", action="store_true")
parser.add_argument("--root", type=Path, default=Path(".local/scanners"))
options = parser.parse_args()
docker_binary = shutil.which("docker") if options.containers else "docker"
if docker_binary is None:
    raise RuntimeError("docker_unavailable")
project_name = "agenticsec-native-smoke-" + secrets.token_hex(4)
root = options.root.resolve()
root.mkdir(parents=True, exist_ok=True)
repo = Path.cwd()
results = []
key = secrets.token_hex(32)
for backend, version, port, python, executable in [
    ("betterleaks", "1.9.0", 8012, Path(sys.executable), root / "betterleaks"),
    (
        "credsweeper",
        "1.19.3",
        8011,
        root / "credsweeper-venv/bin/python",
        root / "credsweeper-venv/bin/python",
    ),
]:
    args = [
        str(python),
        "-m",
        "secret_scanner.presentation.http.scanner_service",
        "--backend",
        backend,
        "--executable",
        str(executable),
        "--catalog",
        str(repo / "scanners" / f"{backend}-catalog.json"),
        "--port",
        str(port),
    ]
    if backend == "betterleaks":
        args += ["--rules", str(repo / "scanners/betterleaks.toml")]
    env = {**os.environ, "SECRET_SCANNER_FINGERPRINT_KEY": key, "PYTHONPATH": str(repo / "src")}
    with open(
        root / (backend + ("-container" if options.containers else "-service") + ".log"), "wb"
    ) as log:
        compose = [
            docker_binary,
            "compose",
            "--project-name",
            project_name,
            "-f",
            "scanners/compose.yml",
            "--profile",
            backend,
        ]
        process = None
        try:
            if options.containers:
                subprocess.run(
                    [*compose, "build", backend], env=env, stdout=log, stderr=log, check=True
                )
                subprocess.run(
                    [*compose, "up", "-d", "--no-build", backend],
                    env=env,
                    stdout=log,
                    stderr=log,
                    check=True,
                )
                image_id = (
                    subprocess.check_output([*compose, "images", "-q", backend], env=env, text=True)
                    .strip()
                    .splitlines()[0]
                )
                architecture = subprocess.check_output(
                    [docker_binary, "image", "inspect", "--format", "{{.Architecture}}", image_id],
                    text=True,
                ).strip()
                assert architecture == "arm64"
            else:
                architecture = "arm64"
                process = subprocess.Popen(args, env=env, stdout=log, stderr=log)
            ready = False
            for _ in range(50):
                if process is not None and process.poll() is not None:
                    break
                try:
                    with urlopen(f"http://127.0.0.1:{port}/readyz", timeout=100) as response:
                        ready = response.status == 200
                    if ready:
                        break
                except HTTPError:
                    raise RuntimeError("native_service_not_ready") from None
                except Exception:
                    time.sleep(0.2)
            if not ready:
                raise RuntimeError("native_service_not_ready")
            text = (
                'github_token="ghp_'
                + "".join("aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5")
                + '"\npassword="SyntheticallyStrongP4ssword!42"\n'
            )
            request = ScanRequest(
                request_id="native-smoke",
                files=(SourceFile(path="fixture.env", content=SecretStr(text)),),
            )
            adapter = HttpScannerBackend(f"http://127.0.0.1:{port}", backend, version)
            try:
                result = adapter.scan(request)
            finally:
                adapter.close()
            asyncio.run(
                api_parity(
                    backend, port, request, result.model_dump(mode="json", exclude={"duration_ms"})
                )
            )
            assert result.status == "completed" and result.findings
            assert all(
                f.secret_type is None and f.score is None and f.native.backend == backend
                for f in result.findings
            )
            assert all(f.validity_status == "not_checked" for f in result.findings)
            assert text not in result.model_dump_json() and "ghp_" not in result.model_dump_json()
            results.append(
                {
                    "backend": backend,
                    "architecture": architecture,
                    "runtime": "linux-arm64-container" if options.containers else "macos-arm64",
                    "version": version,
                    "ready": ready,
                    "status": result.status,
                    "safe_findings": len(result.findings),
                    "native_rules": sorted({f.native.rule_id for f in result.findings}),
                    "mlflow_used": False,
                    "service_endpoint": f"http://127.0.0.1:{port}",
                    "duration_ms": result.duration_ms,
                }
            )
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if options.containers:
                subprocess.run([*compose, "down"], env=env, stdout=log, stderr=log, check=True)
print(json.dumps(results, indent=2))
