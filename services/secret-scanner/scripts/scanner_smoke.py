import argparse
import asyncio
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Literal
from urllib.error import HTTPError
from urllib.request import urlopen

from pydantic import SecretStr

from secret_scanner.domain.models import ScanRequest, SourceFile
from secret_scanner.infrastructure.scanners.http import HttpScannerBackend


async def api_parity(
    backend: Literal["betterleaks"], port: int, request: ScanRequest, expected: dict
) -> None:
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
key = secrets.token_hex(32)
backend: Literal["betterleaks"] = "betterleaks"
version, port = "1.9.0", 8012
args = [
    sys.executable,
    "-m",
    "secret_scanner.presentation.http.scanner_service",
    "--backend",
    backend,
    "--executable",
    str(root / "betterleaks"),
    "--catalog",
    str(repo / "scanners/betterleaks-catalog.json"),
    "--rules",
    str(repo / "scanners/betterleaks.toml"),
    "--port",
    str(port),
]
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
            host_architecture = subprocess.check_output(
                [docker_binary, "version", "--format", "{{.Server.Arch}}"], text=True
            ).strip()
            assert architecture == host_architecture
        else:
            architecture = platform.machine()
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
            except OSError:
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
            f.secret_type is None
            and f.score is None
            and f.native is not None
            and f.native.backend == backend
            for f in result.findings
        )
        assert all(f.validity_status == "not_checked" for f in result.findings)
        assert text not in result.model_dump_json() and "ghp_" not in result.model_dump_json()
        summary = {
            "backend": backend,
            "architecture": architecture,
            "runtime": f"linux-{architecture}-container"
            if options.containers
            else f"{platform.system().lower()}-{architecture}",
            "version": version,
            "ready": ready,
            "status": result.status,
            "safe_findings": len(result.findings),
            "native_rules": sorted(
                {f.native.rule_id for f in result.findings if f.native is not None}
            ),
            "mlflow_used": False,
            "service_endpoint": f"http://127.0.0.1:{port}",
            "duration_ms": result.duration_ms,
        }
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
print(json.dumps(summary, indent=2))
