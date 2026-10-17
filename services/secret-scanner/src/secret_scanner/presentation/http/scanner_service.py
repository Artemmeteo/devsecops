import argparse
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from secret_scanner.infrastructure.scanners.service import ScannerProcess, ServiceConfig


def create_scanner_app(scanner: ScannerProcess) -> FastAPI:
    from secret_scanner.bootstrap.runtime import Runtime
    from secret_scanner.bootstrap.settings import Settings
    from secret_scanner.presentation.http.app import create_app

    def initialize(settings: Settings) -> Runtime:
        if not scanner.ready():
            raise RuntimeError("native_scanner_startup_failed")
        return Runtime(scanner, scanner.identity)

    app = create_app(
        settings=Settings(backend=scanner.config.backend, request_timeout=125),
        runtime_factory=initialize,
        process_path="/scan",
    )
    app.router.routes = [
        route for route in app.router.routes if getattr(route, "path", None) != "/readyz"
    ]

    @app.get("/readyz")
    async def ready() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ready" if app.state.ready else "not_ready",
                "backend": scanner.identity.model_dump(mode="json"),
            },
            status_code=200 if app.state.ready else 503,
        )

    return app


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=["credsweeper", "betterleaks"], required=True)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--rules", type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8011)
    args = parser.parse_args()
    os.umask(0o077)
    scanner = ScannerProcess(
        ServiceConfig(
            backend=args.backend,
            executable=args.executable.absolute(),
            rules_catalog=args.catalog.resolve(),
            rules_file=args.rules.resolve() if args.rules else None,
            version="1.19.3" if args.backend == "credsweeper" else "1.9.0",
        ),
        SecretStr(os.environ.get("SECRET_SCANNER_FINGERPRINT_KEY", "")),
    )
    uvicorn.run(
        create_scanner_app(scanner),
        host=args.host,
        port=args.port,
        access_log=False,
        log_config=None,
    )


if __name__ == "__main__":
    main()
