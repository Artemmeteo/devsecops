# ruff: noqa: ANN401

import os
from pathlib import Path
from typing import Any

import mlflow.pyfunc
from pydantic import SecretStr

from secret_scanner.application.use_cases.scan import ScanService
from secret_scanner.infrastructure.ml.b0 import build_backend, load_bundle
from secret_scanner.infrastructure.ml.bundles import load
from secret_scanner.presentation.http.dto import parse_process_request


class B0PythonModel(mlflow.pyfunc.PythonModel):  # type: ignore[name-defined,misc]
    def load_context(self, context: Any) -> None:
        directory = Path(context.artifacts["bundle"])
        import json

        metadata = json.loads((directory / "manifest.json").read_text())
        scorer, self.manifest = (
            load(directory) if metadata.get("variant") else load_bundle(directory)
        )
        key = os.environ.get("SECRET_SCANNER_FINGERPRINT_KEY", "")
        if len(key.encode()) < 32:
            raise ValueError("fingerprint_key_required")
        self.service = ScanService(build_backend(scorer, SecretStr(key)))

    def predict(
        self, context: Any, model_input: Any, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        try:
            values = (
                model_input["request_json"].tolist()
                if hasattr(model_input, "columns")
                else model_input["request_json"]
            )
            return [
                self.service.execute(parse_process_request(value.encode())).model_dump(mode="json")
                for value in values
            ]
        except Exception:  # noqa: BLE001 - scrub Pydantic input, ctx, locations, third-party errors
            raise ValueError("invalid_prediction_request") from None


def save_pyfunc(bundle: Path, output: Path, project: Path) -> None:
    import importlib.metadata

    import mlflow
    from mlflow.models import ModelSignature
    from mlflow.types import ColSpec, Schema

    from secret_scanner.domain.bundle import BundleManifest

    manifest = BundleManifest.model_validate_json((bundle / "manifest.json").read_bytes())
    requirements = {d.name: d.version for d in manifest.dependencies}
    requirements["pydantic-settings"] = importlib.metadata.version("pydantic-settings")
    mlflow.pyfunc.save_model(
        path=str(output),
        python_model=B0PythonModel(),
        artifacts={"bundle": str(bundle)},
        signature=ModelSignature(inputs=Schema([ColSpec("string", "request_json")])),
        pip_requirements=[f"{n}=={v}" for n, v in requirements.items()],
        code_paths=[str(project / "src/secret_scanner")],
        uv_project_path=project,
    )
