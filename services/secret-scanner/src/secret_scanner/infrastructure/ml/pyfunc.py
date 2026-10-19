import os
from pathlib import Path

import mlflow.pyfunc
import pandas as pd
from mlflow.models.model import ModelInfo
from pydantic import JsonValue, SecretStr

from secret_scanner.application.use_cases.scan import ScanService
from secret_scanner.infrastructure.ml.b0 import build_backend, load_bundle
from secret_scanner.infrastructure.ml.bundles import load
from secret_scanner.presentation.http.dto import parse_process_request


class B0PythonModel(mlflow.pyfunc.PythonModel):
    def load_context(self, context: mlflow.pyfunc.PythonModelContext) -> None:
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
        self,
        context: mlflow.pyfunc.PythonModelContext,
        model_input: pd.DataFrame | dict[str, list[str]],
        params: dict[str, JsonValue] | None = None,
    ) -> list[dict[str, JsonValue]]:
        try:
            values = (
                model_input["request_json"].tolist()
                if isinstance(model_input, pd.DataFrame)
                else model_input["request_json"]
            )
            return [
                self.service.execute(parse_process_request(value.encode())).model_dump(mode="json")
                for value in values
            ]
        except Exception:  # noqa: BLE001
            raise ValueError("invalid_prediction_request") from None


def log_pyfunc(bundle: Path, project: Path) -> ModelInfo:
    import importlib.metadata

    from mlflow.models import ModelSignature
    from mlflow.types import ColSpec, Schema

    from secret_scanner.domain.bundle import BundleManifest

    manifest = BundleManifest.model_validate_json((bundle / "manifest.json").read_bytes())
    requirements = {d.name: d.version for d in manifest.dependencies}
    requirements["pydantic-settings"] = importlib.metadata.version("pydantic-settings")
    return mlflow.pyfunc.log_model(
        name=f"secret-detector-{manifest.variant}".lower(),
        python_model=str(Path(__file__).with_name("pyfunc_model.py")),
        artifacts={"bundle": str(bundle)},
        signature=ModelSignature(inputs=Schema([ColSpec("string", "request_json")])),
        pip_requirements=[f"{n}=={v}" for n, v in requirements.items()],
        code_paths=[str(project / "src/secret_scanner")],
        uv_project_path=project,
    )
