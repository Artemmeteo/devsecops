# ruff: noqa: ANN401
"""Optional MLflow pyfunc adapter. load_context initializes every heavy component once."""

import os
from pathlib import Path
from typing import Any

import mlflow.pyfunc
from pydantic import SecretStr

from secret_scanner.application.use_cases.scan import ScanService
from secret_scanner.infrastructure.ml.b0 import build_backend, load_bundle
from secret_scanner.presentation.http.dto import parse_process_request


class B0PythonModel(mlflow.pyfunc.PythonModel):  # type: ignore[name-defined,misc]
    def load_context(self, context: Any) -> None:
        scorer, self.manifest = load_bundle(Path(context.artifacts["bundle"]))
        key = os.environ.get("SECRET_SCANNER_FINGERPRINT_KEY", "")
        if len(key.encode()) < 32:
            raise ValueError("fingerprint_key_required")
        self.service = ScanService(build_backend(scorer, SecretStr(key)))

    def predict(
        self, context: Any, model_input: Any, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        # Explicit JSON request column; no autolog/input example or network credentials checks.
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
