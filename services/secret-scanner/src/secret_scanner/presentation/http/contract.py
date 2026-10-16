"""Export the future HTTP contract without installing a /process route."""

import json
from typing import Any

from pydantic.json_schema import models_json_schema

from secret_scanner.presentation.http.dto import ErrorDTO, ProcessRequestDTO, ProcessResponseDTO


def openapi_contract() -> dict[str, Any]:
    _, schemas = models_json_schema(
        [
            (ProcessRequestDTO, "validation"),
            (ProcessResponseDTO, "serialization"),
            (ErrorDTO, "serialization"),
        ],
        ref_template="#/components/schemas/{model}",
    )

    def response(description: str, model: str) -> dict[str, Any]:
        return {
            "description": description,
            "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{model}"}}},
        }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Secret Scanner future HTTP contract",
            "version": "0.1.0",
            "description": "Contract only; POST /process is not implemented in stage 1.",
        },
        "paths": {
            "/process": {
                "post": {
                    "operationId": "process",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ProcessRequestDTO"}
                            }
                        },
                    },
                    "responses": {
                        "200": response(
                            "Completed or partial; always inspect status and coverage",
                            "ProcessResponseDTO",
                        ),
                        "503": {
                            "description": "Failed scan or unavailable backend",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "oneOf": [
                                            {"$ref": "#/components/schemas/ProcessResponseDTO"},
                                            {"$ref": "#/components/schemas/ErrorDTO"},
                                        ]
                                    }
                                }
                            },
                        },
                        "413": response("Request exceeds limits", "ErrorDTO"),
                        "422": response(
                            "Invalid input; no values or validation internals returned", "ErrorDTO"
                        ),
                        "500": response("Unexpected error; no exception text returned", "ErrorDTO"),
                    },
                }
            }
        },
        "components": {"schemas": schemas["$defs"]},
    }


if __name__ == "__main__":
    print(json.dumps(openapi_contract(), indent=2, ensure_ascii=False))
