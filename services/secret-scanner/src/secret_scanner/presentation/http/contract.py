import json

from pydantic import JsonValue


def openapi_contract() -> dict[str, JsonValue]:
    from secret_scanner.bootstrap.settings import Settings
    from secret_scanner.presentation.http.app import create_app

    return create_app(settings=Settings()).openapi()


if __name__ == "__main__":
    print(json.dumps(openapi_contract(), indent=2, ensure_ascii=False))
