import re

from starlette.datastructures import Headers

_KEY_PATTERN = r"^[!-~]{1,128}$"
IDEMPOTENCY_KEY_PARAMETER = {
    "in": "header",
    "name": "Idempotency-Key",
    "required": True,
    "schema": {"type": "string", "pattern": _KEY_PATTERN, "maxLength": 128},
}


def read_idempotency_key(headers: Headers) -> str | None:
    keys = headers.getlist("idempotency-key")
    if len(keys) != 1 or not re.fullmatch(_KEY_PATTERN, keys[0]):
        return None
    return keys[0]
