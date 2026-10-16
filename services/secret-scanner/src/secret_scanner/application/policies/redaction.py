"""Full redaction and keyed correlation; no prefix/suffix or unkeyed hashes."""

import hashlib
import hmac

from pydantic import SecretStr, TypeAdapter

from secret_scanner.domain.base import Identifier


class Fingerprinter:
    def __init__(self, key: SecretStr, key_id: str) -> None:
        self._key = key
        self._key_id = TypeAdapter(Identifier).validate_python(key_id)
        if len(key.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("fingerprint_key_too_short")

    def fingerprint(self, value: SecretStr) -> str:
        digest = hmac.new(
            self._key.get_secret_value().encode("utf-8"),
            b"agenticsec-secret-v1\x00" + value.get_secret_value().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return f"hmac-sha256:{self._key_id}:{digest}"
