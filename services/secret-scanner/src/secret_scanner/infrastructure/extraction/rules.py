"""Tiny versioned bypass allowlist. Structural validation only; never network I/O."""

from secret_scanner.domain.models import Candidate, SecretType

BYPASS_ALLOWLIST = ("pem-private-key-der",)


class StructuralBypass:
    def match(self, candidate: Candidate) -> tuple[str, SecretType] | None:
        if "pem-private-key" not in candidate.rules:
            return None
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key

            load_pem_private_key(candidate.raw_value.get_secret_value().encode(), password=None)
        except (ValueError, TypeError, ImportError):
            return None
        return ("pem-private-key-der", SecretType.private_key)
