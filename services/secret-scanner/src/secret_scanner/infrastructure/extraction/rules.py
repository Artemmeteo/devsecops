from secret_scanner.domain.models import Candidate, SecretType

BYPASS_ALLOWLIST = ("pem-private-key-der",)


class StructuralBypass:
    def match(self, candidate: Candidate) -> tuple[str, SecretType] | None:
        if "pem-private-key" not in candidate.rules:
            return None
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.serialization import load_pem_private_key

        except ImportError:
            return None
        try:
            load_pem_private_key(candidate.raw_value.get_secret_value().encode(), password=None)
        except ValueError, TypeError, UnsupportedAlgorithm:
            return None
        return ("pem-private-key-der", SecretType.credential)
