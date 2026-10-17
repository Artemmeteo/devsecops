import re

from secret_scanner.domain.dataset import LabelDecision
from secret_scanner.domain.models import SecretType

LABEL_VERSION = "labels-3.1"
LABEL_POLICY = {
    "version": LABEL_VERSION,
    "classes": {"non_secret": 0, "credential": 1},
    "schema": "binary-credential-v1",
    "precedence": [
        "F/False is negative regardless of rule",
        "X is uncertain, excluded",
        "public identifiers/username/public key conflict requires review",
        "private key structure",
        "password and token rule evidence",
        "overlapping incompatible types require review",
        "all retained T positives are credential; category is audit evidence only",
    ],
    "multiclass_training": False,
    "reason": "source categories are rule matches; type suggestions need independent adjudication",
}


def map_label(source: str, original: str, category: str, crypto: str = "") -> LabelDecision:
    if original.lower() in {"f", "false", "0"}:
        return LabelDecision(
            binary=False,
            label=SecretType.non_secret,
            category="non_secret",
            quality="binary_reviewed",
        )
    if original.lower() not in {"t", "true", "1"}:
        return LabelDecision(
            binary=None,
            label=None,
            category="unknown",
            quality="needs_review",
            reasons=("source_unknown",),
        )
    lower = category.lower()
    if crypto.lower() == "public" or re.search(
        r"public key|username|client id|access key id|app id|bucket|domain|nonce|salt|uuid", lower
    ):
        return LabelDecision(
            binary=None,
            label=None,
            category="unknown",
            quality="needs_review",
            reasons=("positive_public_identifier_policy_conflict",),
        )
    kinds = set()
    if "private key" in lower or crypto.lower() == "private":
        kinds.add("private_key")
    if "password" in lower or "url credentials" in lower:
        kinds.add("password")
    if "token" in lower or "api key" in lower or "api secret" in lower:
        kinds.add("api_token")
    if len(kinds) > 1:
        return LabelDecision(
            binary=True,
            label=SecretType.credential,
            category="unknown",
            quality="needs_review",
            reasons=("overlapping_type_rules",),
        )
    suggestion = next(iter(kinds)) if kinds else "unknown"

    return LabelDecision(
        binary=True,
        label=SecretType.credential,
        category=suggestion,
        quality="binary_reviewed",
        reasons=("type_rule_only" if kinds else "unknown_positive_type",),
    )
