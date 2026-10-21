import math
import re
from collections import Counter

from secret_scanner.domain.models import Candidate

FEATURE_VERSION = "features-2.2"
FEATURE_ORDER = (
    "length",
    "entropy",
    "unique_fraction",
    "lower",
    "upper",
    "digit",
    "punct",
    "space",
    "max_repeat",
    "multiline",
    "base64_shape",
    "hex_shape",
    "uuid_shape",
    "reference_shape",
    "private_marker",
    "url_shape",
    "variable_length",
    "name_password",
    "name_token",
    "name_secret",
    "name_key",
    "context_length",
    "context_comment",
    "type_config",
    "type_code",
    "rule_assignment",
    "rule_token",
    "rule_pem",
    "rule_public",
    "rule_public_entropy",
)


def entropy(value: str) -> float:
    return (
        -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())
        if value
        else 0.0
    )


class HandcraftedFeatures:
    feature_order = FEATURE_ORDER

    def extract(self, candidates: tuple[Candidate, ...]) -> tuple[tuple[float, ...], ...]:
        result = []
        for candidate in candidates:
            value = candidate.raw_value.get_secret_value()
            name = candidate.variable_name.get_secret_value().lower()
            context = candidate.context.get_secret_value()
            length = len(value)
            counts = Counter(value)
            row = (
                length,
                entropy(value),
                len(counts) / length,
                sum(c.islower() for c in value) / length,
                sum(c.isupper() for c in value) / length,
                sum(c.isdigit() for c in value) / length,
                sum(not c.isalnum() and not c.isspace() for c in value) / length,
                sum(c.isspace() for c in value) / length,
                max(counts.values()) / length,
                "\n" in value,
                bool(re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", value)),
                bool(re.fullmatch(r"[a-fA-F0-9]{16,}", value)),
                bool(re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", value)),
                any(x in value for x in ("${", "{{", "getenv(", "process.env")),
                "PRIVATE KEY" in value,
                "://" in value,
                len(name),
                "pass" in name or "pwd" in name,
                "token" in name,
                "secret" in name,
                "key" in name,
                len(context),
                context.lstrip().startswith(("#", "//", "/*")),
                candidate.file_type
                in {"env", "json", "yaml", "yml", "toml", "ini", "conf", "config"},
                candidate.file_type in {"py", "js", "ts", "java", "go", "rb", "php", "c", "cpp"},
                "sensitive-assignment" in candidate.rules,
                "token-format" in candidate.rules,
                "pem-private-key" in candidate.rules,
                any(rule.startswith("public.") for rule in candidate.rules),
                "public-entropy" in candidate.rules,
            )
            result.append(tuple(float(x) for x in row))
        return tuple(result)
