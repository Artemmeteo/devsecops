import hashlib
import re
from pathlib import Path
from typing import Literal

from pydantic import Field

from secret_scanner.domain.base import Identifier, Sha256, ValueModel


class PublicRule(ValueModel):
    id: Identifier
    regex: str = Field(min_length=1)
    secret_group: int = Field(ge=0)
    keywords: tuple[str, ...] = Field(min_length=1)
    entropy_threshold: float = Field(ge=0)
    adaptation: str


class PublicRuleSet(ValueModel):
    schema_version: Literal["betterleaks-subset-1"]
    upstream: str
    revision: str = Field(pattern=r"^[a-f0-9]{40}$")
    source_path: str
    source_sha256: Sha256
    license: Literal["MIT"]
    policy: str
    rules: tuple[PublicRule, ...] = Field(min_length=1)


PUBLIC_RULES_PATH = Path(__file__).with_name("public_rules.json")
PUBLIC_RULES_LICENSE_PATH = Path(__file__).with_name("Betterleaks-LICENSE")
PUBLIC_RULES_BYTES = PUBLIC_RULES_PATH.read_bytes()
PUBLIC_RULES_SHA256 = hashlib.sha256(PUBLIC_RULES_BYTES).hexdigest()
PUBLIC_RULE_SET = PublicRuleSet.model_validate_json(PUBLIC_RULES_BYTES)
PUBLIC_RULES = tuple((rule, re.compile(rule.regex, re.ASCII)) for rule in PUBLIC_RULE_SET.rules)
