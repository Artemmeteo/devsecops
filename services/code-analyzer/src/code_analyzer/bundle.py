from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from code_analyzer.models import relative_path

_Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class BundlePin(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)

    bundle_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    sha256: _Digest
    semgrep_ce_version: str = Field(min_length=1)


class _Rule(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, hide_input_in_errors=True)

    path: Annotated[str, AfterValidator(relative_path)]
    rule_id: str = Field(pattern=r"^\S+$")
    languages: tuple[str, ...] = Field(min_length=1)
    sha256: _Digest


class _Manifest(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, hide_input_in_errors=True)

    bundle_id: str
    version: str
    semgrep_ce_version: str
    rules: tuple[_Rule, ...] = Field(min_length=1)


def _parse_manifest(content: bytes) -> _Manifest:
    try:
        return _Manifest.model_validate_json(content)
    except ValidationError:
        pass
    # ValidationError retains the manifest input even with hide_input_in_errors.
    raise ValueError("invalid_semgrep_bundle")


@dataclass(frozen=True)
class SemgrepRuleBundle:
    ref: BundlePin
    configs: tuple[Path, ...]
    languages: frozenset[str]
    rule_ids: frozenset[str]

    @classmethod
    def load(cls, root: Path, expected: BundlePin, private_dir: Path) -> SemgrepRuleBundle:
        """Verify the pinned bytes and keep a private copy for the adapter's lifetime."""
        root = root.resolve()
        manifest_path = (root / "bundle.json").resolve()
        if not manifest_path.is_relative_to(root) or not manifest_path.is_file():
            raise ValueError("invalid_semgrep_bundle_path")
        manifest = manifest_path.read_bytes()
        if sha256(manifest).hexdigest() != expected.sha256:
            raise ValueError("semgrep_bundle_digest_mismatch")
        data = _parse_manifest(manifest)
        if data.semgrep_ce_version != expected.semgrep_ce_version:
            raise ValueError("semgrep_bundle_engine_mismatch")
        if (data.bundle_id, data.version) != (expected.bundle_id, expected.version):
            raise ValueError("semgrep_bundle_ref_mismatch")
        ids = frozenset(rule.rule_id for rule in data.rules)
        if len(ids) != len(data.rules) or len({rule.path for rule in data.rules}) != len(ids):
            raise ValueError("duplicate_semgrep_rule")
        checks = root / "checks"
        configs: list[Path] = []
        for rule in data.rules:
            relative = Path(rule.path)
            if relative.parts[0] != "checks" or relative.suffix not in {".yaml", ".yml"}:
                raise ValueError("invalid_semgrep_rule_path")
            path = (root / relative).resolve()
            if not path.is_relative_to(checks) or not path.is_file():
                raise ValueError("invalid_semgrep_rule_path")
            content = path.read_bytes()
            if sha256(content).hexdigest() != rule.sha256:
                raise ValueError("semgrep_rule_digest_mismatch")
            config = private_dir / f"rule-{len(configs)}.yaml"
            config.write_bytes(content)
            configs.append(config)
        languages = frozenset(language for rule in data.rules for language in rule.languages)
        return cls(expected, tuple(configs), languages, ids)
