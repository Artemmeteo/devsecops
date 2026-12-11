import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal, TypedDict

import pytest

from code_analyzer.bundle import BundlePin, SemgrepRuleBundle
from code_analyzer.models import SemgrepRuleText
from code_analyzer.runtime_files import open_default_bundle_root

_BUNDLE_ID = "agenticsec-code"
_BUNDLE_VERSION = "0.1.0"
_CE_VERSION = "1.187.0"
_RULE_BYTES = (b"rules: [] # first\r\n", b"rules: [] # second\n")


class _Rule(TypedDict):
    path: str
    rule_id: str
    languages: list[str]
    sha256: str


class _Manifest(TypedDict):
    bundle_id: str
    version: str
    semgrep_ce_version: str
    rules: list[_Rule]


@dataclass(frozen=True)
class _BundleFiles:
    root: Path
    private_dir: Path
    manifest: _Manifest

    def write_first_rule(self, content: bytes) -> None:
        entry = self.manifest["rules"][0]
        (self.root / entry["path"]).write_bytes(content)
        entry["sha256"] = sha256(content).hexdigest()

    def write_manifest(self) -> BundlePin:
        content = json.dumps(self.manifest).encode()
        (self.root / "bundle.json").write_bytes(content)
        return BundlePin(
            bundle_id=_BUNDLE_ID,
            version=_BUNDLE_VERSION,
            sha256=sha256(content).hexdigest(),
            semgrep_ce_version=_CE_VERSION,
        )


@pytest.fixture
def bundle_files(tmp_path: Path) -> _BundleFiles:
    root = tmp_path / "bundle"
    private_dir = tmp_path / "private"
    private_dir.mkdir()
    (root / "checks" / "nested").mkdir(parents=True)
    rules: list[_Rule] = []
    for path, rule_id, languages, content in (
        ("checks/z.yml", "first", ["go", "python"], _RULE_BYTES[0]),
        ("checks/nested/a.yaml", "second", ["python"], _RULE_BYTES[1]),
    ):
        (root / path).write_bytes(content)
        rules.append(
            _Rule(
                path=path, rule_id=rule_id, languages=languages, sha256=sha256(content).hexdigest()
            )
        )
    return _BundleFiles(
        root,
        private_dir,
        _Manifest(
            bundle_id=_BUNDLE_ID,
            version=_BUNDLE_VERSION,
            semgrep_ce_version=_CE_VERSION,
            rules=rules,
        ),
    )


def test_load_copies_exact_pinned_bytes_in_manifest_order(bundle_files: _BundleFiles) -> None:
    pin = bundle_files.write_manifest()
    (bundle_files.root / "checks" / "unlisted.yaml").write_bytes(b"rules: []\n")

    bundle = SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)

    assert bundle.ref == pin
    assert bundle.configs == (
        bundle_files.private_dir / "rule-0.yaml",
        bundle_files.private_dir / "rule-1.yaml",
    )
    assert set(bundle_files.private_dir.iterdir()) == set(bundle.configs)
    assert tuple(config.read_bytes() for config in bundle.configs) == _RULE_BYTES
    assert bundle.languages == frozenset({"go", "python"})
    assert bundle.rule_ids == frozenset({"first", "second"})
    assert not bundle.rule_texts


def test_loads_description_from_pinned_rules_with_or_without_a_title(tmp_path: Path) -> None:
    with open_default_bundle_root() as root:
        manifest = (root / "bundle.json").read_bytes()
        pin = BundlePin(
            bundle_id=_BUNDLE_ID,
            version=_BUNDLE_VERSION,
            sha256=sha256(manifest).hexdigest(),
            semgrep_ce_version=_CE_VERSION,
        )
        bundle = SemgrepRuleBundle.load(root, pin, tmp_path)

    tls = bundle.rule_texts["go_crypto_rule-tlsversion"]
    assert (
        tls.title == "Selection of less-secure algorithm during negotiation ('algorithm downgrade')"
    )
    assert tls.description is not None
    assert tls.description.startswith("TLS versions 1.1 and 1.0 were deprecated")
    assert tls.description.endswith("decrypted if the TLS certificate was compromised.")
    assert "Example" not in tls.description
    assert bundle.rule_texts["gcm-static-iv"] == SemgrepRuleText(
        description="GCM IV and key are both same source $KEY_BYTES"
    )


@pytest.mark.parametrize(
    ("title", "message", "expected"),
    [
        (
            "  Rule title\r\nsecond line  ",
            " \r\n\r\nFirst\r\nline\r\n \r\nLater",
            SemgrepRuleText("Rule title\nsecond line", "First\nline"),
        ),
        ("é" * 160, "é" * 1200, SemgrepRuleText("é" * 160, "é" * 1200)),
        ({"text": "invalid"}, "First paragraph", SemgrepRuleText(description="First paragraph")),
        ("title", 42, SemgrepRuleText(title="title")),
        ("x" * 161, "First paragraph", SemgrepRuleText(description="First paragraph")),
        ("title", "x" * 1201 + "\n\nLater", SemgrepRuleText(title="title")),
        ("title\t", "Description\x00", None),
        ("  ", "\n\n  ", None),
    ],
)
def test_rule_text_is_normalized_independently_for_exact_id(
    bundle_files: _BundleFiles, title: object, message: object, expected: SemgrepRuleText | None
) -> None:
    bundle_files.write_first_rule(
        json.dumps(
            {
                "rules": [
                    {"id": "prefix.first", "message": "Wrong rule"},
                    {"id": "first", "message": message, "metadata": {"shortDescription": title}},
                ]
            }
        ).encode()
    )
    pin = bundle_files.write_manifest()
    bundle = SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)

    assert bundle.rule_texts == ({"first": expected} if expected is not None else {})


@pytest.mark.parametrize(
    "content",
    [
        b"rules: [{id: another, message: Other rule}]",
        b"rules: !custom [{id: first, message: Tagged}]",
    ],
)
def test_does_not_attach_text_from_unmatched_or_unreadable_yaml(
    bundle_files: _BundleFiles, content: bytes
) -> None:
    bundle_files.write_first_rule(content)
    pin = bundle_files.write_manifest()
    bundle = SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)

    assert not bundle.rule_texts
    assert bundle.configs[0].read_bytes() == content


def test_rejects_manifest_digest_mismatch_even_when_json_is_unchanged(
    bundle_files: _BundleFiles,
) -> None:
    pin = bundle_files.write_manifest()
    with (bundle_files.root / "bundle.json").open("ab") as manifest:
        manifest.write(b"\n")

    with pytest.raises(ValueError, match=r"^semgrep_bundle_digest_mismatch$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)


def test_rejects_yaml_digest_mismatch(bundle_files: _BundleFiles) -> None:
    pin = bundle_files.write_manifest()
    (bundle_files.root / "checks/z.yml").write_bytes(
        b"rules: [{id: first, message: Unverified description}]\n"
    )

    with pytest.raises(ValueError, match=r"^semgrep_rule_digest_mismatch$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)
    assert list(bundle_files.private_dir.iterdir()) == []


@pytest.mark.parametrize(
    ("field", "value", "error"),
    [
        ("semgrep_ce_version", "1.186.0", "semgrep_bundle_engine_mismatch"),
        ("bundle_id", "other", "semgrep_bundle_ref_mismatch"),
        ("version", "0.2.0", "semgrep_bundle_ref_mismatch"),
    ],
)
def test_rejects_manifest_identity_mismatch_with_matching_digest(
    bundle_files: _BundleFiles,
    field: Literal["semgrep_ce_version", "bundle_id", "version"],
    value: str,
    error: str,
) -> None:
    bundle_files.manifest[field] = value
    pin = bundle_files.write_manifest()

    with pytest.raises(ValueError, match=f"^{error}$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)


@pytest.mark.parametrize("field", ["rule_id", "path"])
def test_rejects_duplicate_rule_id_or_path(
    bundle_files: _BundleFiles, field: Literal["rule_id", "path"]
) -> None:
    first, second = bundle_files.manifest["rules"]
    second[field] = first[field]
    pin = bundle_files.write_manifest()

    with pytest.raises(ValueError, match=r"^duplicate_semgrep_rule$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)


@pytest.mark.parametrize(
    ("path", "error"),
    [
        ("checks-other/outside.yaml", "invalid_semgrep_rule_path"),
        ("checks/outside.txt", "invalid_semgrep_rule_path"),
        ("checks/../checks-other/outside.yaml", "invalid_semgrep_bundle"),
    ],
)
def test_rejects_unsupported_rule_paths(bundle_files: _BundleFiles, path: str, error: str) -> None:
    (bundle_files.root / "checks-other").mkdir()
    (bundle_files.root / "checks-other/outside.yaml").write_bytes(_RULE_BYTES[0])
    (bundle_files.root / "checks/outside.txt").write_bytes(_RULE_BYTES[0])
    bundle_files.manifest["rules"][0]["path"] = path
    pin = bundle_files.write_manifest()

    with pytest.raises(ValueError, match=f"^{error}$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)


@pytest.mark.parametrize("entry", ["bundle.json", "checks", "checks/z.yml"])
def test_rejects_symlink_outside_bundle_or_checks(
    bundle_files: _BundleFiles, tmp_path: Path, entry: str
) -> None:
    pin = bundle_files.write_manifest()
    original = bundle_files.root / entry
    outside = tmp_path / original.name
    original.rename(outside)
    original.symlink_to(outside, target_is_directory=outside.is_dir())

    error = "invalid_semgrep_bundle_path" if entry == "bundle.json" else "invalid_semgrep_rule_path"
    with pytest.raises(ValueError, match=f"^{error}$"):
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)


def test_invalid_manifest_error_discards_raw_validation_context(bundle_files: _BundleFiles) -> None:
    bundle_files.manifest["rules"][0]["sha256"] = "private-marker"
    pin = bundle_files.write_manifest()

    with pytest.raises(ValueError, match=r"^invalid_semgrep_bundle$") as caught:
        SemgrepRuleBundle.load(bundle_files.root, pin, bundle_files.private_dir)
    assert caught.value.__context__ is None
