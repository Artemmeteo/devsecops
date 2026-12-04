import json
from hashlib import sha256
from pathlib import Path

from code_analyzer.bundle import BundlePin, SemgrepRuleBundle
from code_analyzer.runtime_files import open_default_bundle_root


def test_default_bundle_contains_pinned_manifest_rules_and_licenses(tmp_path: Path) -> None:
    pin = BundlePin(
        bundle_id="agenticsec-code",
        version="0.1.0",
        semgrep_ce_version="1.187.0",
        sha256="193d1776962a3668ebcdc78017dcd3634322dc1135b6dbdb8bbb6681d17d5855",
    )
    with open_default_bundle_root() as root:
        content = (root / "bundle.json").read_bytes()
        assert sha256(content).hexdigest() == pin.sha256
        manifest = json.loads(content)
        assert {rule["path"] for rule in manifest["rules"]} == {
            path.relative_to(root).as_posix() for path in (root / "checks").iterdir()
        }
        assert {path.name for path in (root / "licenses").iterdir()} == {
            "codeql.txt",
            "elttam.txt",
            "gitlab.txt",
            "gosec.txt",
            "raptor.txt",
            "semgrep-codeql.txt",
        }
        bundle = SemgrepRuleBundle.load(root, pin, tmp_path)
        assert len(bundle.configs) == 10
        assert bundle.rule_ids == {rule["rule_id"] for rule in manifest["rules"]}
