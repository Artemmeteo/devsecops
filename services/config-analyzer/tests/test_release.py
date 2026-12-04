import json
import re
from collections import Counter
from importlib.metadata import version
from pathlib import Path

import pytest

import config_analyzer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/trivy"
EXPECTED = FIXTURES / "expected"
RELEASE = json.loads((ROOT / "trivy-release.json").read_text())


def test_standalone_distribution() -> None:
    assert config_analyzer.__name__ == "config_analyzer"
    assert version("agenticsec-config-analyzer") == "0.1.0"


def test_release_pins_both_linux_architectures() -> None:
    assert RELEASE["version"] == "0.77.0"
    assert RELEASE["checks"]["source"] == "embedded"
    assert set(RELEASE["linux"]) == {"amd64", "arm64"}
    hashes = {RELEASE["checksums"]["sha256"]}
    for artifact in RELEASE["linux"].values():
        hashes.update((artifact["archive_sha256"], artifact["binary_sha256"]))
    assert len(hashes) == 5
    assert all(re.fullmatch("[a-f0-9]{64}", digest) for digest in hashes)


def test_each_input_has_a_report() -> None:
    inputs = {path.name for path in (FIXTURES / "inputs").iterdir() if path.is_dir()}
    variants = {"ignored", "skipped", "clean-all", "bad-all", "ignored-all", "remote-all"}
    assert {path.stem for path in EXPECTED.glob("*.json")} == inputs | variants


@pytest.mark.parametrize("path", sorted(EXPECTED.glob("*.json")), ids=lambda path: path.stem)
def test_report_preserves_counts_and_omits_source(path: Path) -> None:
    raw = path.read_text()
    report = json.loads(raw)
    assert report["SchemaVersion"] == 2
    assert report["Trivy"]["Version"] == RELEASE["version"]
    assert not {"CreatedAt", "ReportID"} & report.keys()
    assert not re.search(r'"(Code|Content|Highlighted)"\s*:', raw)
    for result in report.get("Results", []):
        assert result["Class"] == "config"
        assert not Path(result["Target"]).is_absolute()
        counts = Counter(item["Status"] for item in result.get("Misconfigurations", []))
        summary = result["MisconfSummary"]
        assert counts == Counter(
            FAIL=summary["Failures"],
            PASS=summary["Successes"] if path.stem.endswith("-all") else 0,
        )


def test_missing_results_do_not_identify_the_reason() -> None:
    for case in ("plain", "skipped", "broken-yaml", "broken-docker"):
        assert "Results" not in json.loads((EXPECTED / f"{case}.json").read_text())
    clean = json.loads((EXPECTED / "clean.json").read_text())["Results"][0]
    assert clean["MisconfSummary"] == {"Successes": 27, "Failures": 0}
    assert "Misconfigurations" not in clean


def test_terraform_successes_do_not_prove_completeness() -> None:
    valid = json.loads((EXPECTED / "valid-tf.json").read_text())
    for case in ("remote", "broken-tf"):
        assert json.loads((EXPECTED / f"{case}.json").read_text()) == valid
    local = json.loads((EXPECTED / "local.json").read_text())["Results"]
    module = next(row for row in local if row["Target"] == "modules/store/main.tf")
    cause = module["Misconfigurations"][0]["CauseMetadata"]
    assert cause["Occurrences"][0]["Filename"] == "main.tf"


def test_suppression_removes_the_failure_without_a_pass() -> None:
    bad = json.loads((EXPECTED / "bad.json").read_text())["Results"][0]
    assert bad["Misconfigurations"][0]["ID"] == "DS-0002"
    for case in ("ignored", "inline", "ignored-all"):
        result = json.loads((EXPECTED / f"{case}.json").read_text())["Results"][0]
        assert result["MisconfSummary"] == {"Successes": 26, "Failures": 0}
        assert all(item["ID"] != "DS-0002" for item in result.get("Misconfigurations", []))


def test_same_rule_in_two_documents_retains_both_locations() -> None:
    (result,) = json.loads((EXPECTED / "multi.json").read_text())["Results"]
    locations = [
        item["CauseMetadata"]["StartLine"]
        for item in result["Misconfigurations"]
        if item["ID"] == "KSV-0017"
    ]
    assert sorted(locations) == [7, 18]
