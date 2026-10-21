import hashlib
import json
from pathlib import Path

import pytest
from pydantic import SecretStr

from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.models import SourceFile
from secret_scanner.infrastructure.extraction import candidates as extraction
from secret_scanner.infrastructure.extraction.features import FEATURE_ORDER, HandcraftedFeatures
from secret_scanner.infrastructure.extraction.public_rules import (
    PUBLIC_RULE_SET,
    PUBLIC_RULES_PATH,
    PUBLIC_RULES_SHA256,
)
from secret_scanner.infrastructure.ml.rule_artifacts import rule_artifacts


@pytest.mark.parametrize(
    "rule_id,value",
    [
        ("github-fine-grained-pat", "github_pat_" + "A1b2C3d4_" * 9 + "x"),
        ("gitlab-pat", "glpat-" + "a1B2c3D4e5" * 2),
        ("huggingface-access-token", "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH"),
        ("npm-access-token", "npm_" + "a1B2c3D4e" * 4),
        ("pypi-upload-token", "pypi-AgEIcHlwaS5vcmc" + "A1b2C3d4E5" * 6),
        ("sendgrid-api-token", "SG." + "A1b2C3d4E5_" * 6),
        ("slack-app-token", "xapp-1-A1B2C3-1234567890-a1b2c3d4e5"),
        ("slack-bot-token", "xoxb-1234567890-1234567890-a1b2c3D4e5F6"),
        ("slack-user-token", "xoxp-1234567890-1234567890-1234567890-" + "a1B2c3D4e5" * 3),
    ],
)
def test_public_rules_recover_unquoted_tokens_with_exact_unicode_coordinates(
    rule_id, value, monkeypatch
):
    source = SourceFile(path="notes.txt", content=SecretStr("🙂 утечка " + value + "\n"))
    found = extraction.TextCandidateExtractor().extract(source)
    matches = [candidate for candidate in found if "public." + rule_id in candidate.rules]
    assert len(matches) == 1
    candidate = matches[0]
    assert candidate.raw_value.get_secret_value() == value
    start, end = span_offsets(source.content, candidate.span)
    assert source.content.get_secret_value()[start:end] == value
    row = dict(zip(FEATURE_ORDER, HandcraftedFeatures().extract((candidate,))[0], strict=True))
    assert row["rule_token"] == row["rule_public"] == row["rule_public_entropy"] == 1
    monkeypatch.setattr(extraction, "PUBLIC_RULES", ())
    assert extraction.TextCandidateExtractor().extract(source) == ()


def test_low_entropy_is_a_feature_and_does_not_discard_candidate():
    source = SourceFile(path="notes.txt", content=SecretStr("found glpat-" + "a" * 20))
    candidate = extraction.TextCandidateExtractor().extract(source)[0]
    assert "public.gitlab-pat" in candidate.rules
    row = dict(zip(FEATURE_ORDER, HandcraftedFeatures().extract((candidate,))[0], strict=True))
    assert row["rule_public"] == 1 and row["rule_public_entropy"] == 0


def test_public_match_is_not_duplicated_by_literal_or_assignment():
    value = "glpat-" + "a1B2c3D4e5" * 2
    source = SourceFile(path="config.env", content=SecretStr(f'token="{value}"'))
    found = extraction.TextCandidateExtractor().extract(source)
    assert len(found) == 1
    assert found[0].raw_value.get_secret_value() == value
    assert "public.gitlab-pat" in found[0].rules and "sensitive-assignment" in found[0].rules


def test_catalog_captures_builtin_sources_external_regexes_heuristics_and_license():
    catalog, sources = rule_artifacts()
    assert set(sources) == {"candidates.py", "features.py", "rules.py", "public_rules.py"}
    assert (
        catalog["public_rules_sha256"] == hashlib.sha256(PUBLIC_RULES_PATH.read_bytes()).hexdigest()
    )
    assert PUBLIC_RULES_SHA256 == catalog["public_rules_sha256"]
    assert len(PUBLIC_RULE_SET.rules) == 29 and len(FEATURE_ORDER) == 30
    assert PUBLIC_RULE_SET.revision == "81aff7a638638aae3a659845d089043e1d8fe9ac"
    assert "MIT License" in PUBLIC_RULES_PATH.with_name("Betterleaks-LICENSE").read_text()
    assert any(item["operation"] == "compile" for item in catalog["regexes"])
    assert json.loads(json.dumps(catalog))["public_rules"]["rules"]
    for name, checksum in catalog["source_sha256"].items():
        assert checksum == hashlib.sha256(sources[name].encode()).hexdigest()


def test_public_rules_and_license_are_in_built_wheel(tmp_path):
    import zipfile

    pytest.importorskip("hatchling")
    from hatchling.builders.wheel import WheelBuilder

    project = Path(__file__).parents[1]
    wheel = next(WheelBuilder(str(project)).build(directory=str(tmp_path)))
    with zipfile.ZipFile(tmp_path / wheel) as archive:
        prefix = "secret_scanner/infrastructure/extraction/"
        assert archive.read(prefix + "public_rules.json") == PUBLIC_RULES_PATH.read_bytes()
        assert archive.read(prefix + "Betterleaks-LICENSE")


@pytest.mark.parametrize(
    "rule_id,value",
    [
        ("1password-secret-key", "A3-A1B2C3-A1B2C3D4E5F-A1B2C-D3E4F-G5H6J"),
        ("age-secret-key", "AGE-SECRET-KEY-1" + "QPZRY9X8GF" * 5 + "2TVDW0S3"),
        ("anthropic-admin-api-key", "sk-ant-admin01-" + "a1B_" * 23 + "xAA"),
        ("anthropic-api-key", "sk-ant-api03-" + "a1B_" * 23 + "xAA"),
        ("openai-api-key", "sk-proj-" + "a1B_" * 5 + "T3BlbkFJ" + "c2D_" * 5),
        ("databricks-api-token", "dapi" + "a1b2c3d4" * 4),
        ("digitalocean-access-token", "doo_v1_" + "a1b2c3d4" * 8),
        ("digitalocean-pat", "dop_v1_" + "a1b2c3d4" * 8),
        ("digitalocean-refresh-token", "dor_v1_" + "a1b2c3d4" * 8),
        ("dockerhub-personal-access-token", "dckr_pat_" + "a1B_c2D_e" * 3),
        ("grafana-api-key", "eyJrIjoi" + "a1B2c3D4e5" * 4),
        ("grafana-cloud-api-token", "glc_" + "a1B2c3D4e5" * 4),
        ("grafana-service-account-token", "glsa_" + "a1B2c3D4" * 4 + "_a1b2c3d4"),
        ("hashicorp-tf-api-token", "a1b2c3d4e5f6g7.atlasv1." + "a1B2c3D4e5" * 6),
        ("linear-api-key", "lin_api_" + "a1B2c3D4e5" * 4),
        ("postman-api-token", "PMAK-" + "a1b2c3" * 4 + "-" + "d4e5f6" * 5 + "a1b2"),
        ("shopify-access-token", "shpat_" + "a1b2c3d4" * 4),
        ("shopify-custom-access-token", "shpca_" + "a1b2c3d4" * 4),
        ("shopify-private-app-access-token", "shppa_" + "a1b2c3d4" * 4),
        ("stripe-access-token", "sk_live_" + "a1B2c3D4e5" * 3),
    ],
)
def test_additional_public_rules_recover_exact_unquoted_value(rule_id, value):
    source = SourceFile(path="notes.txt", content=SecretStr("Ключ: " + value + "\n"))
    matches = [
        candidate
        for candidate in extraction.TextCandidateExtractor().extract(source)
        if "public." + rule_id in candidate.rules
    ]
    assert len(matches) == 1
    assert matches[0].raw_value.get_secret_value() == value
    start, end = span_offsets(source.content, matches[0].span)
    assert source.content.get_secret_value()[start:end] == value
