"""Lightweight regression tests; all example values are synthetic."""

import csv
import json
from pathlib import Path

import pytest
from pydantic import SecretStr

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.application.use_cases.pipeline import CascadeBackend
from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import (
    BackendIdentity,
    CandidatePrediction,
    ClassProbability,
    Finding,
    ReasonCode,
    ScanRequest,
    SecretType,
    SourceFile,
)
from secret_scanner.infrastructure.data.importers import (
    import_creddata,
    import_secretbench,
    source_details,
)
from secret_scanner.infrastructure.data.labels import map_label
from secret_scanner.infrastructure.data.snapshot import (
    read_snapshot,
    sha,
    verify_snapshot,
    write_snapshot,
)
from secret_scanner.infrastructure.data.split import split_records
from secret_scanner.infrastructure.extraction.candidates import (
    TextCandidateExtractor,
)
from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures
from secret_scanner.infrastructure.extraction.rules import StructuralBypass
from secret_scanner.infrastructure.ml.evaluation import end_to_end, match_label


def sample(repo="r1", value="Synthetic0123VeryLong", label=True, **changes):
    source = SourceFile(path=f"{repo}/a.env", content=SecretStr('password="' + value + '"'))
    candidate = TextCandidateExtractor().extract(source)[0]
    return CanonicalSample(
        source="creddata",
        source_revision="a" * 40,
        sample_id=repo,
        repository_id=repo,
        repository_group=repo,
        path=source.path,
        span=candidate.span,
        raw_value=candidate.raw_value,
        context=candidate.context,
        original_label="T" if label else "F",
        original_binary_label=label,
        binary_label=label,
        normalized_label=SecretType.other_secret if label else SecretType.non_secret,
        original_category="Password",
        normalized_category="password",
        label_provenance="synthetic fixture",
        label_quality="binary_reviewed",
        context_status="available",
        **changes,
    )


@pytest.mark.parametrize("category", ["Password", "PEM Private Key", "API Key"])
def test_negative_rule_is_never_positive(category):
    decision = map_label("creddata", "F", category)
    assert decision.binary is False
    assert decision.label == SecretType.non_secret


def test_unknown_and_public_identifier_policy_is_explicit():
    assert map_label("creddata", "X", "Password").binary is None
    assert map_label("creddata", "T", "AWS Client ID").binary is None
    assert map_label("secretbench", "True", "Username").binary is None
    assert map_label("creddata", "T", "Key", "Public").binary is None
    unknown = map_label("creddata", "T", "Key")
    assert unknown.binary is True and unknown.category == "unknown"
    conflict = map_label("creddata", "T", "Password:Token")
    assert conflict.quality == "needs_review" and "overlapping_type_rules" in conflict.reasons


@pytest.mark.parametrize(
    "path,content,expected",
    [
        ("unicode.py", 'имя="🙂"; password = "я🙂a"\n', "я🙂a"),
        (".env", "PASSWORD=a\n", "a"),
        ("c.json", '{"password":"a"}', "a"),
        ("c.yml", "password: a\n", "a"),
        ("c.toml", 'password = "a"\n', "a"),
        ("c.ini", "password=a\n", "a"),
        ("c.txt", "https://user:short@synthetic.invalid/a", "short"),
        ("c.py", 'password = """α\nβ"""', "α\nβ"),
    ],
)
def test_extractor_unicode_formats_and_short_passwords(path, content, expected):
    source = SourceFile(path=path, content=SecretStr(content))
    candidates = TextCandidateExtractor().extract(source)
    assert expected in [c.raw_value.get_secret_value() for c in candidates]
    for c in candidates:
        start, end = span_offsets(source.content, c.span)
        assert content[start:end] == c.raw_value.get_secret_value()
        assert (
            c.raw_value.get_secret_value() not in c.model_dump_json()
            or len(c.raw_value.get_secret_value()) < 2
        )


class RecordingScorer:
    def __init__(self):
        self.calls = 0

    def score(self, candidates, features, embeddings=None):
        self.calls += 1
        return tuple(
            CandidatePrediction(
                candidate_id=c.candidate_id,
                decision="secret",
                probabilities=(
                    ClassProbability(secret_type=SecretType.non_secret, probability=0.2),
                    ClassProbability(secret_type=SecretType.other_secret, probability=0.8),
                ),
                reason_codes=(ReasonCode.model_threshold,),
            )
            for c in candidates
        )


def pipeline(scorer, bypass=True):
    return CascadeBackend(
        TextCandidateExtractor(),
        HandcraftedFeatures(),
        scorer,
        StructuralBypass(),
        Fingerprinter(SecretStr("x" * 32), "test"),
        BackendIdentity(name="custom", version="test", rules_version="rules-2.1"),
        bypass_enabled=bypass,
    )


def test_bypass_validated_key_without_scorer_and_no_probability():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    value = (
        ed25519.Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
        .strip()
    )
    scorer = RecordingScorer()
    request = ScanRequest(
        request_id="key", files=(SourceFile(path="key.pem", content=SecretStr(value)),)
    )
    result = pipeline(scorer).scan(request)
    assert scorer.calls == 0
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.score is None and finding.decision_source == "rule"
    assert finding.rule_id == "pem-private-key-der" and finding.rule_version == "rules-2.1"
    assert finding.validity_status == "not_checked"
    assert value not in result.model_dump_json()
    pipeline(scorer, False).scan(request)
    assert scorer.calls == 1


def test_broad_rules_go_to_scorer_safe_short_redaction_and_coverage():
    scorer = RecordingScorer()
    result = pipeline(scorer).scan(
        ScanRequest(
            request_id="safe",
            files=(
                SourceFile(path="a.env", content=SecretStr("password=x")),
                SourceFile(path="binary", content=SecretStr("\x00synthetic")),
            ),
        )
    )
    assert scorer.calls == 1 and result.status == "partial"
    assert result.findings[0].redacted_value == "[REDACTED]"
    assert "raw_value" not in result.model_dump_json()
    assert result.coverage.files[0].extraction_mode == "text_fallback"


def test_scorer_exception_is_not_exposed(caplog):
    class Broken:
        def score(self, *args):
            raise ValueError("SYNTHETIC_PRIVATE_ERROR_SENTINEL")

    result = pipeline(Broken()).scan(
        ScanRequest(
            request_id="safe", files=(SourceFile(path="a.env", content=SecretStr("password=x")),)
        )
    )
    assert result.status == "failed" and not result.findings
    assert "SYNTHETIC_PRIVATE_ERROR_SENTINEL" not in result.model_dump_json() + caplog.text


def test_features_do_not_use_repo_path_or_annotations():
    source1 = SourceFile(path="repo1/test/a.py", content=SecretStr('password="same"'))
    source2 = SourceFile(path="repo2/production/b.py", content=source1.content)
    extractor = TextCandidateExtractor()
    features = HandcraftedFeatures()
    assert features.extract(extractor.extract(source1)) == features.extract(
        extractor.extract(source2)
    )


def test_split_exact_values_files_and_reproducibility():
    rows = [
        sample(
            repo=f"r{i}", value="Synthetic0123VeryLong" if i < 2 else f"UniqueFixture{i}WithDigits"
        )
        for i in range(30)
    ]
    files = {r.path: "unique file " + r.repository_id for r in rows}
    output, manifest = split_records(rows, files)
    assert output[0].dedup_group == output[1].dedup_group
    assert manifest["group_leakage"] == 0
    assert split_records(list(reversed(rows)), files)[1] == manifest
    assert len({r.split for r in output}) > 1


def test_placeholders_do_not_join_corpus():
    rows = [sample(repo=f"r{i}", value="PLACEHOLDER", label=False) for i in range(30)]
    output, _ = split_records(rows, {r.path: "content " + r.repository_id for r in rows})
    assert len({r.dedup_group for r in output}) == 30


def test_importer_real_coordinate_convention_and_invalid_spans(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "data/a.env").write_text('пароль="я🙂"\n')
    span, value, _, status = source_details(tmp_path, "data/a.env", 1, 1, 8, 10)
    assert status == "available" and value == "я🙂"
    assert span.start.column == 9
    assert source_details(tmp_path, "data/a.env", 1, 1, 0, 100)[3] == "invalid_span"
    assert source_details(tmp_path, "missing", 1, 1, 0, 1)[3] == "missing_file"
    assert source_details(tmp_path, "data/a.env", 1, 1, -1, -1)[3] == "line_annotation"
    (tmp_path / "meta").mkdir()
    (tmp_path / "snapshot.json").write_text("{}")
    fields = [
        "Id",
        "FileID",
        "Domain",
        "RepoName",
        "FilePath",
        "LineStart",
        "LineEnd",
        "GroundTruth",
        "ValueStart",
        "ValueEnd",
        "CryptographyKey",
        "PredefinedPattern",
        "Category",
    ]
    with (tmp_path / "meta/a.csv").open("w") as stream:
        writer = csv.writer(stream)
        writer.writerow(fields)
        writer.writerow(
            ["1", "a", "GitHub", "r", "data/a.env", 1, 1, "T", 8, 10, "", "", "Password"]
        )
    records, files = import_creddata(tmp_path, "a" * 40)
    assert records[0].raw_value.get_secret_value() == "я🙂"
    assert records[0].original_coordinates == (1, 1, 8, 10)
    assert files["data/a.env"] == 'пароль="я🙂"\n'


def test_secretbench_export_requires_span_value_parity(tmp_path):
    (tmp_path / "f.py").write_text('password="abc"')
    row = {
        "id": "1",
        "repo_name": "example/repo",
        "repo_identifier": "r",
        "file_identifier": "f.py",
        "commit_id": "a" * 40,
        "start_line": 1,
        "end_line": 1,
        "start_column": 10,
        "end_column": 13,
        "secret": "[abc]",
        "label": False,
        "category": "Password",
    }
    export = tmp_path / "export.jsonl"
    export.write_text(json.dumps(row))
    records, _ = import_secretbench(
        export, tmp_path, "export-v1", column_base=0, end_inclusive=False, bracket_wrapped=True
    )
    assert records[0].binary_label is False
    row["end_column"] = 12
    export.write_text(json.dumps(row))
    with pytest.raises(ValueError, match="export_span_value_mismatch"):
        import_secretbench(
            export, tmp_path, "v1", column_base=0, end_inclusive=False, bracket_wrapped=True
        )


def test_snapshot_roundtrip_and_corruption(tmp_path):
    row = sample()
    directory, digest = write_snapshot(
        tmp_path, [row], {row.path: "text"}, {"seed": 1}, {"lineage": [{"step": "fixture"}]}
    )
    records, _ = read_snapshot(directory, digest)
    assert records[0].raw_value == row.raw_value
    assert sha(directory / "manifest.json") == digest
    path = directory / "labels.json"
    path.chmod(0o600)
    path.write_text("{}")
    with pytest.raises(ValueError, match="snapshot_component_mismatch"):
        verify_snapshot(directory, digest)
    directory.chmod(0o700)


def test_evaluator_deduplicates_and_unannotated_is_unjudged():
    row = sample()
    source = SourceFile(
        path=row.path, content=SecretStr('password="Synthetic0123VeryLong" other="z"')
    )
    candidates = TextCandidateExtractor().extract(source)
    findings = [
        Finding(
            path=c.path,
            span=c.span,
            secret_type=SecretType.other_secret,
            decision_source="external_scanner",
            reason_codes=(ReasonCode.rule_match,),
            fingerprint=Fingerprinter(SecretStr("x" * 32), "t").fingerprint(c.raw_value),
        )
        for c in candidates
    ]
    metrics = end_to_end([*findings, findings[0]], list(candidates), [row, row], 1, 100)
    assert metrics["tp"] == 1 and metrics["fp"] == 0 and metrics["unjudged"] == 1
    assert metrics["candidate_recall"] == 1
    conflict = row.model_copy(update={"binary_label": False})
    assert match_label(candidates[0], [row, conflict]) is None


def test_long_unstructured_line_has_bounded_extraction():
    from time import perf_counter

    started = perf_counter()
    source = SourceFile(path="long.txt", content=SecretStr("a" * 200000))
    assert TextCandidateExtractor().extract(source) == ()
    assert perf_counter() - started < 2.0


def test_syntax_warnings_never_echo_source(caplog, recwarn):
    source = SourceFile(path="a.py", content=SecretStr('password = "synthetic\\z"'))
    TextCandidateExtractor().extract(source)
    assert not recwarn.list
    assert "synthetic" not in caplog.text


def test_versioned_config_exports_match_runtime():
    from secret_scanner.infrastructure.data.labels import LABEL_POLICY
    from secret_scanner.infrastructure.ml.evaluation import PROTOCOL

    root = Path(__file__).parents[1] / "config"
    assert json.loads((root / "label-mapping-v2.json").read_text()) == LABEL_POLICY
    assert json.loads((root / "evaluation-v2.json").read_text()) == PROTOCOL
