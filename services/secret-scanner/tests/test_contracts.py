import json

import pytest
from pydantic import SecretStr, ValidationError

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.domain.bundle import BundleManifest
from secret_scanner.domain.models import (
    Candidate,
    CandidatePrediction,
    ScanRequest,
    ScanResult,
    SourceFile,
    Span,
)
from secret_scanner.presentation.http.dto import (
    InvalidRequestError,
    ProcessResponseDTO,
    parse_process_request,
)

SENSITIVE = "sensitive-test-sentinel-DO-NOT-EXPOSE"


def request_payload(**updates):
    return {"request_id": "req-1", "files": [{"path": "src/a.py", "content": SENSITIVE}], **updates}


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "../x",
        "a/../x",
        "C:/x",
        "a\\b",
        "a//b",
        "./x",
        "https://host/a",
        "a\x00b",
        "a\nb",
    ],
)
def test_untrusted_paths_rejected_without_echo(path):
    with pytest.raises(InvalidRequestError) as exc:
        parse_process_request(
            json.dumps(request_payload(files=[{"path": path, "content": SENSITIVE}])).encode()
        )
    assert SENSITIVE not in str(exc.value)
    assert exc.value.error.model_dump() == {
        "code": "invalid_request",
        "message": "Request rejected",
    }


@pytest.mark.parametrize(
    "body",
    [
        b'{"files": "sensitive-test-sentinel-DO-NOT-EXPOSE"}',
        json.dumps(request_payload(**{SENSITIVE: SENSITIVE})).encode(),
        json.dumps(
            request_payload(files=[{"path": "a", "content": {SENSITIVE: SENSITIVE}}])
        ).encode(),
        b'{"files": "unterminated sensitive-test-sentinel-DO-NOT-EXPOSE',
        json.dumps(request_payload(files=[{"path": "a", "content": "\ud800"}])).encode(),
    ],
)
def test_safe_error_contract_including_attacker_controlled_keys(body):
    with pytest.raises(InvalidRequestError) as exc:
        parse_process_request(body)
    assert SENSITIVE not in str(exc.value)
    assert set(exc.value.error.model_dump()) == {"code", "message"}
    assert exc.value.__suppress_context__


def test_limits_measure_utf8_bytes_and_total_not_just_characters():
    for files in (
        [{"path": "a", "content": "я" * 131073}],
        [{"path": str(i), "content": "x" * 262144} for i in range(9)],
        [{"path": str(i), "content": ""} for i in range(101)],
        [{"path": "same", "content": ""}] * 2,
        [],
    ):
        with pytest.raises(InvalidRequestError):
            parse_process_request(json.dumps(request_payload(files=files)).encode())
    valid = parse_process_request(
        json.dumps(request_payload(files=[{"path": "a", "content": "я" * 131072}])).encode()
    )
    assert valid.files[0].path == "a"


def test_raw_data_hidden_frozen_and_not_in_results():
    source = SourceFile(path="src/a.py", content=SecretStr(SENSITIVE))
    request = ScanRequest(request_id="req-1", files=(source,))
    candidate = Candidate(
        candidate_id="c-1",
        path=source.path,
        span=Span.model_validate(
            {"start": {"line": 1, "column": 1}, "end": {"line": 2, "column": 3}}
        ),
        raw_value=SecretStr(SENSITIVE),
        context=SecretStr(SENSITIVE),
        extractor_version="v1",
    )
    for value in (source, request, candidate):
        assert SENSITIVE not in repr(value)
        assert SENSITIVE not in value.model_dump_json()
    with pytest.raises(ValidationError):
        source.path = "changed"


def result_data(status="completed"):
    return {
        "request_id": "req-1",
        "status": status,
        "duration_ms": 0.5,
        "coverage": {"files": [{"path": "a", "status": "scanned"}]},
        "backend": {"name": "custom", "version": "0.1.0", "rules_version": "r1"},
    }


def test_partial_is_not_clean_and_failures_cannot_masquerade_as_success():
    data = result_data()
    data["coverage"]["files"].append({"path": "b", "status": "failed", "reason": "backend_error"})
    with pytest.raises(ValidationError):
        ScanResult.model_validate(data)
    data.update(status="partial", warnings=["incomplete_scan"])
    partial = ScanResult.model_validate(data)
    assert not partial.findings
    dto = ProcessResponseDTO.from_domain(partial)
    assert dto.status == "partial"
    assert dto.coverage.files[1].reason == "backend_error"
    data["coverage"]["files"] = [{"path": "a", "status": "failed", "reason": "timeout"}]
    with pytest.raises(ValidationError):
        ScanResult.model_validate(data)
    data["status"] = "failed"
    assert ScanResult.model_validate(data).status == "failed"


def test_finding_never_exposes_raw_or_claims_credential_validity():
    data = result_data()
    finding = {
        "path": "a",
        "span": {"start": {"line": 1, "column": 1}, "end": {"line": 1, "column": 2}},
        "secret_type": "password",
        "decision_source": "rule",
        "reason_codes": ["rule_match"],
        "fingerprint": "hmac-sha256:k1:" + "a" * 64,
    }
    data["findings"] = [finding]
    dto = ProcessResponseDTO.from_domain(ScanResult.model_validate(data))
    assert dto.findings[0].redacted_value == "[REDACTED]"
    for field, value in [
        ("redacted_value", SENSITIVE),
        ("raw_value", SENSITIVE),
        ("validity_status", "valid"),
        ("secret_type", "non_secret"),
        ("score", float("nan")),
        ("path", "unscanned"),
    ]:
        with pytest.raises(ValidationError):
            ScanResult.model_validate({**data, "findings": [{**finding, field: value}]})


def test_probability_semantics_and_unknown_is_not_a_class():
    data = {
        "candidate_id": "c1",
        "decision": "needs_review",
        "reason_codes": ["uncertain"],
        "probabilities": [
            {"secret_type": "non_secret", "probability": 0.2},
            {"secret_type": "password", "probability": 0.3},
            {"secret_type": "api_token", "probability": 0.5},
        ],
    }
    assert CandidatePrediction.model_validate(data).p_secret == 0.8
    data["probabilities"][0]["secret_type"] = "unknown"  # noqa: S105 - invalid taxonomy fixture
    with pytest.raises(ValidationError):
        CandidatePrediction.model_validate(data)


def test_fingerprint_stable_keyed_and_rotation_identifiable():
    one = Fingerprinter(SecretStr("a" * 32), "k1")
    two = Fingerprinter(SecretStr("b" * 32), "k2")
    value = SecretStr(SENSITIVE)
    assert one.fingerprint(value) == one.fingerprint(value)
    assert one.fingerprint(value) != two.fingerprint(value)
    assert SENSITIVE not in one.fingerprint(value)
    with pytest.raises(ValueError, match="fingerprint_key_too_short"):
        Fingerprinter(SecretStr("short"), "k1")


def test_bundle_manifest_rejects_ambiguous_orders_and_incomplete_hybrid(manifest_data):
    BundleManifest.model_validate(manifest_data)
    for changes in (
        {"pipeline_kind": "hybrid"},
        {"schema_version": "2.0"},
        {"thresholds": {"non_secret_max": 0.8, "secret_min": 0.2}},
        {"class_order": manifest_data["class_order"] * 2},
        {"feature_order": [{"name": "entropy", "dtype": "float32"}] * 2},
        {
            "components": [
                {**manifest_data["components"][0], "path": "../escape"},
                manifest_data["components"][1],
            ]
        },
    ):
        with pytest.raises(ValidationError):
            BundleManifest.model_validate({**manifest_data, **changes})


def test_unicode_multiline_spans_keep_original_offsets():
    from secret_scanner.domain.coordinates import span_offsets

    content = SecretStr("я🙂\r\nλe\u0301\n")
    span = Span.model_validate({"start": {"line": 1, "column": 2}, "end": {"line": 2, "column": 3}})
    start, end = span_offsets(content, span)
    assert content.get_secret_value()[start:end] == "🙂\r\nλe"
    with pytest.raises(ValueError, match="span_outside_source"):
        span_offsets(
            content,
            Span.model_validate(
                {"start": {"line": 1, "column": 1}, "end": {"line": 4, "column": 1}}
            ),
        )
    with pytest.raises(ValidationError):
        Span.model_validate({"start": {"line": 1, "column": 2}, "end": {"line": 1, "column": 2}})


def test_openapi_snapshot_tracks_dto():
    from pathlib import Path

    from secret_scanner.presentation.http.contract import openapi_contract

    path = Path(__file__).parent / "fixtures/process.openapi.json"
    assert json.loads(path.read_text()) == openapi_contract()


def test_complete_hybrid_manifest_can_list_multiple_encoder_files(manifest_data):
    data = dict(manifest_data)
    data["pipeline_kind"] = "hybrid"
    data["feature_order"] = [{"name": "entropy", "dtype": "float32"}]
    data["encoder"] = {
        "model_id": "local/encoder",
        "revision": "a" * 40,
        "tokenizer_id": "local/tokenizer",
        "tokenizer_revision": "a" * 40,
        "pooling": "mean",
        "embedding_dimension": 32,
    }
    data["components"] = [
        *data["components"],
        *[
            {"role": role, "path": path, "sha256": "b" * 64, "format": "json"}
            for role, path in [
                ("features", "features.json"),
                ("encoder", "encoder/config.json"),
                ("encoder", "encoder/weights.bin"),
                ("tokenizer", "tokenizer.json"),
            ]
        ],
    ]
    assert BundleManifest.model_validate(data).pipeline_kind == "hybrid"


def test_bundle_schema_fixture_tracks_domain():
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures/bundle.schema.json"
    assert json.loads(fixture.read_text()) == BundleManifest.model_json_schema()
