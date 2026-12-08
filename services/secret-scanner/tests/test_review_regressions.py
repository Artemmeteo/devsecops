import json

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.bootstrap.cli import command_name
from secret_scanner.domain.coordinates import line_starts, span_offsets
from secret_scanner.domain.models import Position, ScanRequest, SourceFile, Span
from secret_scanner.infrastructure.scanners.reports import report_findings


@pytest.mark.parametrize("prefix", ["x\f\nключ=", "x\r\n🙂=", "x\v\nключ=", "🙂="])
def test_betterleaks_lf_lines_and_utf8_byte_columns(tmp_path, prefix):
    value = "SyntheticTestValue123"
    text = prefix + value
    request = ScanRequest(
        request_id="coordinates", files=(SourceFile(path="a.env", content=SecretStr(text)),)
    )
    row = dict(
        RuleID="test",
        File="0/a.env",
        StartLine=prefix.count("\n") + 1,
        EndLine=prefix.count("\n") + 1,
        StartColumn=len(prefix.rsplit("\n", 1)[-1].encode()) + 1,
        EndColumn=len(prefix.rsplit("\n", 1)[-1].encode()) + len(value),
        Match=value,
        Secret=value,
    )
    findings = report_findings(
        json.dumps([row]).encode(),
        "betterleaks",
        request,
        tmp_path,
        Fingerprinter(SecretStr("s" * 32), "test"),
        frozenset({"test"}),
    )
    start, end = span_offsets(request.files[0].content, findings[0].span)
    assert text[start:end] == value
    row["StartColumn"] = 10000
    with pytest.raises(ValueError, match="native_column_bounds"):
        report_findings(
            json.dumps([row]).encode(),
            "betterleaks",
            request,
            tmp_path,
            Fingerprinter(SecretStr("s" * 32), "test"),
            frozenset({"test"}),
        )


def test_indexed_coordinates_preserve_crlf_and_trailing_empty_line():
    content = SecretStr("🙂a\r\nb\n")
    starts = line_starts(content.get_secret_value())
    assert starts == (0, 4, 6)
    span = Span(start=Position(line=1, column=2), end=Position(line=3, column=1))
    assert span_offsets(content, span, starts) == (1, 6)
    with pytest.raises(ValueError, match="span_outside_source"):
        span_offsets(
            content, Span(start=Position(line=2, column=1), end=Position(line=2, column=3)), starts
        )


def test_skipped_large_file_does_not_consume_candidate_budget():
    from test_extraction_training import RecordingScorer, pipeline

    backend = pipeline(RecordingScorer(), bypass=False)
    backend.max_candidates = 4
    files = tuple(
        SourceFile(
            path=f"{index}.env",
            content=SecretStr(
                "\n".join(
                    f'password="SyntheticValue{index}{number}1234"' for number in range(count)
                )
            ),
        )
        for index, count in enumerate([3, 2, 1])
    )
    result = backend.scan(ScanRequest(request_id="budget", files=files))
    assert [entry.status for entry in result.coverage.files] == ["scanned", "skipped", "scanned"]
    assert [finding.path for finding in result.findings] == ["0.env"] * 3 + ["2.env"]
    assert [finding.span.start.line for finding in result.findings[:3]] == [1, 2, 3]


def test_unsupported_pem_algorithm_falls_back_to_model(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from test_extraction_training import RecordingScorer, pipeline

    value = (
        ed25519.Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode("ascii")
        .strip()
    )

    def unsupported(*args, **kwargs):
        raise UnsupportedAlgorithm("synthetic unsupported algorithm")

    monkeypatch.setattr(serialization, "load_pem_private_key", unsupported)
    backend = pipeline(RecordingScorer())
    result = backend.scan(
        ScanRequest(
            request_id="pem",
            files=(
                SourceFile(
                    path="key.pem",
                    content=SecretStr(value),
                ),
            ),
        )
    )
    assert result.status == "completed"
    assert len(result.findings) == 1 and result.findings[0].decision_source == "model"


def test_server_validation_error_is_500_and_request_validation_is_422():
    from test_runtime_api import app_for

    from secret_scanner.presentation.http.app import ModelInfoDTO

    app = app_for()

    @app.get("/broken")
    def broken():
        return ModelInfoDTO.model_validate({})

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/broken")
        assert response.status_code == 500
        assert response.json() == {"code": "internal_error", "message": "Internal error"}
        assert client.post("/process", json={}).status_code == 422


@pytest.mark.parametrize(
    "arguments,expected",
    [
        (["train", "--output", "register"], "train"),
        (["--tracking-uri", "http://localhost:5001", "train", "--cache", "benchmark"], "train"),
        (["--tracking-uri=http://localhost:5001", "promote"], "promote"),
    ],
)
def test_cli_only_dispatches_on_command_position(arguments, expected):
    assert command_name(arguments) == expected


@pytest.mark.parametrize(
    "path,content,reason",
    [
        (".git/config", "password=synthetic123", "unsupported_type"),
        ("empty.env", "", "unsupported_type"),
        ("go.mod", "password=synthetic123", "unsupported_type"),
        ("node_modules/pkg/a.env", "password=synthetic123", "unsupported_type"),
        ("image.PNG", "password=synthetic123", "unsupported_type"),
        ("a.env", "password=synthetic123", None),
        ("a.env", "hello\x00world", "binary_content"),
    ],
)
def test_native_coverage_matches_pinned_prefilters(path, content, reason):
    from pathlib import Path

    from secret_scanner.infrastructure.scanners.coverage import NativeCoverage, NativeCoveragePolicy

    catalog = json.loads(
        (Path(__file__).parents[1] / "scanners/betterleaks-catalog.json").read_text()
    )
    coverage = NativeCoverage(NativeCoveragePolicy.model_validate(catalog["coverage"]))
    assert coverage.skip_reason(SourceFile(path=path, content=SecretStr(content))) == reason


def test_native_skipped_files_are_not_reported_as_scanned(tmp_path, monkeypatch):
    from test_hybrid_scanners import process

    from secret_scanner.infrastructure.scanners.coverage import NativeCoverage, NativeCoveragePolicy

    scanner = process(tmp_path)
    scanner.coverage = NativeCoverage(
        NativeCoveragePolicy(
            path_patterns=(r"\.png$",),
            path_substrings=(),
            extensions=(),
            min_bytes=0,
            source="fixture",
            source_sha256="a" * 64,
        ),
    )
    seen = []

    def findings(request):
        seen.extend(source.path for source in request.files)
        return (), frozenset(seen)

    monkeypatch.setattr(scanner, "_scan_files", findings)
    request = ScanRequest(
        request_id="coverage",
        files=tuple(
            SourceFile(path=path, content=SecretStr("synthetic content"))
            for path in ["image.png", "source.env"]
        ),
    )
    result = scanner.scan(request)
    assert result.status == "partial" and seen == ["source.env"]
    assert [file.status for file in result.coverage.files] == ["skipped", "scanned"]
    seen.clear()
    result = scanner.scan(request.model_copy(update={"files": request.files[:1]}))
    assert result.status == "partial" and not seen
    assert result.coverage.files[0].status == "skipped"


def test_mlflow_custom_host_port_controls_cors(monkeypatch):
    import runpy
    from pathlib import Path

    module = runpy.run_path(str(Path(__file__).parents[3] / "infra/mlflow/server.py"))
    captured = []
    monkeypatch.setenv("MLFLOW_DB_PASSWORD", "synthetic-test-password")
    monkeypatch.setenv("MLFLOW_HOST_PORT", "6501")
    monkeypatch.setattr(module["os"], "execv", lambda path, args: captured.append(args))
    module["main"]()
    args = captured[0]
    assert "host.docker.internal:6501" in args[args.index("--allowed-hosts") + 1]
    assert args[args.index("--cors-allowed-origins") + 1] == (
        "http://localhost:6501,http://127.0.0.1:6501"
    )


@pytest.mark.parametrize(
    "output", [None, b"0", b"00\n", b"2\n", b"0\n0\n", b"+0\n", b"0\r\n", b"1\n" * 100]
)
def test_invalid_or_missing_coverage_invalidates_entire_batch(tmp_path, monkeypatch, output):
    from test_hybrid_scanners import process

    scanner = process(tmp_path)

    def run(source, report, home):
        report.write_bytes(b"[]")
        if output is not None:
            (home / "coverage").write_bytes(output)

    monkeypatch.setattr(scanner, "run", run)
    req = ScanRequest(
        request_id="coverage",
        files=tuple(
            SourceFile(path=name, content=SecretStr("clean text")) for name in ("a.txt", "b.txt")
        ),
    )
    result = scanner.scan(req)
    assert result.status == "failed"
    assert all(f.status == "failed" and f.reason == "backend_error" for f in result.coverage.files)
    assert not result.findings


@pytest.mark.parametrize(
    ("indices", "report_override", "status"),
    [
        (b"1\n", None, "partial"),
        (b"", None, "failed"),
        (b"1\n1\n", None, "failed"),
        (b"1\n", b"invalid json", "failed"),
    ],
)
def test_only_confirmed_files_contribute_findings(
    tmp_path, monkeypatch, indices, report_override, status
):
    from test_hybrid_scanners import process

    scanner = process(tmp_path)
    value = "SyntheticTestValue123"
    req = ScanRequest(
        request_id="coverage",
        files=tuple(
            SourceFile(path=name, content=SecretStr(value)) for name in ("first.env", "second.env")
        ),
    )

    def run(source, report, home):
        (home / "coverage").write_bytes(indices)
        rows = [
            dict(
                RuleID="fixture-rule",
                File=str(source / str(i) / f.path),
                StartLine=1,
                EndLine=1,
                StartColumn=1,
                EndColumn=len(value),
                Match=value,
                Secret=value,
            )
            for i, f in enumerate(req.files)
        ]
        report.write_bytes(
            report_override if report_override is not None else json.dumps(rows).encode()
        )

    monkeypatch.setattr(scanner, "run", run)
    result = scanner.scan(req)
    assert result.status == status
    if status == "partial":
        assert [(f.status, f.reason) for f in result.coverage.files] == [
            ("failed", "backend_error"),
            ("scanned", None),
        ]
        assert [f.path for f in result.findings] == ["second.env"]
    else:
        assert result.status == "failed" and not result.findings
