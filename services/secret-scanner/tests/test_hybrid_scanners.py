import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.domain.bundle import BundleManifest
from secret_scanner.domain.models import (
    BackendIdentity,
    Finding,
    NativeEvidence,
    ScanRequest,
    SourceFile,
)
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor
from secret_scanner.infrastructure.ml.bundles import CLASS_ORDER
from secret_scanner.infrastructure.ml.context import (
    CODEBERT,
    CODET5,
    ContextPolicy,
    cache_key,
    context_parts,
    token_ids,
)
from secret_scanner.infrastructure.ml.stacking import StackConfig, group_folds
from secret_scanner.infrastructure.scanners.reports import report_findings
from secret_scanner.infrastructure.scanners.service import ScannerProcess, ServiceConfig
from secret_scanner.presentation.http.scanner_service import create_scanner_app


def candidate(content='password="Synthetic-Secret-1234567"'):
    return TextCandidateExtractor().extract(SourceFile(path="x.env", content=SecretStr(content)))[0]


def test_binary_manifest_order_and_native_contract(manifest_data):
    original = BundleManifest.model_validate(manifest_data)
    binary = original.model_copy(
        update={"variant": "B0", "label_schema": "binary-credential-v1", "class_order": CLASS_ORDER}
    )
    assert BundleManifest.model_validate(binary.model_dump()).class_order == CLASS_ORDER
    with pytest.raises(ValidationError):
        BundleManifest.model_validate(
            {**binary.model_dump(), "class_order": list(reversed(CLASS_ORDER))}
        )
    with pytest.raises(ValidationError):
        BackendIdentity(
            name="betterleaks", version="1.9.0", rules_version="native", training_run_id="a" * 32
        )
    c = candidate()
    finding = Finding(
        path=c.path,
        span=c.span,
        secret_type=None,
        decision_source="external_scanner",
        reason_codes=("rule_match",),
        fingerprint="hmac-sha256:t:" + "a" * 64,
        native=NativeEvidence(backend="betterleaks", rule_id="synthetic"),
    )
    assert finding.score is None and finding.secret_type is None
    with pytest.raises(ValidationError):
        Finding.model_validate({**finding.model_dump(), "score": 1.0})


def test_context_masks_value_and_keys_include_full_lineage():
    c = candidate()
    policy = ContextPolicy()
    assert c.raw_value.get_secret_value() not in "".join(context_parts(c, policy))
    assert "password" in "".join(context_parts(c, policy))
    keys = {
        cache_key("a" * 64, c, CODEBERT, policy),
        cache_key("b" * 64, c, CODEBERT, policy),
        cache_key("a" * 64, c, CODET5, policy),
        cache_key("a" * 64, c, CODEBERT, policy.model_copy(update={"mask_value": False})),
        cache_key("a" * 64, c.model_copy(update={"candidate_id": "another"}), CODEBERT, policy),
    }
    assert len(keys) == 5


def test_truncation_preserves_anchor_without_new_tokens():
    class Tokenizer:
        def encode(self, text, add_special_tokens=False):
            return [ord(c) for c in text]

        def num_special_tokens_to_add(self, pair=False):
            return 2

        def build_inputs_with_special_tokens(self, ids):
            return [1, *ids, 2]

    c = candidate().model_copy(update={"variable_name": SecretStr("v" * 500)})
    policy = ContextPolicy(max_tokens=48)
    ids = token_ids(Tokenizer(), c, policy)
    assert len(ids) <= 48
    assert "[VALUE]" in "".join(chr(i) for i in ids)


def test_oof_groups_and_full_coverage():
    np = pytest.importorskip("numpy")
    pytest.importorskip("sklearn")
    y = np.array([0, 1] * 12)
    groups = np.array([f"g{i // 4}" for i in range(24)])
    folds = group_folds(y, groups, StackConfig())
    all_hold = []
    for train, hold in folds:
        assert not set(groups[train]) & set(groups[hold])
        all_hold.extend(hold)
    assert sorted(all_hold) == list(range(24))


def process(tmp_path, backend="betterleaks", timeout=5):
    catalog = tmp_path / "catalog.json"
    catalog.write_text(
        json.dumps(
            {
                "backend": backend,
                "version": "1.9.0" if backend == "betterleaks" else "1.19.3",
                "rules": ["fixture-rule"],
                "coverage": {
                    "path_patterns": [],
                    "path_substrings": [],
                    "extensions": [],
                    "min_bytes": 0,
                    "source": "fixture",
                    "source_sha256": "a" * 64,
                },
            }
        )
    )
    return ScannerProcess(
        ServiceConfig(
            backend=backend,
            version="1.9.0" if backend == "betterleaks" else "1.19.3",
            executable=Path(sys.executable),
            rules_catalog=catalog,
            rules_file=catalog,
            timeout_seconds=timeout,
        ),
        SecretStr("s" * 32),
    )


def request():
    return ScanRequest(
        request_id="safe",
        files=(SourceFile(path="x.env", content=SecretStr('password="Synthetic-Secret-1234567"')),),
    )


@pytest.mark.parametrize("exit_code,status", [(0, "completed"), (10, "completed"), (11, "failed")])
def test_native_exit_codes_and_raw_output_never_leaks(
    tmp_path, monkeypatch, caplog, exit_code, status
):
    scanner = process(tmp_path)
    script = tmp_path / "fake.py"
    script.write_text(
        'import pathlib,sys\nprint("SENSITIVE_SENTINEL")\n'
        'pathlib.Path(sys.argv[1]).write_text("[]")\nsys.exit(' + str(exit_code) + ")"
    )
    monkeypatch.setattr(
        scanner, "command", lambda source, report: [sys.executable, str(script), str(report)]
    )
    result = scanner.scan(request())
    assert result.status == status
    assert "SENSITIVE_SENTINEL" not in result.model_dump_json() + caplog.text


def test_timeout_kills_process_and_returns_failure(tmp_path, monkeypatch):
    scanner = process(tmp_path, timeout=0.1)
    script = tmp_path / "sleep.py"
    script.write_text("import time\ntime.sleep(30)")
    monkeypatch.setattr(scanner, "command", lambda source, report: [sys.executable, str(script)])
    started = time.monotonic()
    result = scanner.scan(request())
    assert time.monotonic() - started < 3
    assert result.status == "failed" and result.coverage.files[0].reason == "timeout"


def test_native_schema_preserves_category_and_omits_raw(tmp_path):
    req = request()
    path = tmp_path / "x.env"
    path.write_text(req.files[0].content.get_secret_value())
    value = candidate().raw_value.get_secret_value()
    payload = json.dumps(
        [
            {
                "RuleID": "fixture-rule",
                "File": str(path),
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 1,
                "EndColumn": len(path.read_text()),
                "Match": path.read_text(),
                "Secret": value,
                "Entropy": 4.2,
                "Author": "SENSITIVE_SENTINEL",
                "CaptureGroups": {"raw": value},
            }
        ]
    ).encode()
    findings = report_findings(
        payload,
        "betterleaks",
        req,
        tmp_path,
        Fingerprinter(SecretStr("s" * 32), "t"),
        frozenset({"fixture-rule"}),
    )
    assert findings[0].native.category == "fixture-rule"
    assert findings[0].native.entropy == 4.2 and findings[0].score is None
    assert (
        value not in findings[0].model_dump_json()
        and "SENSITIVE_SENTINEL" not in findings[0].model_dump_json()
    )
    with pytest.raises(ValueError):
        report_findings(
            payload,
            "betterleaks",
            req,
            tmp_path,
            Fingerprinter(SecretStr("s" * 32), "t"),
            frozenset({"different"}),
        )


def test_external_readiness_is_independent_and_http_validation_safe(tmp_path, monkeypatch):
    scanner = process(tmp_path)
    monkeypatch.setattr(scanner, "ready", lambda: True)
    app = create_scanner_app(scanner)
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        response = client.post(
            "/scan",
            json={
                "request_id": "s",
                "files": [{"path": "../escape", "content": "SENSITIVE_SENTINEL"}],
            },
        )
        assert response.status_code == 422 and "SENSITIVE_SENTINEL" not in response.text


def test_scanners_never_import_mlflow_or_custom_runtime():
    code = (
        "import sys; import secret_scanner.infrastructure.scanners.service; "
        "assert not set(sys.modules)&"
    ) + repr(
        {
            "mlflow",
            "torch",
            "transformers",
            "catboost",
            "secret_scanner.infrastructure.extraction.candidates",
        }
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603


def test_creddata_only_gate_rejects_mixed_snapshot(tmp_path):
    from test_extraction_training import sample

    from secret_scanner.infrastructure.data.snapshot import read_snapshot, write_snapshot

    rows = [sample()]
    path, digest = write_snapshot(
        tmp_path,
        rows,
        {rows[0].path: "synthetic"},
        {"seed": 1},
        {"sources": [{"source": "creddata"}, {"source": "secretbench"}], "lineage": []},
    )
    with pytest.raises(ValueError, match="creddata_only_required"):
        read_snapshot(path, digest)


def test_cache_revision_and_context_identity():
    c = candidate()
    policy = ContextPolicy()
    assert cache_key("a" * 64, c, CODEBERT, policy) != cache_key(
        "a" * 64, c, (CODEBERT[0], "b" * 40), policy
    )
    assert cache_key("a" * 64, c, CODEBERT, policy) != cache_key(
        "a" * 64,
        c.model_copy(update={"context": SecretStr("different"), "context_value_start": 0}),
        CODEBERT,
        policy,
    )


def test_native_env_drops_mlflow_and_validation_overrides(tmp_path, monkeypatch):
    scanner = process(tmp_path)
    monkeypatch.setenv("MLFLOW_TRACKING_TOKEN", "PRIVATE_SENTINEL")
    monkeypatch.setenv("BETTERLEAKS_VALIDATE", "true")
    env = scanner.environment(tmp_path)
    assert not any("MLFLOW" in k or "VALIDAT" in k for k in env)
    command = scanner.command(tmp_path, tmp_path / "out.json")
    assert "--validation=false" in command and "--config" in command


def test_native_path_traversal_and_oversized_report_fail(tmp_path, monkeypatch):
    scanner = process(tmp_path)
    script = tmp_path / "report.py"
    script.write_text('import pathlib,sys\npathlib.Path(sys.argv[1]).write_text("x"*1000)')
    scanner.config = scanner.config.model_copy(update={"report_limit": 10})
    monkeypatch.setattr(
        scanner, "command", lambda source, report: [sys.executable, str(script), str(report)]
    )
    result = scanner.scan(request())
    assert result.status == "failed"
    with pytest.raises(ValidationError):
        ScanRequest.model_validate(
            {"request_id": "r", "files": [{"path": "../outside", "content": "synthetic"}]}
        )


def test_promotion_rejects_test_metrics_before_smoke(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import mlflow

    from secret_scanner.infrastructure.registry.promotion import PromotionCriteria, promote

    record = SimpleNamespace(
        status="READY",
        tags={"validation_run_id": "a" * 32, "snapshot_sha256": "b" * 64},
        run_id="c" * 32,
    )
    client = SimpleNamespace(
        get_model_version=lambda *a: record,
        get_run=lambda *a: SimpleNamespace(
            data=SimpleNamespace(params={"split": "test", "test_evaluated": "true"}, metrics={})
        ),
    )
    monkeypatch.setattr(mlflow, "MlflowClient", lambda **k: client)
    with pytest.raises(ValueError, match="promotion_validation_provenance"):
        promote("http://127.0.0.1:5001", "family", "1", PromotionCriteria(), "validation_quality")


def test_stacking_fits_only_on_fold_training_rows(monkeypatch):
    import sys
    from types import SimpleNamespace

    np = pytest.importorskip("numpy")
    pytest.importorskip("sklearn")
    from secret_scanner.infrastructure.ml import stacking

    calls = []

    class Base:
        def __init__(self, ids):
            self.ids = set(ids)

        def predict_proba(self, x, **kwargs):
            assert not self.ids & set(x[:, 0])
            return np.column_stack([np.full(len(x), 0.8), np.full(len(x), 0.2)])

    def base_fit(x, y, config):
        calls.append(len(x))
        return Base(x[:, 0])

    class Head:
        @staticmethod
        def fit(x, y, config):
            return Head(x[:, 0])

        def __init__(self, ids):
            self.ids = set(ids)

        def predict(self, x):
            assert not self.ids & set(x[:, 0])
            return np.full(len(x), 0.4)

    class Meta:
        def __init__(self, **kwargs):
            pass

        def fit(self, x, y):
            assert np.all(x[:, 0] == 0.2) and np.all(x[:, 1] == 0.4)

    monkeypatch.setattr(stacking, "fit_a", base_fit)
    monkeypatch.setattr(stacking, "MLPHead", Head)
    monkeypatch.setitem(sys.modules, "catboost", SimpleNamespace(CatBoostClassifier=Meta))
    x = np.column_stack([np.arange(24), np.ones(24)])
    y = np.array([0, 1] * 12)
    groups = np.array([f"g{i // 4}" for i in range(24)])
    *_, audit = stacking.fit_stack(
        x, x, y, groups, np.array([str(i) for i in range(24)]), StackConfig()
    )
    assert calls[-1] == 24 and len(calls) == 4
    assert sum(len(f["predictions"]) for f in audit["folds"]) == 24
    for fold in audit["folds"]:
        assert not set(fold["train_groups"]) & set(fold["heldout_groups"])


def test_http_adapter_validates_result_and_sends_original_files(monkeypatch):
    import httpx

    from secret_scanner.application.errors import ScanUnavailableError
    from secret_scanner.domain.models import FileCoverage, ScanCoverage, ScanResult
    from secret_scanner.infrastructure.scanners import http

    req = request()
    result = ScanResult(
        request_id=req.request_id,
        status="completed",
        coverage=ScanCoverage(files=(FileCoverage(path="x.env", status="scanned"),)),
        duration_ms=1,
        backend=BackendIdentity(name="betterleaks", version="1.9.0", rules_version="native"),
    )
    captured = []

    def open_request(outgoing):
        captured.append(json.loads(outgoing.content))
        return httpx.Response(200, json=result.model_dump(mode="json"))

    adapter = http.HttpScannerBackend("http://127.0.0.1:8012", "betterleaks", "1.9.0")
    adapter.client.close()
    adapter.client = httpx.Client(
        base_url="http://test", transport=httpx.MockTransport(open_request)
    )
    assert adapter.scan(req) == result
    assert captured[0]["files"][0]["content"] == req.files[0].content.get_secret_value()
    result = result.model_copy(update={"request_id": "wrong"})
    with pytest.raises(ScanUnavailableError):
        adapter.scan(req)


def test_judged_quality_ignores_only_findings_that_cannot_change_counts():
    from test_extraction_training import sample

    from secret_scanner.infrastructure.ml.evaluation import end_to_end, overlap
    from secret_scanner.infrastructure.ml.judged_evaluation import judged_spans

    row = sample()
    source = SourceFile(
        path=row.path,
        content=SecretStr('password="Synthetic0123VeryLong" extra="UnjudgedSyntheticValue"'),
    )
    candidates = TextCandidateExtractor().extract(source)
    findings = [
        Finding(
            path=c.path,
            span=c.span,
            secret_type=CLASS_ORDER[1].secret_type,
            decision_source="model",
            score=0.9,
            reason_codes=("model_threshold",),
            fingerprint="hmac-sha256:t:" + "a" * 64,
        )
        for c in candidates
    ]
    spans = judged_spans([row])
    relevant = [f for f in findings if any(overlap(f.span, s) for s in spans)]
    full = end_to_end(findings, list(candidates), [row], 1, len(source.content.get_secret_value()))
    fast = end_to_end(relevant, list(candidates), [row], 1, len(source.content.get_secret_value()))
    for key in ["tp", "fp", "fn", "precision", "recall", "f2", "candidate_recall"]:
        assert full[key] == fast[key]
    assert full["unjudged"] > fast["unjudged"]


def test_promotion_smokes_explicit_version_and_records_previous(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    import mlflow

    from secret_scanner.infrastructure.ml.evaluation import PROTOCOL
    from secret_scanner.infrastructure.registry import promotion

    events = []
    aliases = {"champion": "1"}
    record = SimpleNamespace(
        status="READY",
        tags={
            "validation_run_id": "a" * 32,
            "snapshot_sha256": "b" * 64,
            "manifest_sha256": "d" * 64,
        },
        run_id="c" * 32,
    )
    validation = SimpleNamespace(
        data=SimpleNamespace(
            params={
                "split": "validation",
                "test_evaluated": "False",
                "training_run_id": record.run_id,
                "snapshot_sha256": record.tags["snapshot_sha256"],
                "bundle_sha256": record.tags["manifest_sha256"],
                "evaluator": PROTOCOL["version"],
                "bypass_enabled": "True",
                "threshold": "0.2",
            },
            metrics={"e2e_f2": 0.74, "e2e_peak_rss_mib": 1000, "e2e_runtime_seconds": 2},
        ),
        info=SimpleNamespace(run_id="a" * 32),
    )

    def load_version(tracking, name, version, path):
        events.append(("smoke", version))
        return {"bundle_sha256": "d" * 64, "threshold": 0.2}

    def set_alias(name, alias, version):
        events.append(("alias", version))
        aliases[alias] = version

    client = SimpleNamespace(
        get_model_version=lambda *a: record,
        get_run=lambda *a: validation,
        get_registered_model=lambda *a: SimpleNamespace(aliases=aliases),
        set_registered_model_alias=set_alias,
        get_model_version_by_alias=lambda *a: SimpleNamespace(version=aliases["champion"]),
    )
    monkeypatch.setattr(mlflow, "MlflowClient", lambda **k: client)
    monkeypatch.setattr(promotion, "load_version", load_version)
    monkeypatch.setattr(mlflow, "set_tracking_uri", lambda *a: None)
    monkeypatch.setattr(mlflow, "set_experiment", lambda *a: None)
    monkeypatch.setattr(mlflow, "set_tags", lambda *a: None)
    monkeypatch.setattr(mlflow, "log_dict", lambda audit, path: events.append(("audit", audit)))
    monkeypatch.setattr(
        mlflow,
        "start_run",
        lambda **k: nullcontext(SimpleNamespace(info=SimpleNamespace(run_id="e" * 32))),
    )
    result = promotion.promote(
        "http://127.0.0.1:5001", "family", "2", promotion.PromotionCriteria(), "resource_preference"
    )
    assert events[0] == ("smoke", "2") and events[-1] == ("alias", "2")
    assert result["previous_version"] == "1" and result["reason"] == "resource_preference"
    assert aliases["champion"] == "2"


def test_timeout_also_terminates_descendant_process(tmp_path, monkeypatch):
    scanner = process(tmp_path, timeout=0.2)
    marker = tmp_path / "unexpected-child-completion"
    child = tmp_path / "child.py"
    child.write_text(
        "import pathlib,time\ntime.sleep(0.7)\npathlib.Path(" + repr(str(marker)) + ").touch()"
    )
    parent = tmp_path / "parent.py"
    parent.write_text(
        "import subprocess,sys,time\nsubprocess.Popen([sys.executable, "
        + repr(str(child))
        + "])\ntime.sleep(10)"
    )
    monkeypatch.setattr(scanner, "command", lambda source, report: [sys.executable, str(parent)])
    assert scanner.scan(request()).status == "failed"
    time.sleep(0.8)
    assert not marker.exists()


def test_reduced_test_scope_is_reproducible_and_keeps_original_split(tmp_path):
    from test_extraction_training import sample

    from secret_scanner.infrastructure.ml.scope import ensure_test_subset

    rows = [sample(repo=f"r{i}", split="test", dedup_group="shared") for i in range(100)]
    rows.append(sample(repo="validation", split="validation"))
    files = {r.path: 'password="SyntheticValueOnly1234"' for r in rows}
    first = ensure_test_subset(tmp_path / "a.json", rows, files, "a" * 64, "b" * 64, 0.05)
    altered = [r.model_copy(update={"binary_label": not r.binary_label}) for r in rows]
    second = ensure_test_subset(tmp_path / "b.json", altered, files, "a" * 64, "b" * 64, 0.05)
    assert first.paths == second.paths and len(first.paths) == 5
    assert len(first.profile_paths) == 4 and set(first.profile_paths) <= set(first.paths)
    assert "validation/a.env" not in first.paths
    assert all(r.split == "test" and r.dedup_group == "shared" for r in rows[:-1])
    with pytest.raises(ValueError, match="test_subset_mismatch"):
        ensure_test_subset(tmp_path / "a.json", rows, files, "c" * 64, "b" * 64, 0.05)


def test_credsweeper_uses_supported_pinned_cli_flags(tmp_path):
    command = process(tmp_path, backend="credsweeper").command(tmp_path, tmp_path / "report.json")
    assert "--no-stdout" in command and "--no-banner" not in command
    assert "--ml_providers" in command and "CPUExecutionProvider" in command


def test_native_temp_home_stays_short_for_macos_unix_sockets(tmp_path, monkeypatch):
    scanner = process(tmp_path)
    metadata = tmp_path / "length.txt"
    script = tmp_path / "report.py"
    script.write_text(
        "import os,pathlib,sys\npathlib.Path(sys.argv[1]).write_text('[]')\n"
        + "pathlib.Path("
        + repr(str(metadata))
        + ").write_text(str(len(os.environ['TMPDIR'])))"
    )
    monkeypatch.setattr(
        scanner, "command", lambda source, report: [sys.executable, str(script), str(report)]
    )
    assert scanner.scan(request()).status == "completed"
    assert int(metadata.read_text()) < 64


def test_betterleaks_rejects_ambiguous_secret_span(tmp_path):
    req = ScanRequest(
        request_id="ambiguous", files=(SourceFile(path="x.env", content=SecretStr("token=token")),)
    )
    (tmp_path / "x.env").write_text("token=token")
    payload = json.dumps(
        [
            {
                "RuleID": "fixture",
                "File": str(tmp_path / "x.env"),
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 1,
                "EndColumn": 11,
                "Match": "token=token",
                "Secret": "token",
            }
        ]
    ).encode()
    with pytest.raises(ValueError, match="native_transformed_span_unsupported"):
        report_findings(
            payload,
            "betterleaks",
            req,
            tmp_path,
            Fingerprinter(SecretStr("s" * 32), "t"),
            frozenset({"fixture"}),
        )
