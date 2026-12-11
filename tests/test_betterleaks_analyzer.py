import asyncio
import json
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from secret_scanner.application.errors import ScanContractError, ScanUnavailableError
from secret_scanner.application.ports.scanning import SecretScanClient
from secret_scanner.application.results import scan_result
from secret_scanner.domain.models import MAX_FILE_BYTES, BackendIdentity, FileCoverage
from secret_scanner.domain.models import Finding as NativeFinding
from secret_scanner.infrastructure.clients.http import request_payload

from agenticsec.application.ports.project_execution import ClaimedExecution, ExecutionStore
from agenticsec.application.ports.project_scan import SnapshotReader, TransientAnalysisError
from agenticsec.infrastructure.analyzers import betterleaks
from agenticsec.infrastructure.analyzers.betterleaks import BetterleaksAnalyzer
from agenticsec.project_inputs.store import SnapshotIntegrityError
from agenticsec.project_runs.jobs import AnalyzerJob, CheckKind, WorkerPool
from agenticsec.project_runs.outbox import ProjectJobMessage
from agenticsec.project_runs.results import Coverage, FileLocation, FindingContext, matches_job
from agenticsec.project_runs.targets import SourceTreeTarget, target_id
from agenticsec.services.project_worker import ProjectWorker
from tests.test_analyzer_workspace import FakeSnapshot

CATALOG = (
    Path(__file__).resolve().parents[1]
    / "services/secret-scanner/scanners/betterleaks-catalog.json"
)
RULES = CATALOG.with_name("betterleaks.toml")
IDENTITY = BackendIdentity(name="betterleaks", version="1.9.0", rules_version="native-1.9.0")
FINGERPRINT = "hmac-sha256:test:" + "b" * 64
MARKER = "SYNTHETIC-SOURCE-MARKER"
SYNTHETIC_VALUE = "synthetic-secret-value"


def make_job(snapshot, *, root=None, timeout=10):
    target = SourceTreeTarget(root=root)
    return AnalyzerJob(
        project_id="demo",
        run_id=uuid4(),
        execution_id=uuid4(),
        snapshot_id=snapshot.manifest.snapshot_id,
        profile_id="test",
        profile_version=1,
        step_key="secrets",
        analyzer_key="betterleaks",
        check_kind=CheckKind.secrets,
        worker_pool=WorkerPool.secret,
        target_id=target_id(target),
        target=target,
        timeout_seconds=timeout,
    )


def finding(path, *, rule="github-pat", end_column=2):
    return NativeFinding.model_validate(
        {
            "path": path,
            "span": {"start": {"line": 1, "column": 1}, "end": {"line": 1, "column": end_column}},
            "secret_type": None,
            "decision_source": "external_scanner",
            "reason_codes": ["rule_match"],
            "fingerprint": FINGERPRINT,
            "native": {"backend": "betterleaks", "rule_id": rule},
        }
    )


def response(request, *, rows=None, findings=(), identity=IDENTITY):
    if rows is None:
        rows = [FileCoverage(path=f.path, status="scanned") for f in request.files]
    return scan_result(request.request_id, tuple(rows), findings, identity, 0)


@pytest.fixture
def client():
    fake = AsyncMock(spec=SecretScanClient)
    fake.scan.side_effect = response
    return fake


async def analyze(snapshot, client, **job_options):
    job = make_job(snapshot, **job_options)
    return await BetterleaksAnalyzer(client, catalog_path=CATALOG, rules_path=RULES).analyze(
        job, snapshot, attempt_id=uuid4(), result_id=uuid4()
    )


@pytest.mark.parametrize(
    ("count", "size", "batch_sizes"), [(101, 2, [100, 1]), (9, MAX_FILE_BYTES, [8, 1])]
)
async def test_clean_batches_are_bounded_ordered_and_scoped(client, count, size, batch_sizes):
    paths = [f"src/{n:03}" for n in range(count)]
    snapshot = FakeSnapshot(
        {"src-other/z": b"outside", **{p: b"x" * size for p in reversed(paths)}}
    )
    reads_on_dispatch = []

    def clean(request):
        reads_on_dispatch.append(len(snapshot.reads))
        return response(request)

    client.scan.side_effect = clean
    result = await analyze(snapshot, client, root="src")
    requests = [call.args[0] for call in client.scan.await_args_list]
    assert [len(r.files) for r in requests] == batch_sizes
    assert reads_on_dispatch == [batch_sizes[0], count]
    assert [f.path for r in requests for f in r.files] == paths
    assert len({r.request_id for r in requests}) == len(requests)
    assert result.outcome == "completed" and not result.findings
    assert result.coverage == Coverage(
        unit="file", expected=count, checked=count, failed=0, skipped=0
    )
    assert [(p.kind, p.version) for p in result.provenance] == [
        ("tool", "1.9.0"),
        ("rules", "native-1.9.0"),
    ]


async def test_http_size_limit_counts_actual_escaped_utf8_payload(client, monkeypatch):
    snapshot = FakeSnapshot({"é/a": b"\x01" * 20, "é/b": b"\x01" * 20, "é/c": b"\x01" * 60})
    monkeypatch.setattr(betterleaks, "MAX_BODY_BYTES", 300)
    result = await analyze(snapshot, client)
    batches = [call.args[0] for call in client.scan.await_args_list]
    assert [[f.path for f in r.files] for r in batches] == [["é/a"], ["é/b"]]
    for request in batches:
        assert (
            len(httpx.Request("POST", "http://test", json=request_payload(request)).content) <= 300
        )
    assert result.outcome == "partial"
    assert result.coverage == Coverage(
        unit="file", expected=3, checked=2, skipped=1, failed=0, reason_codes=("resource_limit",)
    )


@pytest.mark.parametrize("with_clean", [True, False])
async def test_input_exclusions_are_counted_once(client, with_clean):
    files = {"large": b"x" * (MAX_FILE_BYTES + 1), "utf8": b"\xff", "nul": b"x\x00"}
    if with_clean:
        files["valid"] = b"clean"
    snapshot = FakeSnapshot(files)
    result = await analyze(snapshot, client)
    assert len(snapshot.reads) == len(files) - 1
    assert client.scan.await_count == int(with_clean)
    assert result.outcome == "partial"
    assert result.coverage == Coverage(
        unit="file",
        expected=len(files),
        checked=int(with_clean),
        skipped=3,
        failed=0,
        reason_codes=("file_too_large", "invalid_utf8", "nul_in_source"),
    )


async def test_partial_keeps_confirmed_finding_without_source_or_fingerprint(client, caplog):
    snapshot = FakeSnapshot({p: f"{MARKER}={SYNTHETIC_VALUE}".encode() for p in ("a", "b", "c")})
    rows = (
        FileCoverage(path="a", status="scanned"),
        FileCoverage(path="b", status="skipped", reason="unsupported_type"),
        FileCoverage(path="c", status="failed", reason="backend_error"),
    )
    client.scan.side_effect = lambda r: response(r, rows=rows, findings=(finding("a"),))
    result = await analyze(snapshot, client)
    assert result.outcome == "partial"
    assert result.coverage == Coverage(
        unit="file",
        expected=3,
        checked=1,
        skipped=1,
        failed=1,
        reason_codes=("backend_error", "unsupported_type"),
    )
    (item,) = result.findings
    assert (item.rule_id, item.severity, item.location) == (
        "github-pat",
        "unknown",
        FileLocation(path="a", start_line=1, end_line=1),
    )
    assert item.context == FindingContext(
        origin="rule_bundle",
        description=(
            "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized "
            "repository access and sensitive content exposure."
        ),
    )
    assert item.finding_id.version == 4 and not result.artifacts
    for private in (MARKER, SYNTHETIC_VALUE, FINGERPRINT, "redacted_value"):
        assert private not in result.model_dump_json() and private not in caplog.text


@pytest.mark.parametrize(
    "fault",
    [
        "request_id",
        "missing",
        "duplicate",
        "backend",
        "version",
        "rules_version",
        "coordinates",
        "unconfirmed_finding",
        "unknown_rule",
        "contract",
    ],
)
async def test_rejects_untrustworthy_batch_atomically(client, fault):
    snapshot = FakeSnapshot({"a": b"hello", "b": b"world"})

    def invalid(r):
        first = finding("a")
        valid = response(r, findings=(first,))
        rows = valid.coverage.files
        if fault == "request_id":
            return valid.model_copy(update={"request_id": "other"})
        if fault == "missing":
            return response(r, rows=rows[:1], findings=(first,))
        if fault == "duplicate":
            return valid.model_copy(
                update={"coverage": valid.coverage.model_copy(update={"files": (*rows, rows[0])})}
            )
        if fault == "backend":
            return response(
                r,
                identity=BackendIdentity(
                    name="custom", version="1.9.0", rules_version="native-1.9.0"
                ),
            )
        if fault in {"version", "rules_version"}:
            return response(r, identity=IDENTITY.model_copy(update={fault: "other"}))
        if fault == "unconfirmed_finding":
            partial = response(
                r, rows=(rows[0], FileCoverage(path="b", status="failed", reason="timeout"))
            )
            return partial.model_copy(update={"findings": (first, finding("b"))})
        if fault == "contract":
            raise ScanContractError
        last = finding("b", end_column=40) if fault == "coordinates" else finding("b", rule=MARKER)
        return response(r, findings=(first, last))

    client.scan.side_effect = invalid
    result = await analyze(snapshot, client)
    assert result.outcome == "failed" and not result.findings
    assert result.coverage == Coverage(
        unit="file",
        expected=2,
        checked=0,
        skipped=0,
        failed=2,
        reason_codes=("invalid_scanner_response",),
    )
    assert MARKER not in result.model_dump_json()


@pytest.mark.parametrize("corruption", ["wrong_bytes", "reader_error"])
async def test_snapshot_integrity_is_an_input_error(client, corruption):
    snapshot = FakeSnapshot({"a": b"original"})
    if corruption == "reader_error":
        snapshot.read_blob = AsyncMock(side_effect=SnapshotIntegrityError(MARKER))
    else:
        snapshot.blobs[snapshot.manifest.files[0].blob.sha256] = b"tampered"
    with pytest.raises(ValueError, match=r"^snapshot_integrity_error$"):
        await analyze(snapshot, client)
    client.scan.assert_not_awaited()


async def test_foreign_snapshot_fails_before_read_or_dispatch(client):
    snapshot = FakeSnapshot({"a": b"data"})
    job = make_job(FakeSnapshot({"a": b"different"}))
    adapter = BetterleaksAnalyzer(client, catalog_path=CATALOG, rules_path=RULES)
    with pytest.raises(ValueError, match="betterleaks_snapshot_mismatch"):
        await adapter.analyze(job, snapshot, attempt_id=uuid4(), result_id=uuid4())
    assert not snapshot.reads
    client.scan.assert_not_awaited()


async def test_empty_scope_does_not_dispatch(client):
    snapshot = FakeSnapshot({"other/a": b"data"})
    result = await analyze(snapshot, client, root="src")
    assert result.outcome == "skipped"
    assert result.coverage == Coverage(unit="file", expected=0, checked=0, skipped=0, failed=0)
    assert not snapshot.reads
    client.scan.assert_not_awaited()


async def test_transport_before_first_accepted_batch_retries(client):
    client.scan.side_effect = ScanUnavailableError()
    with pytest.raises(TransientAnalysisError, match=r"^betterleaks_unavailable$"):
        await analyze(FakeSnapshot({"a": b"data"}), client)


@pytest.mark.parametrize("failure", ["deadline", "transport", "invalid"])
async def test_failure_after_progress_preserves_first_batch_and_finding(client, failure):
    snapshot = FakeSnapshot({f"f{n:03}": b"test" for n in range(201)})
    cancelled = asyncio.Event()

    async def scan(request):
        if request.files[0].path == "f000":
            return response(request, findings=(finding("f000"),))
        if failure == "transport":
            raise ScanUnavailableError
        if failure == "invalid":
            if request.files[0].path == "f200":
                return response(request)
            raise ScanContractError
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    client.scan.side_effect = scan
    async with asyncio.timeout(4):
        result = await analyze(snapshot, client, timeout=1 if failure == "deadline" else 10)
    assert cancelled.is_set() == (failure == "deadline")
    checked = 101 if failure == "invalid" else 100
    reason = {
        "invalid": "invalid_scanner_response",
        "transport": "backend_unavailable",
        "deadline": "timeout",
    }[failure]
    assert result.outcome == "partial"
    assert result.coverage == Coverage(
        unit="file",
        expected=201,
        checked=checked,
        skipped=0,
        failed=201 - checked,
        reason_codes=(reason,),
    )
    (item,) = result.findings
    assert item.location.path == "f000"


def test_rejects_unpinned_catalog(client, tmp_path):
    catalog = tmp_path / "catalog.json"
    catalog.write_text('{"backend":"betterleaks","version":"1.9.0","rules":["untrusted"]}')
    with pytest.raises(ValueError, match="betterleaks_catalog_mismatch"):
        BetterleaksAnalyzer(client, catalog_path=catalog, rules_path=RULES)


def test_rejects_rules_digest_mismatch_before_parsing(client, tmp_path) -> None:
    rules = tmp_path / "betterleaks.toml"
    rules.write_bytes(f"[{MARKER}".encode())
    with pytest.raises(ValueError, match=r"^betterleaks_rules_mismatch$") as exc:
        BetterleaksAnalyzer(client, catalog_path=CATALOG, rules_path=rules)
    assert MARKER not in str(exc.value)
    client.scan.assert_not_awaited()


def _pin_test_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> tuple[Path, Path]:
    content = text.encode()
    rules = tmp_path / "betterleaks.toml"
    rules.write_bytes(content)
    catalog = tmp_path / "catalog.json"
    document = json.loads(CATALOG.read_bytes())
    document["coverage"]["source_sha256"] = sha256(content).hexdigest()
    catalog_bytes = json.dumps(document).encode()
    catalog.write_bytes(catalog_bytes)
    monkeypatch.setattr(betterleaks, "_CATALOG_SHA256", sha256(catalog_bytes).hexdigest())
    return catalog, rules


@pytest.mark.parametrize(
    "text",
    [f"[{MARKER}", f'rules = "{MARKER}"', f'rules = ["{MARKER}"]', "[[rules]]\nid = 42"],
)
def test_invalid_pinned_rules_have_a_safe_error(client, tmp_path, monkeypatch, text: str) -> None:
    catalog, rules = _pin_test_rules(tmp_path, monkeypatch, text)
    with pytest.raises(ValueError, match=r"^invalid_betterleaks_rules$") as exc:
        BetterleaksAnalyzer(client, catalog_path=catalog, rules_path=rules)
    assert MARKER not in str(exc.value)
    client.scan.assert_not_awaited()


def test_rejects_ambiguous_rule_id_even_when_one_description_is_missing(
    client, tmp_path, monkeypatch
):
    text = f'[[rules]]\nid = "github-pat"\n[[rules]]\nid = "github-pat"\ndescription = "{MARKER}"\n'
    catalog, rules = _pin_test_rules(tmp_path, monkeypatch, text)
    with pytest.raises(ValueError, match=r"^duplicate_betterleaks_rule$") as exc:
        BetterleaksAnalyzer(client, catalog_path=catalog, rules_path=rules)
    assert MARKER not in str(exc.value)
    client.scan.assert_not_awaited()


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("", None),
        ('description = "  "\n', None),
        ("description = 42\n", None),
        ('description = "private\\ttext"\n', None),
        (f'description = "{"é" * 1201}"\n', None),
        ('description = "  First\\r\\nSecond  "\n', "First\nSecond"),
    ],
)
async def test_optional_rule_description_does_not_change_finding(
    client, tmp_path, monkeypatch, field: str, expected: str | None
) -> None:
    text = f'[[rules]]\nid = "github-pat"\n{field}'
    catalog, rules = _pin_test_rules(tmp_path, monkeypatch, text)
    adapter = BetterleaksAnalyzer(client, catalog_path=catalog, rules_path=rules)
    # The adapter uses the verified in-memory description after startup.
    rules.write_text(MARKER)
    snapshot = FakeSnapshot({"a": b"demo"})
    client.scan.side_effect = lambda request: response(request, findings=(finding("a"),))
    finding_id = uuid4()
    monkeypatch.setattr(betterleaks, "uuid4", lambda: finding_id)
    result = await adapter.analyze(
        make_job(snapshot), snapshot, attempt_id=uuid4(), result_id=uuid4()
    )

    assert result.outcome == "completed" and result.coverage.checked == 1
    (item,) = result.findings
    assert item.finding_id == finding_id
    assert item.rule_id == "github-pat"
    assert item.location == FileLocation(path="a", start_line=1, end_line=1)
    if expected is None:
        assert item.context is None and "context" not in item.model_dump()
    else:
        assert item.context == FindingContext(origin="rule_bundle", description=expected)


async def test_worker_persists_result_matching_claim(client):
    snapshot = FakeSnapshot({"a": b"test"})
    job = make_job(snapshot)
    claim = ClaimedExecution(job=job, attempt_id=uuid4(), result_id=uuid4(), lease_token=uuid4())
    store = AsyncMock(spec=ExecutionStore)
    store.claim.return_value = claim
    store.complete.return_value = "finished"
    reader = AsyncMock(spec=SnapshotReader)
    reader.open.return_value = snapshot
    worker = ProjectWorker(
        store,
        reader,
        {job.analyzer_key: BetterleaksAnalyzer(client, catalog_path=CATALOG, rules_path=RULES)},
        WorkerPool.secret,
        renew_interval=timedelta(seconds=5),
        retry_delay=timedelta(seconds=1),
    )
    message = ProjectJobMessage(execution_id=job.execution_id, dispatch_generation=1)
    assert await worker.handle(message) == "ack"
    reader.open.assert_awaited_once_with(job.project_id, job.snapshot_id)
    store.complete.assert_awaited_once()
    execution_id, lease_token, saved = store.complete.await_args.args
    assert (execution_id, lease_token) == (job.execution_id, claim.lease_token)
    assert matches_job(saved, job, claim.attempt_id, claim.result_id)
    assert saved.outcome == "completed" and saved.coverage.checked == saved.coverage.expected == 1
