import json
from uuid import UUID

import pytest
from pydantic import ValidationError

from project_review import models as m
from project_review.application.ports import ReviewReportUnavailableError

DIGEST = "a" * 64
SCAN = m.ScanRef(
    project_id="demo",
    run_id=UUID(int=1),
    snapshot_id=DIGEST,
    profile_id="project-analysis",
    profile_version=1,
)
FINDING = m.FindingRef(execution_id=UUID(int=2), result_id=UUID(int=3), finding_id=UUID(int=4))
EXCERPT = m.ExcerptRef(finding_ref=FINDING, path="containers/Dockerfile", start_line=2, end_line=3)
LIMITATION = "inline_suppressions_unobservable"


@pytest.fixture
def report() -> m.ReviewReport:
    finding = m.ReviewFinding(
        ref=FINDING,
        rule_id="DS-0002",
        severity="high",
        location=m.FileLocation(path=EXCERPT.path, start_line=2, end_line=3),
    )
    config = m.ReviewExecution(
        execution_id=FINDING.execution_id,
        result_id=FINDING.result_id,
        attempt_id=UUID(int=5),
        analyzer_key="trivy.config.v0.77.0.embedded.v1",
        target_id=DIGEST,
        target=m.SourceTreeTarget(),
        outcome="partial",
        reason_code=LIMITATION,
        coverage=m.Coverage(
            unit="file", expected=1, checked=1, failed=0, skipped=0, limitations=(LIMITATION,)
        ),
        findings=(finding,),
        provenance=(m.ComponentVersion(kind="tool", name="trivy", version="0.77.0"),),
    )
    return m.ReviewReport(
        scan=SCAN,
        outcome="partial",
        executions=(config,),
        omissions=(
            m.PlanOmission(
                step_key="oci-image",
                target_kind="oci_image",
                requirement="required",
                reason_code="image_missing",
            ),
        ),
    )


def test_config_partial_and_metadata_only_input_round_trip(report: m.ReviewReport) -> None:
    restored = m.ReviewReport.model_validate_json(report.model_dump_json())
    assert restored == report
    (config,) = restored.executions
    assert (config.outcome, config.reason_code) == ("partial", LIMITATION)
    assert config.coverage.has_full_counts and config.coverage.limitations == (LIMITATION,)
    review = m.ReviewInput(review_id=UUID(int=6), report=restored, workflow_version=1)
    assert review.data_mode == "metadata_only"
    approved = m.ReviewInput.model_validate(
        review.model_dump() | {"data_mode": "approved_excerpts"}
    )
    assert approved.data_mode == "approved_excerpts"


@pytest.mark.parametrize(
    ("field", "limit"), [("title", 160), ("description", 1200), ("remediation", 400)]
)
def test_context_limits_use_normalized_character_count(
    report: m.ReviewReport, field: str, limit: int
) -> None:
    finding = report.executions[0].findings[0].model_dump(mode="json")
    assert "context" not in finding
    text = "é" * (limit - 2) + "\n" + "é"
    payload = finding | {
        "context": {"origin": "rule_bundle", field: "  " + text.replace("\n", "\r\n") + "  "}
    }
    parsed = m.ReviewFinding.model_validate_json(json.dumps(payload))

    assert parsed.ref == FINDING
    assert parsed.model_dump(mode="json") == finding | {
        "context": {"origin": "rule_bundle", field: text}
    }
    assert m.ReviewFinding.model_validate_json(parsed.model_dump_json()) == parsed

    too_long = finding | {"context": {"origin": "rule_bundle", field: text + "é"}}
    assert (
        m.ReviewFinding.model_validate_json(json.dumps(too_long)).model_dump(mode="json") == finding
    )


@pytest.mark.parametrize(
    "value", ["", "  ", 42, False, [], "text\t", "text\r", "x\x7f", "x\u0085", "x\u202e"]
)
def test_invalid_context_description_does_not_invalidate_finding(
    report: m.ReviewReport, value: object
) -> None:
    finding = report.executions[0].findings[0].model_dump()
    context = {"origin": "scanner_rule", "title": "Fixture rule", "description": value}
    parsed = m.ReviewFinding.model_validate(finding | {"context": context})

    assert parsed.model_dump() == finding | {
        "context": {"origin": "scanner_rule", "title": "Fixture rule"}
    }


def test_context_requires_text_and_rejects_unknown_fields(report: m.ReviewReport) -> None:
    with pytest.raises(ValidationError, match="empty_finding_context"):
        m.FindingContext(origin="scanner_advisory")

    finding = report.executions[0].findings[0].model_dump()
    with pytest.raises(ValidationError, match="extra_forbidden") as exc:
        m.ReviewFinding.model_validate(
            finding | {"context": {"origin": "scanner_advisory", "raw_output": "private-fixture"}}
        )
    assert exc.value.errors(include_input=False)[0]["loc"] == ("context", "raw_output")
    assert "private-fixture" not in str(exc.value)


@pytest.mark.parametrize("outcome", ["completed", "skipped", "failed"])
def test_other_scan_outcomes_survive_projection(report: m.ReviewReport, outcome: str) -> None:
    payload = report.executions[0].model_dump() | {
        "outcome": outcome,
        "findings": (),
        "reason_code": None if outcome == "completed" else "tool_unavailable",
        "coverage": {
            "unit": "file",
            "expected": 1,
            "checked": int(outcome == "completed"),
            "skipped": int(outcome == "skipped"),
            "failed": int(outcome == "failed"),
        },
    }
    projected = m.ReviewReport.model_validate(
        report.model_dump() | {"outcome": outcome, "executions": (payload,)}
    )
    assert projected.executions[0].outcome == projected.outcome == outcome


def test_result_and_role_provenance_round_trip(report: m.ReviewReport) -> None:
    verifier = m.RoleProvenance(
        role="evidence_verifier",
        prompt_version=1,
        provider="openrouter",
        requested_model_id="vendor/model-a:free",
        reported_model_id="vendor/model-a",
    )
    writer = m.RoleProvenance(
        role="recommendation_writer",
        prompt_version=2,
        provider="education_gateway",
        requested_model_id="model-b",
    )
    verdict = m.EvidenceVerdict(
        group_id="g1",
        verdict="supported",
        rationale="Confirmed by metadata",
        finding_refs=(FINDING,),
        excerpt_refs=(EXCERPT,),
    )
    action = m.Recommendation(
        group_id="g1",
        action="Review the container user",
        finding_refs=(FINDING,),
        priority="high",
        rationale="Container runs as root",
    )
    result = m.ReviewResult(
        review_id=UUID(int=6),
        scan=SCAN,
        workflow_version=1,
        coverage_summary=m.ReviewCoverageSummary.from_report(report),
        verdicts=(verdict,),
        recommendations=(action,),
        processed_groups=("g1",),
        over_budget_groups=("g2",),
        role_provenance=(
            verifier,
            writer,
            writer.model_copy(update={"reported_model_id": "model-b"}),
        ),
    )
    assert m.ReviewResult.model_validate_json(result.model_dump_json()) == result
    assert result.schema_version == 1
    for role in result.role_provenance:
        assert m.RoleProvenance.model_validate_json(role.model_dump_json()) == role
    assert writer.reported_model_id is None
    with pytest.raises(ValidationError, match="duplicate_role_provenance"):
        m.ReviewResult.model_validate(result.model_dump() | {"role_provenance": (writer, writer)})
    with pytest.raises(ValidationError, match="inconsistent_role_provenance"):
        m.ReviewResult.model_validate(
            result.model_dump()
            | {"role_provenance": (writer, writer.model_copy(update={"prompt_version": 3}))}
        )
    for invalid in (True, 0, 2):
        with pytest.raises(ValidationError):
            m.ReviewResult.model_validate(result.model_dump() | {"schema_version": invalid})


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/absolute/file",
        "../file",
        "src/./file",
        "src//file",
        "C:/file",
        "src\\file",
        "src/\x00file",
    ],
)
def test_relative_paths_reject_unsafe_forms(path: str) -> None:
    with pytest.raises(ValidationError):
        m.ExcerptRef.model_validate(EXCERPT.model_dump() | {"path": path})
    with pytest.raises(ValidationError):
        m.FileLocation(path=path)
    with pytest.raises(ValidationError):
        m.SourceTreeTarget(root=path)
    with pytest.raises(ValidationError):
        m.VulnerabilityDetails(lockfile_path=path)


@pytest.mark.parametrize(("start", "end"), [(0, 1), (2, 1), (1, -2), (True, 2)])
def test_line_ranges_require_ordered_positive_integers(start: int, end: int) -> None:
    with pytest.raises(ValidationError):
        m.ExcerptRef(finding_ref=FINDING, path="a.py", start_line=start, end_line=end)
    with pytest.raises(ValidationError):
        m.FileLocation(path="a.py", start_line=start, end_line=end)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("profile_version", 0),
        ("profile_version", "1"),
        ("snapshot_id", "a" * 63),
        ("snapshot_id", "A" * 64),
        ("snapshot_id", "sha256:" + DIGEST),
    ],
)
def test_scan_ref_rejects_invalid_identity(field: str, value: str | int) -> None:
    with pytest.raises(ValidationError):
        m.ScanRef.model_validate(SCAN.model_dump() | {field: value})


def test_raw_text_is_only_accepted_by_transient_excerpt(report: m.ReviewReport) -> None:
    marker = "private-fixture-content"
    transient = m.SourceExcerpt(ref=EXCERPT, text=marker)
    assert transient.text == marker and marker not in repr(transient)
    for model, payload in (
        (m.ExcerptRef, EXCERPT.model_dump()),
        (m.ReviewReport, report.model_dump()),
        (m.ReviewFinding, report.executions[0].findings[0].model_dump()),
    ):
        with pytest.raises(ValidationError, match="extra_forbidden") as exc:
            model.model_validate(payload | {"text": marker})
        assert marker not in str(exc.value)
    payload = json.loads(report.model_dump_json())
    payload["executions"][0]["provenance"][0]["raw_request"] = marker
    with pytest.raises(ValidationError, match="extra_forbidden") as exc:
        m.ReviewReport.model_validate_json(json.dumps(payload))
    assert marker not in str(exc.value)
    assert str(ReviewReportUnavailableError()) == "review_report_unavailable"


@pytest.mark.parametrize("field", ["api_key", "url", "request"])
def test_role_provenance_rejects_provider_configuration(field: str) -> None:
    with pytest.raises(ValidationError, match="extra_forbidden"):
        m.RoleProvenance.model_validate(
            {
                "role": "recommendation_writer",
                "prompt_version": 1,
                "provider": "education_gateway",
                "requested_model_id": "model-b",
                field: "private-fixture-content",
            }
        )


def test_supply_chain_targets_and_locations_round_trip(report: m.ReviewReport) -> None:
    platform = m.OciPlatform(os="linux", architecture="arm64")
    image = m.OciImageTarget(
        image=m.OciImageRef(reference="test/app@sha256:" + DIGEST), platform=platform
    )
    sbom = m.SbomTarget(media_type="application/vnd.cyclonedx+json", blob_sha256=DIGEST)
    package = m.PackageLocation(name="demo", version="1", purl="pkg:npm/demo@1")
    executions = []
    for index, (target, location, analyzer) in enumerate(
        (
            (sbom, package, "grype-sbom"),
            (image, m.ImageLocation(layer_digest=DIGEST), "trivy-image"),
        )
    ):
        ref = m.FindingRef(
            execution_id=UUID(int=10 + index),
            result_id=UUID(int=20 + index),
            finding_id=UUID(int=30 + index),
        )
        finding = m.ReviewFinding(
            ref=ref,
            rule_id="fixture-1",
            severity="low",
            location=location,
            vulnerability=m.VulnerabilityDetails(fixed_versions=("2",)),
        )
        executions.append(
            m.ReviewExecution(
                execution_id=ref.execution_id,
                result_id=ref.result_id,
                attempt_id=UUID(int=40 + index),
                analyzer_key=analyzer,
                target_id=DIGEST,
                target=target,
                outcome="completed",
                coverage=m.Coverage(
                    unit="image" if target == image else "component",
                    expected=1,
                    checked=1,
                    skipped=0,
                    failed=0,
                ),
                findings=(finding,),
                scanned_image=m.ScannedImage(
                    upstream_manifest_digest="sha256:" + DIGEST,
                    local_manifest_digest="sha256:" + DIGEST,
                    platform=platform,
                )
                if target == image
                else None,
            )
        )
    combined = m.ReviewReport(
        scan=SCAN, outcome="partial", executions=(*report.executions, *executions)
    )
    restored = m.ReviewReport.model_validate_json(combined.model_dump_json())
    assert restored == combined
    assert [execution.target.kind for execution in restored.executions] == [
        "source_tree",
        "sbom",
        "oci_image",
    ]
