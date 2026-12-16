import json
from uuid import UUID

import pytest
from pydantic import ConfigDict, TypeAdapter, ValidationError

from project_review import models as m
from project_review.application.grouping import group_findings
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
RESULT_PAYLOAD = TypeAdapter(m.ReviewResultPayload)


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
    assert RESULT_PAYLOAD.validate_json(result.model_dump_json()) == result
    assert (
        RESULT_PAYLOAD.validate_json(result.model_dump_json(exclude={"schema_version"})) == result
    )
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
    for invalid in (True, 0, 2, "1", 1.0):
        with pytest.raises(ValidationError):
            m.ReviewResult.model_validate(result.model_dump() | {"schema_version": invalid})


SUPPORTED = m.AssessedFinding(
    finding_ref=FINDING,
    verdict="supported",
    rationale="Confirmed by source",
    evidence_kind="source_excerpt",
    excerpt_ref=EXCERPT,
)
SECOND = FINDING.model_copy(update={"finding_id": UUID(int=7)})
INCONCLUSIVE = m.AssessedFinding(
    finding_ref=SECOND,
    verdict="insufficient_evidence",
    rationale="Version alone is inconclusive",
    evidence_kind="package_metadata",
)
NO_CONTEXT = m.InsufficientContextFinding(
    finding_ref=FINDING.model_copy(update={"finding_id": UUID(int=8)}),
    reason="source_file_unavailable",
)
STOPPED = m.UnprocessedFinding(
    finding_ref=FINDING.model_copy(update={"finding_id": UUID(int=9)}),
    reason="review_deadline_exhausted",
)
GAP = m.UnprocessedRecommendation(finding_ref=FINDING, reason="review_token_budget_exhausted")


@pytest.fixture
def result_v2(report: m.ReviewReport) -> m.ReviewResultV2:
    action = m.Recommendation(
        group_id="g1",
        action="Set the container user",
        priority="high",
        rationale="Container runs as root",
        finding_refs=(FINDING,),
        excerpt_refs=(EXCERPT,),
    )
    return m.ReviewResultV2(
        schema_version=2,
        workflow_version=2,
        review_id=UUID(int=6),
        scan=SCAN,
        coverage_summary=m.ReviewCoverageSummary.from_report(report),
        batches=(m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=(SUPPORTED,)),),
        recommendations=(action,),
        recommendation_gaps=(),
        over_budget_groups=(),
        role_provenance=(),
        outcome="completed",
    )


def test_v2_mixed_batch_preserves_order_verdicts_and_machine_reasons(
    result_v2: m.ReviewResultV2,
) -> None:
    items = (NO_CONTEXT, SUPPORTED, STOPPED, INCONCLUSIVE)
    batch = m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=items)
    result = m.ReviewResultV2.model_validate(
        result_v2.model_dump() | {"batches": (batch,), "outcome": "partial"}
    )
    raw = result.model_dump_json()
    restored = RESULT_PAYLOAD.validate_json(raw)
    assert isinstance(restored, m.ReviewResultV2) and restored == result
    assert restored.batches[0].assessments == items
    missing, supported, stopped, inconclusive = json.loads(raw)["batches"][0]["assessments"]
    assert missing == {
        "status": "insufficient_context",
        "finding_ref": NO_CONTEXT.finding_ref.model_dump(mode="json"),
        "reason": "source_file_unavailable",
    }
    assert supported["excerpt_ref"] == EXCERPT.model_dump(mode="json")
    assert stopped == {
        "status": "not_processed",
        "finding_ref": STOPPED.finding_ref.model_dump(mode="json"),
        "reason": "review_deadline_exhausted",
    }
    assert inconclusive["status"] == "assessed"
    assert inconclusive["verdict"] == "insufficient_evidence"
    assert "excerpt_ref" not in inconclusive and "reason" not in inconclusive


def test_v2_batch_uses_original_representative_of_exact_duplicates(report: m.ReviewReport) -> None:
    (execution,) = report.executions
    (finding,) = execution.findings
    duplicate = finding.model_copy(update={"ref": SECOND})
    execution = execution.model_copy(update={"findings": (duplicate, finding)})
    (group,) = group_findings(report.model_copy(update={"executions": (execution,)}))
    batch = m.ReviewBatchResult(
        group_id=group.group_id,
        batch_index=1,
        assessments=tuple(
            m.UnprocessedFinding(finding_ref=row.ref, reason="review_request_budget_exhausted")
            for row in group.findings
        ),
    )
    assert group.source_refs == (FINDING, SECOND)
    assert tuple(item.finding_ref for item in batch.assessments) == (FINDING,)
    with pytest.raises(ValidationError):
        m.UnprocessedFinding.model_validate(
            batch.assessments[0].model_dump() | {"finding_ref": "f1"}
        )


def test_v2_completed_allows_empty_or_inconclusive_review(result_v2: m.ReviewResultV2) -> None:
    batch = m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=(INCONCLUSIVE,))
    for batches in ((), (batch,)):
        result = m.ReviewResultV2.model_validate(
            result_v2.model_dump() | {"batches": batches, "recommendations": ()}
        )
        assert result.outcome == "completed"
        assert RESULT_PAYLOAD.validate_json(result.model_dump_json()) == result


def test_v2_budget_before_writer_preserves_supported_evidence(result_v2: m.ReviewResultV2) -> None:
    payload = result_v2.model_dump() | {"recommendations": (), "recommendation_gaps": (GAP,)}
    with pytest.raises(ValidationError, match="partial_review_required"):
        m.ReviewResultV2.model_validate(payload)
    result = m.ReviewResultV2.model_validate(payload | {"outcome": "partial"})
    restored = RESULT_PAYLOAD.validate_json(result.model_dump_json())
    assert isinstance(restored, m.ReviewResultV2)
    assert restored.batches[0].assessments == (SUPPORTED,)
    assert restored.recommendations == ()
    assert restored.recommendation_gaps == (GAP,)
    assert restored.recommendation_gaps[0].reason == "review_token_budget_exhausted"


@pytest.mark.parametrize("field", ["schema_version", "workflow_version"])
def test_v2_versions_are_required_strict_integers(result_v2: m.ReviewResultV2, field: str) -> None:
    payload = result_v2.model_dump(mode="json")
    del payload[field]
    with pytest.raises(ValidationError):
        RESULT_PAYLOAD.validate_json(json.dumps(payload))
    for value in (True, "2", 2.0, 1, 3):
        with pytest.raises(ValidationError):
            RESULT_PAYLOAD.validate_json(json.dumps(payload | {field: value}))


def test_v2_provenance_allows_distinct_reports_for_one_configuration(
    result_v2: m.ReviewResultV2,
) -> None:
    entry = m.RoleProvenance(
        role="evidence_verifier", prompt_version=2, provider="openrouter", requested_model_id="demo"
    )
    reported = entry.model_copy(update={"reported_model_id": "demo-v1"})
    payload = result_v2.model_dump() | {"role_provenance": (entry, reported)}
    assert m.ReviewResultV2.model_validate(payload).role_provenance == (entry, reported)
    with pytest.raises(ValidationError, match="duplicate_role_provenance"):
        m.ReviewResultV2.model_validate(payload | {"role_provenance": (entry, entry)})
    with pytest.raises(ValidationError, match="inconsistent_role_provenance"):
        m.ReviewResultV2.model_validate(
            payload
            | {"role_provenance": (entry, reported.model_copy(update={"prompt_version": 1}))}
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"excerpt_ref": None},
        {"finding_ref": SECOND},
        {"evidence_kind": "package_metadata"},
        {"evidence_kind": "image_metadata"},
        {"rationale": "  "},
        {"rationale": "x" * 1501},
    ],
)
def test_assessment_requires_matching_evidence_and_bounded_rationale(
    changes: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        m.AssessedFinding.model_validate(SUPPORTED.model_dump() | changes)


def test_v2_supported_source_requires_excerpt_in_stored_json(result_v2: m.ReviewResultV2) -> None:
    payload = json.loads(result_v2.model_dump_json())
    del payload["batches"][0]["assessments"][0]["excerpt_ref"]
    with pytest.raises(ValidationError, match="invalid_assessment_excerpt"):
        RESULT_PAYLOAD.validate_json(json.dumps(payload))


@pytest.mark.parametrize("item", [NO_CONTEXT, STOPPED])
def test_server_status_requires_partial_and_its_own_reason(
    result_v2: m.ReviewResultV2, item: m.InsufficientContextFinding | m.UnprocessedFinding
) -> None:
    batch = m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=(SUPPORTED, item))
    with pytest.raises(ValidationError, match="partial_review_required"):
        m.ReviewResultV2.model_validate(result_v2.model_dump() | {"batches": (batch,)})
    wrong_reason = STOPPED.reason if item == NO_CONTEXT else NO_CONTEXT.reason
    for extra in ({"reason": wrong_reason}, {"verdict": "insufficient_evidence"}):
        with pytest.raises(ValidationError):
            type(item).model_validate(item.model_dump() | extra)


@pytest.mark.parametrize(
    "changes",
    [
        {"assessments": ()},
        {"assessments": (SUPPORTED, SUPPORTED)},
        {"batch_index": 0},
        {"batch_index": True},
        {"batch_index": "1"},
    ],
)
def test_v2_batch_rejects_invalid_contents_or_index(
    result_v2: m.ReviewResultV2, changes: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        m.ReviewBatchResult.model_validate(result_v2.batches[0].model_dump() | changes)


def test_v2_batch_index_is_per_group_but_finding_identity_is_global(
    result_v2: m.ReviewResultV2,
) -> None:
    (first,) = result_v2.batches
    second = m.ReviewBatchResult(group_id="g2", batch_index=1, assessments=(INCONCLUSIVE,))
    payload = result_v2.model_dump()
    assert m.ReviewResultV2.model_validate(payload | {"batches": (first, second)})
    with pytest.raises(ValidationError, match="duplicate_review_batch"):
        m.ReviewResultV2.model_validate(
            payload | {"batches": (first, second.model_dump() | {"group_id": "g1"})}
        )
    with pytest.raises(ValidationError, match="duplicate_finding_ref"):
        m.ReviewResultV2.model_validate(
            payload | {"batches": (first, second.model_dump() | {"assessments": (SUPPORTED,)})}
        )


def test_v2_over_budget_groups_must_be_unique_and_deferred(result_v2: m.ReviewResultV2) -> None:
    payload = result_v2.model_dump() | {"over_budget_groups": ("g2",)}
    with pytest.raises(ValidationError, match="partial_review_required"):
        m.ReviewResultV2.model_validate(payload)
    partial = payload | {"outcome": "partial"}
    assert m.ReviewResultV2.model_validate(partial).over_budget_groups == ("g2",)
    for groups in (("g1",), ("g2", "g2")):
        with pytest.raises(ValidationError):
            m.ReviewResultV2.model_validate(partial | {"over_budget_groups": groups})


@pytest.mark.parametrize(
    "changes",
    [
        {"group_id": "g2"},
        {"finding_refs": (FINDING, FINDING)},
        {"excerpt_refs": (EXCERPT, EXCERPT)},
        {"excerpt_refs": (EXCERPT.model_copy(update={"start_line": 1}),)},
        {"finding_refs": (SECOND,), "excerpt_refs": ()},
    ],
)
def test_v2_recommendation_requires_unique_supported_citations_in_group(
    result_v2: m.ReviewResultV2, changes: dict[str, object]
) -> None:
    batch = m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=(SUPPORTED, INCONCLUSIVE))
    action = result_v2.recommendations[0].model_dump() | changes
    with pytest.raises(ValidationError, match="recommendation"):
        m.ReviewResultV2.model_validate(
            result_v2.model_dump() | {"batches": (batch,), "recommendations": (action,)}
        )


def test_v2_recommendation_cannot_borrow_excerpt_of_uncited_supported_finding(
    result_v2: m.ReviewResultV2,
) -> None:
    other = m.AssessedFinding(
        finding_ref=SECOND,
        evidence_kind="image_metadata",
        verdict="supported",
        rationale="Verified",
    )
    second = m.ReviewBatchResult(group_id="g1", batch_index=2, assessments=(other,))
    payload = result_v2.model_dump() | {"batches": (*result_v2.batches, second)}
    action = result_v2.recommendations[0].model_dump() | {"finding_refs": (SECOND,)}
    with pytest.raises(ValidationError, match="invalid_recommendation_excerpt"):
        m.ReviewResultV2.model_validate(payload | {"recommendations": (action,)})
    action["finding_refs"] = (SECOND, FINDING)
    assert m.ReviewResultV2.model_validate(payload | {"recommendations": (action,)})


def test_v2_rejects_duplicate_covered_or_unsupported_gaps(result_v2: m.ReviewResultV2) -> None:
    batch = m.ReviewBatchResult(group_id="g1", batch_index=1, assessments=(SUPPORTED, INCONCLUSIVE))
    payload = result_v2.model_dump() | {"outcome": "partial", "batches": (batch,)}
    for changes in (
        {"recommendation_gaps": (GAP, GAP), "recommendations": ()},
        {"recommendation_gaps": (GAP,)},
        {"recommendation_gaps": (GAP.model_dump() | {"finding_ref": SECOND},)},
    ):
        with pytest.raises(ValidationError, match="invalid_recommendation_gap"):
            m.ReviewResultV2.model_validate(payload | changes)


def test_v2_rejects_raw_source_in_result_and_evidence(result_v2: m.ReviewResultV2) -> None:
    # The outer union has its own error settings, independent of ReviewModel.
    adapter = TypeAdapter(m.ReviewResultPayload, config=ConfigDict(hide_input_in_errors=True))
    marker = "private-fixture-content"
    for path in (
        (),
        ("batches", 0, "assessments", 0),
        ("batches", 0, "assessments", 0, "excerpt_ref"),
    ):
        payload = json.loads(result_v2.model_dump_json())
        target = payload
        for key in path:
            target = target[key]
        target["text"] = marker
        raw = json.dumps(payload)
        with pytest.raises(ValidationError, match="extra_forbidden") as exc:
            m.ReviewResultV2.model_validate_json(raw)
        assert marker not in str(exc.value)
        with pytest.raises(ValidationError, match="extra_forbidden") as exc:
            adapter.validate_json(raw)
        assert marker not in str(exc.value)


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
