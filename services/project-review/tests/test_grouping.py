import re
from typing import Literal
from uuid import UUID

import pytest

from project_review import models as m
from project_review.application.grouping import group_findings, select_groups

SOURCE_ID = "a" * 64
IMAGE_ID = "b" * 64
SOURCE = m.SourceTreeTarget()
IMAGE = m.OciImageTarget(
    image=m.OciImageRef(reference="test/app@sha256:" + IMAGE_ID),
    platform=m.OciPlatform(os="linux", architecture="arm64"),
)
PURL = "pkg:npm/demo@1?arch=arm64"


def _ref(step: int, finding_id: int) -> m.FindingRef:
    return m.FindingRef(
        execution_id=UUID(int=step), result_id=UUID(int=100 + step), finding_id=UUID(int=finding_id)
    )


def _execution(
    step: int, *findings: m.ReviewFinding, target: m.AnalyzerTarget = SOURCE
) -> m.ReviewExecution:
    ref = _ref(step, 0)
    is_image = isinstance(target, m.OciImageTarget)
    return m.ReviewExecution(
        execution_id=ref.execution_id,
        result_id=ref.result_id,
        attempt_id=UUID(int=200 + step),
        analyzer_key=f"analyzer-{step}",
        target_id=IMAGE_ID if is_image else SOURCE_ID,
        target=target,
        outcome="completed",
        coverage=m.Coverage(
            unit="image" if is_image else "file", expected=1, checked=1, skipped=0, failed=0
        ),
        findings=findings,
    )


def _report(*executions: m.ReviewExecution) -> m.ReviewReport:
    return m.ReviewReport(
        scan=m.ScanRef(
            project_id="demo",
            run_id=UUID(int=1),
            snapshot_id=SOURCE_ID,
            profile_id="project-analysis",
            profile_version=1,
        ),
        outcome="completed",
        executions=executions,
    )


def _package(
    step: int,
    finding_id: int,
    *,
    advisory: str = "CVE-2025-1234",
    purl: str | None = PURL,
    version: str = "1",
    namespace: str | None = None,
) -> m.ReviewFinding:
    return m.ReviewFinding(
        ref=_ref(step, finding_id),
        rule_id=advisory,
        severity="medium",
        location=m.PackageLocation(name="demo", version=version, purl=purl),
        vulnerability=m.VulnerabilityDetails(namespace=namespace),
    )


@pytest.mark.parametrize("location", [m.FileLocation(path="Dockerfile"), m.ImageLocation()])
def test_exact_duplicates_keep_all_refs_and_choose_smallest_finding_id(
    location: m.FileLocation | m.ImageLocation,
) -> None:
    first = m.ReviewFinding(
        ref=_ref(1, 1), rule_id="CVE-2025-1234", severity="high", location=location
    )
    duplicate = first.model_copy(update={"ref": _ref(1, 2)})
    target = IMAGE if isinstance(location, m.ImageLocation) else SOURCE
    (group,) = group_findings(_report(_execution(1, duplicate, first, target=target)))

    assert group.findings == (first,)
    assert group.source_refs == (first.ref, duplicate.ref)
    assert re.fullmatch(r"group-[0-9a-f]{64}", group.group_id)
    (single,) = group_findings(_report(_execution(1, duplicate, target=target)))
    assert group.group_id == single.group_id


def test_exact_duplicates_require_matching_rule_severity_location_and_vulnerability() -> None:
    first = m.ReviewFinding(
        ref=_ref(1, 1), rule_id="rule", severity="high", location=m.FileLocation(path="a.py")
    )
    variants = (
        first.model_copy(update={"ref": _ref(1, 2), "rule_id": "other-rule"}),
        first.model_copy(update={"ref": _ref(1, 3), "severity": "low"}),
        first.model_copy(
            update={"ref": _ref(1, 4), "location": m.FileLocation(path="a.py", start_line=2)}
        ),
        first.model_copy(update={"ref": _ref(1, 5), "vulnerability": m.VulnerabilityDetails()}),
    )
    groups = group_findings(_report(_execution(1, first, *variants)))

    assert {group.findings for group in groups} == {(finding,) for finding in (first, *variants)}


@pytest.mark.parametrize("advisory", ["CVE-2025-1234", "GHSA-2345-cfgh-jmpq"])
def test_lockfile_and_image_package_findings_keep_independent_references(advisory: str) -> None:
    lock = _package(1, 2, advisory=advisory, namespace="npm").model_copy(
        update={"vulnerability": m.VulnerabilityDetails(namespace="npm", lockfile_path="uv.lock")}
    )
    image = _package(2, 2, advisory=advisory, namespace="npm").model_copy(
        update={
            "severity": "critical",
            "vulnerability": m.VulnerabilityDetails(
                namespace="npm", layer_digest="sha256:" + IMAGE_ID
            ),
        }
    )
    duplicate = lock.model_copy(update={"ref": _ref(1, 3)})
    another_lock = lock.model_copy(
        update={
            "ref": _ref(1, 4),
            "vulnerability": m.VulnerabilityDetails(namespace="npm", lockfile_path="other/uv.lock"),
        }
    )
    (group,) = group_findings(
        _report(_execution(2, image, target=IMAGE), _execution(1, another_lock, duplicate, lock))
    )

    assert group.findings == (lock, another_lock, image)
    assert group.source_refs == (lock.ref, duplicate.ref, another_lock.ref, image.ref)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (_package(1, 1), _package(2, 1, version="2")),
        (_package(1, 1), _package(2, 1, purl="pkg:npm/demo@1?arch=amd64")),
        (_package(1, 1, namespace="npm"), _package(2, 1, namespace="other")),
        (_package(1, 1), _package(2, 1, namespace="npm")),
        (_package(1, 1, purl=None), _package(2, 1, purl=None)),
        (_package(1, 1), _package(2, 1, advisory="GHSA-2345-cfgh-jmpq")),
        (_package(1, 1), _package(2, 1, advisory="cve-2025-1234")),
        (_package(1, 1, advisory="scanner-1234"), _package(2, 1, advisory="scanner-1234")),
    ],
    ids=[
        "version",
        "qualifiers",
        "namespace",
        "missing-namespace",
        "no-purl",
        "advisory",
        "case",
        "unknown-id",
    ],
)
def test_package_findings_with_different_or_missing_identity_stay_separate(
    first: m.ReviewFinding, second: m.ReviewFinding
) -> None:
    groups = group_findings(_report(_execution(1, first), _execution(2, second, target=IMAGE)))

    assert {group.source_refs for group in groups} == {(first.ref,), (second.ref,)}


@pytest.mark.parametrize("location", [m.FileLocation(path="Dockerfile"), m.ImageLocation()])
def test_file_and_image_location_findings_do_not_merge_across_results(
    location: m.FileLocation | m.ImageLocation,
) -> None:
    first = m.ReviewFinding(
        ref=_ref(1, 1), rule_id="CVE-2025-1234", severity="low", location=location
    )
    second = first.model_copy(update={"ref": _ref(2, 1)})
    groups = group_findings(_report(_execution(1, first), _execution(2, second, target=IMAGE)))

    assert {group.findings for group in groups} == {(first,), (second,)}


def test_different_steps_can_share_a_target_id() -> None:
    first, second = _package(1, 1), _package(2, 1)
    first_step, second_step = _execution(1, first), _execution(2, second)
    groups = group_findings(_report(first_step, second_step))

    assert first_step.target_id == second_step.target_id
    assert {group.source_refs for group in groups} == {(first.ref,), (second.ref,)}


@pytest.mark.parametrize(
    "foreign_ref", [_ref(2, 1), _ref(1, 1).model_copy(update={"result_id": UUID(int=102)})]
)
def test_rejects_finding_ref_from_another_execution_or_result(foreign_ref: m.FindingRef) -> None:
    finding = _package(1, 1).model_copy(update={"ref": foreign_ref})

    with pytest.raises(ValueError, match="finding_ref_execution_mismatch"):
        group_findings(_report(_execution(1, finding), _execution(2, target=IMAGE)))


def test_rejects_repeated_full_finding_ref_even_for_different_findings() -> None:
    first = _package(1, 1)
    second = first.model_copy(update={"severity": "critical"})

    with pytest.raises(ValueError, match="duplicate_finding_ref"):
        group_findings(_report(_execution(1, first, second)))


@pytest.mark.parametrize("field", ["execution_id", "result_id"])
def test_rejects_ambiguous_execution_and_result_ids(
    field: Literal["execution_id", "result_id"],
) -> None:
    first = _execution(1)
    second = _execution(2, target=IMAGE).model_copy(update={field: getattr(first, field)})

    with pytest.raises(ValueError, match=f"duplicate_{field}"):
        group_findings(_report(first, second))


def test_grouping_is_stable_when_input_order_changes() -> None:
    lock = _execution(1, _package(1, 3), _package(1, 1), _package(1, 2, purl=None))
    image = _execution(2, _package(2, 2), _package(2, 1, version="2"), target=IMAGE)
    original = _report(lock, image)
    original_json = original.model_dump_json()
    permuted = _report(
        image.model_copy(update={"findings": image.findings[::-1]}),
        lock.model_copy(update={"findings": lock.findings[::-1]}),
    )

    assert group_findings(original) == group_findings(permuted)
    assert original.model_dump_json() == original_json


def test_priority_uses_highest_severity_and_group_id_to_break_ties() -> None:
    low = _package(1, 1).model_copy(update={"severity": "low"})
    critical = _package(2, 1).model_copy(update={"severity": "critical"})
    severities: tuple[Literal["unknown", "info", "low", "medium", "high"], ...] = (
        "unknown",
        "info",
        "low",
        "medium",
        "high",
        "high",
    )
    files = tuple(
        m.ReviewFinding(
            ref=_ref(1, n),
            rule_id=f"rule-{n}",
            severity=severity,
            location=m.FileLocation(path="a.py"),
        )
        for n, severity in enumerate(severities, start=2)
    )
    groups = group_findings(
        _report(_execution(1, low, *files), _execution(2, critical, target=IMAGE))
    )

    assert groups[0].findings == (low, critical)
    assert [group.findings[0].severity for group in groups[1:]] == list(reversed(severities))
    assert groups[1].group_id < groups[2].group_id

    selected, over_budget = select_groups(groups, 2)
    assert selected == groups[:2]
    assert over_budget == tuple(group.group_id for group in groups[2:])
    assert select_groups(groups, len(groups) + 1) == (groups, ())
    assert select_groups(groups, 0) == ((), tuple(group.group_id for group in groups))
    with pytest.raises(ValueError, match="negative_max_groups"):
        select_groups(groups, -1)


def test_empty_report_has_no_groups() -> None:
    assert group_findings(_report(_execution(1))) == ()
