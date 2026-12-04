"""Deterministic grouping and budget selection for Project Review findings."""

import json
import re
from collections.abc import Sequence
from hashlib import sha256
from uuid import UUID

from project_review.models import (
    FindingRef,
    PackageLocation,
    ReviewExecution,
    ReviewFinding,
    ReviewGroup,
    ReviewReport,
)

_ADVISORY_ID = re.compile(
    r"CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE | re.ASCII
)
_SEVERITY_RANK = {
    severity: rank
    for rank, severity in enumerate(("critical", "high", "medium", "low", "info", "unknown"))
}

type _PackageKey = tuple[str, str, str, str | None]


def _validate_references(report: ReviewReport) -> None:
    execution_ids: set[UUID] = set()
    result_ids: set[UUID] = set()
    refs: set[FindingRef] = set()
    for execution in report.executions:
        if execution.execution_id in execution_ids:
            raise ValueError("duplicate_execution_id")
        if execution.result_id in result_ids:
            raise ValueError("duplicate_result_id")
        execution_ids.add(execution.execution_id)
        result_ids.add(execution.result_id)
        for finding in execution.findings:
            ref = finding.ref
            if (ref.execution_id, ref.result_id) != (execution.execution_id, execution.result_id):
                raise ValueError("finding_ref_execution_mismatch")
            if ref in refs:
                raise ValueError("duplicate_finding_ref")
            refs.add(ref)


def _package_key(finding: ReviewFinding) -> _PackageKey | None:
    location = finding.location
    if not isinstance(location, PackageLocation) or not location.purl:
        return None
    if _ADVISORY_ID.fullmatch(finding.rule_id) is None:
        return None
    namespace = finding.vulnerability.namespace if finding.vulnerability is not None else None
    return finding.rule_id, location.purl, location.version, namespace


def _canonical_key(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _exact_key(execution: ReviewExecution, finding: ReviewFinding) -> str:
    return _canonical_key(
        (
            "result",
            str(execution.execution_id),
            str(execution.result_id),
            finding.model_dump(
                mode="json", include={"rule_id", "severity", "location", "vulnerability"}
            ),
        )
    )


def _ref_order(ref: FindingRef) -> tuple[UUID, UUID, UUID]:
    return ref.execution_id, ref.result_id, ref.finding_id


def group_findings(report: ReviewReport) -> tuple[ReviewGroup, ...]:
    """Keep exact representatives and correlate package advisories across targets."""
    _validate_references(report)
    package_targets: dict[_PackageKey, set[str]] = {}
    for execution in report.executions:
        for finding in execution.findings:
            package = _package_key(finding)
            if package is not None:
                package_targets.setdefault(package, set()).add(execution.target_id)

    buckets: dict[str, dict[str, list[ReviewFinding]]] = {}
    for execution in report.executions:
        for finding in execution.findings:
            exact = _exact_key(execution, finding)
            package = _package_key(finding)
            key = exact
            if package is not None and len(package_targets[package]) > 1:
                key = _canonical_key(("package", package))
            buckets.setdefault(key, {}).setdefault(exact, []).append(finding)

    groups = []
    for key, duplicates in buckets.items():
        findings = [min(rows, key=lambda row: _ref_order(row.ref)) for rows in duplicates.values()]
        source_refs = (row.ref for rows in duplicates.values() for row in rows)
        groups.append(
            ReviewGroup(
                group_id="group-" + sha256(key.encode("utf-8")).hexdigest(),
                findings=tuple(sorted(findings, key=lambda finding: _ref_order(finding.ref))),
                source_refs=tuple(sorted(source_refs, key=_ref_order)),
            )
        )
    return tuple(
        sorted(
            groups,
            key=lambda group: (
                min(_SEVERITY_RANK[finding.severity] for finding in group.findings),
                group.group_id,
            ),
        )
    )


def select_groups(
    groups: Sequence[ReviewGroup], max_groups: int
) -> tuple[tuple[ReviewGroup, ...], tuple[str, ...]]:
    """Apply a budget to groups in priority order, as returned by group_findings."""
    if max_groups < 0:
        raise ValueError("negative_max_groups")
    return tuple(groups[:max_groups]), tuple(group.group_id for group in groups[max_groups:])
