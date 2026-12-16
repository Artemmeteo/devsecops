import json
from collections import defaultdict
from dataclasses import dataclass, field

from pydantic import JsonValue

from project_review.application.context import PreparedFinding
from project_review.application.errors import PermanentRoleError
from project_review.models import (
    AssessedFinding,
    Coverage,
    ExcerptRef,
    FileLocation,
    FindingRef,
    Outcome,
    PackageLocation,
    ReviewCoverageSummary,
)

MAX_INPUT_BYTES = 16 * 1024
MAX_FINDINGS = 32

type SupportedFinding = tuple[PreparedFinding, AssessedFinding]
type _CoverageKey = tuple[str, Outcome, str | None, str]


@dataclass(frozen=True)
class EvidenceInput:
    message: str = field(repr=False)
    finding_refs: dict[str, FindingRef]
    excerpt_refs: dict[str, ExcerptRef]


def serialize_role_input(payload: dict[str, JsonValue]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _finding_payload(item: PreparedFinding) -> dict[str, JsonValue]:
    finding = item.finding
    location = finding.location
    place: dict[str, JsonValue] = {"kind": location.kind}
    if isinstance(location, FileLocation):
        place.update(path=location.path, start_line=location.start_line, end_line=location.end_line)
    elif isinstance(location, PackageLocation):
        place.update(name=location.name, version=location.version)

    payload: dict[str, JsonValue] = {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "location": place,
    }
    if finding.status is not None:
        payload["status"] = finding.status
    if (vulnerability := finding.vulnerability) is not None:
        payload["vulnerability"] = {
            "ecosystem": vulnerability.ecosystem,
            "namespace": vulnerability.namespace,
            "fixed_versions": list(vulnerability.fixed_versions),
        }
    if (context := finding.context) is not None:
        payload["context"] = {
            key: value
            for key, value in (
                ("origin", context.origin),
                ("title", context.title),
                ("description", context.description),
                ("remediation", context.remediation),
            )
            if value is not None
        }
    return payload


def _project_rows(
    findings: tuple[PreparedFinding, ...],
) -> tuple[list[dict[str, JsonValue]], dict[str, FindingRef], dict[str, ExcerptRef]]:
    rows = []
    finding_refs: dict[str, FindingRef] = {}
    excerpt_refs: dict[str, ExcerptRef] = {}
    for index, item in enumerate(findings, start=1):
        local_ref = f"f{index}"
        finding_refs[local_ref] = item.finding.ref
        row = _finding_payload(item)
        row["ref"] = local_ref
        if (excerpt := item.excerpt) is not None:
            excerpt_id = f"e{len(excerpt_refs) + 1}"
            excerpt_refs[excerpt_id] = excerpt.ref
            row["source_excerpt"] = {
                "excerpt_id": excerpt_id,
                "path": excerpt.ref.path,
                "start_line": excerpt.ref.start_line,
                "end_line": excerpt.ref.end_line,
                "text": excerpt.text,
            }
        rows.append(row)
    return rows, finding_refs, excerpt_refs


def build_evidence_input(findings: tuple[PreparedFinding, ...]) -> EvidenceInput:
    """Project prepared evidence with request-local citation IDs."""
    rows, finding_refs, excerpt_refs = _project_rows(findings)
    return EvidenceInput(serialize_role_input({"findings": [*rows]}), finding_refs, excerpt_refs)


def _compact_coverage(summary: ReviewCoverageSummary) -> dict[str, JsonValue]:
    grouped: dict[_CoverageKey, list[Coverage]] = defaultdict(list)
    for execution in summary.executions:
        counts = execution.coverage
        key = (execution.analyzer_key, execution.outcome, execution.reason_code, counts.unit)
        grouped[key].append(counts)

    executions: list[JsonValue] = []
    for analyzer, outcome, reason, unit in sorted(
        grouped, key=lambda key: (key[0], key[1], key[2] or "", key[3])
    ):
        rows = grouped[analyzer, outcome, reason, unit]
        known_expected = [row.expected for row in rows if row.expected is not None]
        execution: dict[str, JsonValue] = {
            "analyzer_key": analyzer,
            "outcome": outcome,
            "reason_code": reason,
            "unit": unit,
            "execution_count": len(rows),
            "expected": sum(known_expected) if len(known_expected) == len(rows) else None,
            "checked": sum(row.checked for row in rows),
            "skipped": sum(row.skipped for row in rows),
            "failed": sum(row.failed for row in rows),
            "reason_codes": [*sorted({code for row in rows for code in row.reason_codes})],
            "limitations": [*sorted({code for row in rows for code in row.limitations})],
        }
        executions.append(execution)
    omissions = sorted(
        (item.step_key, item.target_kind, item.requirement, item.reason_code)
        for item in summary.omissions
    )
    return {
        "outcome": summary.outcome,
        "omissions": [
            {
                "step_key": step,
                "target_kind": target,
                "requirement": requirement,
                "reason_code": reason,
            }
            for step, target, requirement, reason in omissions
        ],
        "executions": executions,
    }


def validate_supported_findings(supported: tuple[SupportedFinding, ...]) -> None:
    if not supported or len({item.finding.ref for item, _ in supported}) != len(supported):
        raise PermanentRoleError()
    for item, assessment in supported:
        excerpt_ref = item.excerpt.ref if item.excerpt is not None else None
        if (
            assessment.verdict != "supported"
            or assessment.finding_ref != item.finding.ref
            or assessment.excerpt_ref != excerpt_ref
        ):
            raise PermanentRoleError()


def build_recommendation_input(
    supported: tuple[SupportedFinding, ...], coverage: ReviewCoverageSummary
) -> EvidenceInput:
    validate_supported_findings(supported)
    rows, finding_refs, excerpt_refs = _project_rows(tuple(item for item, _ in supported))
    for row, (_, assessment) in zip(rows, supported, strict=True):
        row["verdict"] = {
            "status": assessment.status,
            "verdict": assessment.verdict,
            "rationale": assessment.rationale,
        }
    message = serialize_role_input({"findings": [*rows], "coverage": _compact_coverage(coverage)})
    return EvidenceInput(message, finding_refs, excerpt_refs)
