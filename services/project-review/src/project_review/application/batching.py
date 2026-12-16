from dataclasses import dataclass

from project_review.application.context import PreparedFinding, PreparedGroup
from project_review.application.errors import EvidenceIntegrityError
from project_review.application.role_inputs import (
    MAX_FINDINGS,
    MAX_INPUT_BYTES,
    EvidenceInput,
    SupportedFinding,
    build_evidence_input,
    build_recommendation_input,
    validate_supported_findings,
)
from project_review.models import (
    FindingRef,
    InsufficientContextFinding,
    ReviewCoverageSummary,
    ReviewGroup,
    UnprocessedFinding,
    UnprocessedRecommendation,
)

CONTEXT_DEFAULT_OUTPUT_TOKENS = 4096
_OUTPUT_OVERHEAD = 128
_EVIDENCE_TOKENS_PER_FINDING = 192
_RECOMMENDATION_TOKENS_PER_FINDING = 320
_TOO_LARGE = "review_role_input_too_large"

type EvidenceBatchItem = PreparedFinding | InsufficientContextFinding | UnprocessedFinding
type _PreparedGroupItem = PreparedFinding | InsufficientContextFinding


@dataclass(frozen=True)
class EvidenceBatchPlan:
    group_id: str
    batch_index: int
    items: tuple[EvidenceBatchItem, ...]

    @property
    def findings(self) -> tuple[PreparedFinding, ...]:
        """Only these items are sent to the verifier."""
        return tuple(item for item in self.items if isinstance(item, PreparedFinding))


@dataclass(frozen=True)
class RecommendationBatchPlan:
    group_id: str
    batches: tuple[tuple[SupportedFinding, ...], ...]
    gaps: tuple[UnprocessedRecommendation, ...]


def _fits_output(count: int, tokens_per_finding: int, max_output_tokens: int) -> bool:
    return (
        count <= MAX_FINDINGS and _OUTPUT_OVERHEAD + count * tokens_per_finding <= max_output_tokens
    )


def evidence_input_if_fits(
    findings: tuple[PreparedFinding, ...], *, max_output_tokens: int
) -> EvidenceInput | None:
    if not _fits_output(len(findings), _EVIDENCE_TOKENS_PER_FINDING, max_output_tokens):
        return None
    evidence = build_evidence_input(findings)
    return evidence if len(evidence.message.encode("utf-8")) <= MAX_INPUT_BYTES else None


def recommendation_input_if_fits(
    supported: tuple[SupportedFinding, ...],
    coverage: ReviewCoverageSummary,
    *,
    max_output_tokens: int,
) -> EvidenceInput | None:
    if not _fits_output(len(supported), _RECOMMENDATION_TOKENS_PER_FINDING, max_output_tokens):
        return None
    evidence = build_recommendation_input(supported, coverage)
    return evidence if len(evidence.message.encode("utf-8")) <= MAX_INPUT_BYTES else None


def _ordered_items(group: ReviewGroup, prepared: PreparedGroup) -> tuple[_PreparedGroupItem, ...]:
    by_ref: dict[FindingRef, _PreparedGroupItem] = {
        item.finding.ref: item for item in prepared.findings
    }
    by_ref.update({item.finding_ref: item for item in prepared.insufficient_context})
    refs = tuple(finding.ref for finding in group.findings)
    if (
        group.group_id != prepared.group_id
        or len(by_ref) != len(prepared.findings) + len(prepared.insufficient_context)
        or len(by_ref) != len(refs)
        or by_ref.keys() != set(refs)
    ):
        raise EvidenceIntegrityError()
    return tuple(by_ref[ref] for ref in refs)


def plan_evidence_batches(
    group: ReviewGroup,
    prepared: PreparedGroup,
    *,
    max_output_tokens: int = CONTEXT_DEFAULT_OUTPUT_TOKENS,
) -> tuple[EvidenceBatchPlan, ...]:
    plans: list[EvidenceBatchPlan] = []
    items: list[EvidenceBatchItem] = []
    findings: tuple[PreparedFinding, ...] = ()
    for item in _ordered_items(group, prepared):
        if isinstance(item, InsufficientContextFinding):
            items.append(item)
            continue
        candidate = (*findings, item)
        if evidence_input_if_fits(candidate, max_output_tokens=max_output_tokens) is not None:
            findings = candidate
            items.append(item)
            continue
        if findings:
            plans.append(EvidenceBatchPlan(group.group_id, len(plans) + 1, tuple(items)))
            items = []
            findings = ()
            if evidence_input_if_fits((item,), max_output_tokens=max_output_tokens) is not None:
                findings = (item,)
                items.append(item)
                continue
        items.append(UnprocessedFinding(finding_ref=item.finding.ref, reason=_TOO_LARGE))
    if items:
        plans.append(EvidenceBatchPlan(group.group_id, len(plans) + 1, tuple(items)))
    return tuple(plans)


def plan_recommendation_batches(
    group_id: str,
    supported: tuple[SupportedFinding, ...],
    coverage: ReviewCoverageSummary,
    *,
    max_output_tokens: int = CONTEXT_DEFAULT_OUTPUT_TOKENS,
) -> RecommendationBatchPlan:
    if not supported:
        return RecommendationBatchPlan(group_id, (), ())
    validate_supported_findings(supported)
    batches: list[tuple[SupportedFinding, ...]] = []
    gaps: list[UnprocessedRecommendation] = []
    batch: tuple[SupportedFinding, ...] = ()
    for pair in supported:
        candidate = (*batch, pair)
        if (
            recommendation_input_if_fits(candidate, coverage, max_output_tokens=max_output_tokens)
            is not None
        ):
            batch = candidate
            continue
        if batch:
            batches.append(batch)
            batch = ()
            if (
                recommendation_input_if_fits((pair,), coverage, max_output_tokens=max_output_tokens)
                is not None
            ):
                batch = (pair,)
                continue
        gaps.append(UnprocessedRecommendation(finding_ref=pair[1].finding_ref, reason=_TOO_LARGE))
    if batch:
        batches.append(batch)
    return RecommendationBatchPlan(group_id, tuple(batches), tuple(gaps))
