"""Sequential review of a Project Scan report."""

from pydantic import TypeAdapter, ValidationError

from project_review.application.errors import ReviewWorkflowError
from project_review.application.excerpts import (
    EXCERPT_REASON,
    PUBLIC_RATIONALE,
    ExcerptBudget,
    GroupExcerptSession,
)
from project_review.application.grouping import group_findings, select_groups
from project_review.application.ports import EvidenceReader, EvidenceVerifier, RecommendationWriter
from project_review.models import (
    EvidenceVerdict,
    Recommendation,
    ReviewCoverageSummary,
    ReviewFinding,
    ReviewGroup,
    ReviewInput,
    ReviewResult,
    Role,
    RoleProvenance,
)

_VERIFIER_RESPONSE = TypeAdapter(tuple[EvidenceVerdict, RoleProvenance])
_WRITER_RESPONSE = TypeAdapter(tuple[Recommendation, RoleProvenance])


class _RunProvenance:
    def __init__(self) -> None:
        self.entries: dict[RoleProvenance, None] = {}
        self.configurations: dict[Role, tuple[str, str, int]] = {}

    def record(self, role: Role, entry: RoleProvenance) -> None:
        if entry.role != role or (
            self.configurations.setdefault(role, entry.configuration) != entry.configuration
        ):
            raise ReviewWorkflowError("invalid_role_provenance")
        self.entries[entry] = None


class ReviewWorkflow:
    def __init__(
        self,
        verifier: EvidenceVerifier,
        writer: RecommendationWriter,
        max_groups: int,
        evidence_reader: EvidenceReader | None = None,
    ) -> None:
        if max_groups < 0:
            raise ValueError("negative_max_groups")
        self._verifier = verifier
        self._writer = writer
        self._reader = evidence_reader
        self._max_groups = max_groups

    async def run(self, review: ReviewInput) -> ReviewResult:
        reader = self._reader if review.data_mode == "approved_excerpts" else None
        if review.data_mode == "approved_excerpts" and reader is None:
            raise ReviewWorkflowError("approved_excerpts_unavailable")
        budget = ExcerptBudget()
        groups, over_budget = select_groups(group_findings(review.report), self._max_groups)
        coverage = ReviewCoverageSummary.from_report(review.report)
        provenance = _RunProvenance()
        verdicts: list[EvidenceVerdict] = []
        recommendations: list[Recommendation] = []
        if groups:
            findings = {
                finding.ref: finding
                for execution in review.report.executions
                for finding in execution.findings
            }
            for group in groups:
                session = (
                    GroupExcerptSession(reader, review.report.scan, group, budget)
                    if reader is not None
                    else None
                )
                verdict, verifier = await self._verify(group, session)
                provenance.record("evidence_verifier", verifier)
                verdicts.append(verdict)
                if verdict.verdict == "supported":
                    cited = tuple(findings[ref] for ref in verdict.finding_refs)
                    recommendation, writer = await self._recommend(verdict, cited, coverage)
                    provenance.record("recommendation_writer", writer)
                    recommendations.append(recommendation)
        return ReviewResult(
            review_id=review.review_id,
            scan=review.report.scan,
            workflow_version=review.workflow_version,
            coverage_summary=coverage,
            verdicts=tuple(verdicts),
            recommendations=tuple(recommendations),
            processed_groups=tuple(group.group_id for group in groups),
            over_budget_groups=over_budget,
            role_provenance=tuple(provenance.entries),
        )

    async def _verify(
        self, group: ReviewGroup, session: GroupExcerptSession | None
    ) -> tuple[EvidenceVerdict, RoleProvenance]:
        try:
            verdict, provenance = _VERIFIER_RESPONSE.validate_python(
                await self._verifier.verify(group, session), strict=True
            )
        except ValidationError:
            raise ReviewWorkflowError("invalid_evidence_verdict") from None
        finally:
            if session is not None:
                session.close()
        refs = set(verdict.finding_refs)
        if (
            verdict.group_id != group.group_id
            or len(refs) != len(verdict.finding_refs)
            or not refs.issubset(group.source_refs)
            or len(set(verdict.excerpt_refs)) != len(verdict.excerpt_refs)
            or any(
                session is None or not session.issued(ref) or ref.finding_ref not in refs
                for ref in verdict.excerpt_refs
            )
        ):
            raise ReviewWorkflowError("invalid_evidence_verdict")
        if session is not None:
            verdict = verdict.model_copy(
                update={"rationale": PUBLIC_RATIONALE[EXCERPT_REASON[verdict.verdict]]}
            )
        return verdict, provenance

    async def _recommend(
        self,
        verdict: EvidenceVerdict,
        cited: tuple[ReviewFinding, ...],
        coverage: ReviewCoverageSummary,
    ) -> tuple[Recommendation, RoleProvenance]:
        try:
            recommendation, provenance = _WRITER_RESPONSE.validate_python(
                await self._writer.recommend(verdict, cited, coverage), strict=True
            )
        except ValidationError:
            raise ReviewWorkflowError("invalid_recommendation") from None
        if (
            recommendation.group_id != verdict.group_id
            or not set(recommendation.finding_refs).issubset(verdict.finding_refs)
            or not set(recommendation.excerpt_refs).issubset(verdict.excerpt_refs)
        ):
            raise ReviewWorkflowError("invalid_recommendation")
        return recommendation, provenance
