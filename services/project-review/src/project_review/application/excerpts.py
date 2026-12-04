"""Per-attempt excerpt budgets and group-scoped access to source evidence."""

from dataclasses import dataclass
from typing import Literal

from project_review.application.ports import EvidenceReader
from project_review.models import ExcerptRef, FileLocation, ReviewGroup, ScanRef, SourceExcerpt

type ReasonCode = Literal["evidence_supports", "evidence_contradicts", "evidence_inconclusive"]
EXCERPT_REASON: dict[str, ReasonCode] = {
    "supported": "evidence_supports",
    "unsupported": "evidence_contradicts",
    "insufficient_evidence": "evidence_inconclusive",
}
PUBLIC_RATIONALE = {
    "evidence_supports": "The cited evidence supports the finding.",
    "evidence_contradicts": "The cited evidence contradicts the finding.",
    "evidence_inconclusive": "The available evidence is inconclusive.",
}


@dataclass
class ExcerptBudget:
    attempts_left: int = 8
    bytes_left: int = 8 * 1024


class GroupExcerptSession:
    def __init__(
        self, reader: EvidenceReader, scan: ScanRef, group: ReviewGroup, budget: ExcerptBudget
    ) -> None:
        self._reader = reader
        self._scan = scan
        self._findings = {f"f{i}": f for i, f in enumerate(group.findings, 1)}
        self._budget = budget
        self._attempts_left = 2
        self._closed = False
        self._issued: set[ExcerptRef] = set()

    def close(self) -> None:
        self._closed = True

    def issued(self, ref: ExcerptRef) -> bool:
        return ref in self._issued

    async def read_excerpt(self, ref: str, start_line: int, end_line: int) -> SourceExcerpt | None:
        if self._closed or not self._attempts_left or not self._budget.attempts_left:
            return None
        self._attempts_left -= 1
        self._budget.attempts_left -= 1
        if not self._budget.bytes_left:
            return None
        finding = self._findings.get(ref)
        if finding is None or not isinstance(location := finding.location, FileLocation):
            return None
        if location.start_line is None or not (
            location.start_line
            <= start_line
            <= end_line
            <= (location.end_line or location.start_line)
        ):
            return None
        requested = ExcerptRef(
            finding_ref=finding.ref, path=location.path, start_line=start_line, end_line=end_line
        )
        excerpt = await self._reader.read_excerpt(self._scan, requested)
        if self._closed or excerpt is None or excerpt.ref != requested:
            return None
        size = len(excerpt.text.encode("utf-8"))
        if size > self._budget.bytes_left:
            return None
        self._budget.bytes_left -= size
        self._issued.add(requested)
        return excerpt
