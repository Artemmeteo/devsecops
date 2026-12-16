from dataclasses import dataclass

from project_review.application.errors import EvidenceIntegrityError
from project_review.application.ports import SourceContextReader
from project_review.models import (
    FileLocation,
    InsufficientContextFinding,
    ReviewFinding,
    ReviewGroup,
    ScanRef,
    SourceExcerpt,
)


@dataclass(frozen=True)
class PreparedFinding:
    finding: ReviewFinding
    excerpt: SourceExcerpt | None

    def __post_init__(self) -> None:
        location = self.finding.location
        if not isinstance(location, FileLocation):
            if self.excerpt is not None:
                raise EvidenceIntegrityError()
            return

        start = location.start_line
        if start is None or self.excerpt is None:
            raise EvidenceIntegrityError()
        end = location.end_line if location.end_line is not None else start
        ref = self.excerpt.ref
        if (
            ref.finding_ref != self.finding.ref
            or ref.path != location.path
            or not max(1, start - 2) <= ref.start_line <= start
            or not end <= ref.end_line <= end + 2
        ):
            raise EvidenceIntegrityError()


@dataclass(frozen=True)
class PreparedGroup:
    group_id: str
    findings: tuple[PreparedFinding, ...]
    insufficient_context: tuple[InsufficientContextFinding, ...]


class ReviewContextPreparer:
    def __init__(self, reader: SourceContextReader) -> None:
        self._reader = reader

    async def prepare(self, scan: ScanRef, group: ReviewGroup) -> PreparedGroup:
        prepared: list[PreparedFinding] = []
        unavailable: list[InsufficientContextFinding] = []
        for finding in group.findings:
            location = finding.location
            if not isinstance(location, FileLocation):
                prepared.append(PreparedFinding(finding, None))
                continue
            context = await self._reader.read_context(scan, finding.ref, location)
            if isinstance(context, str):
                unavailable.append(
                    InsufficientContextFinding(finding_ref=finding.ref, reason=context)
                )
            else:
                prepared.append(PreparedFinding(finding, context))
        return PreparedGroup(group.group_id, tuple(prepared), tuple(unavailable))
