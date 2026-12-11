import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Literal

type Severity = Literal["unknown", "info", "low", "medium", "high", "critical"]


def relative_path(path: str) -> str:
    if (
        len(path) > 1024
        or ":" in path
        or "\\" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or any(unicodedata.category(char).startswith("C") for char in path)
    ):
        raise ValueError("invalid_relative_path")
    return path


@dataclass(frozen=True)
class SemgrepRuleText:
    title: str | None = None
    description: str | None = None


@dataclass(frozen=True, order=True)
class SemgrepFinding:
    path: str
    start_line: int
    end_line: int
    rule_id: str
    severity: Severity
    title: str | None = field(default=None, compare=False)
    description: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class SemgrepFileIssue:
    path: str
    status: Literal["skipped", "failed"]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ScanCoverage:
    unit: Literal["file"]
    expected: int
    checked: int
    skipped: int
    failed: int
    reason_codes: tuple[str, ...] = ()

    @property
    def is_complete(self) -> bool:
        return self.expected == self.checked and self.skipped == 0 and self.failed == 0


@dataclass(frozen=True)
class ReasonCount:
    count: int
    sample_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class LanguageCoverage:
    expected: int
    checked: int
    skipped: int
    failed: int
    reasons: Mapping[str, ReasonCount]

    def __post_init__(self) -> None:
        object.__setattr__(self, "reasons", MappingProxyType(dict(self.reasons)))


@dataclass(frozen=True)
class CoverageDetail:
    languages: Mapping[str, LanguageCoverage]
    policy_exclusions: Mapping[str, ReasonCount]

    def __post_init__(self) -> None:
        object.__setattr__(self, "languages", MappingProxyType(dict(self.languages)))
        object.__setattr__(
            self, "policy_exclusions", MappingProxyType(dict(self.policy_exclusions))
        )

    def matches(self, coverage: ScanCoverage) -> bool:
        rows = self.languages.values()
        return (
            coverage.unit == "file"
            and coverage.expected == sum(row.expected for row in rows)
            and coverage.checked == sum(row.checked for row in rows)
            and coverage.skipped == sum(row.skipped for row in rows)
            and coverage.failed == sum(row.failed for row in rows)
            and set(coverage.reason_codes) == {code for row in rows for code in row.reasons}
        )


@dataclass(frozen=True)
class NormalizedSemgrepOutput:
    findings: tuple[SemgrepFinding, ...]
    coverage: ScanCoverage
    file_issues: tuple[SemgrepFileIssue, ...]
    coverage_detail: CoverageDetail

    @property
    def outcome(self) -> Literal["completed", "partial"]:
        return "completed" if self.coverage.is_complete else "partial"
