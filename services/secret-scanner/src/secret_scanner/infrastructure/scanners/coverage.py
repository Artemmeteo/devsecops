import re
from pathlib import PurePosixPath
from typing import Literal

from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.models import SourceFile


class NativeCoveragePolicy(ValueModel):
    path_patterns: tuple[str, ...]
    path_substrings: tuple[str, ...]
    extensions: tuple[str, ...]
    min_bytes: int = Field(ge=0)
    source: str
    source_sha256: str


class NativeCoverage:
    def __init__(self, backend: str, policy: NativeCoveragePolicy) -> None:
        self.backend = backend
        self.policy = policy
        self.patterns = tuple(
            re.compile(pattern, re.IGNORECASE if backend == "credsweeper" else re.ASCII)
            for pattern in policy.path_patterns
        )

    def skip_reason(
        self, source: SourceFile
    ) -> Literal["binary_content", "unsupported_type"] | None:
        text = source.content.get_secret_value()
        if "\x00" in text or (
            self.backend == "betterleaks" and text.startswith(("%PDF-", "{\\rtf", "%!PS"))
        ):
            return "binary_content"
        # Match the absolute staging path shape used by both native directory scanners.
        path = "/input/" + source.path
        if self.backend == "credsweeper":
            matched = any(pattern.match(path.lower()) for pattern in self.patterns)
        else:
            matched = any(
                pattern.search(str(candidate))
                for candidate in (PurePosixPath(path), *PurePosixPath(path).parents)
                for pattern in self.patterns
            )
        if (
            matched
            or any(part in path for part in self.policy.path_substrings)
            or PurePosixPath(path.lower()).suffix in self.policy.extensions
            or len(text.encode("utf-8")) < self.policy.min_bytes
        ):
            return "unsupported_type"
        return None
