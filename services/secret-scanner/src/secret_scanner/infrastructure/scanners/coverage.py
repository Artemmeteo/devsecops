import re
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field

from secret_scanner.domain.base import Sha256, ValueModel
from secret_scanner.domain.models import SourceFile, is_binary


class NativeCoveragePolicy(ValueModel):
    path_patterns: tuple[str, ...]
    path_substrings: tuple[str, ...]
    extensions: tuple[str, ...]
    min_bytes: int = Field(ge=0)
    source: str
    source_sha256: Sha256


class NativeCoverage:
    def __init__(self, policy: NativeCoveragePolicy) -> None:
        self.policy = policy
        self.patterns = tuple(re.compile(pattern, re.ASCII) for pattern in policy.path_patterns)

    def skip_reason(
        self, source: SourceFile
    ) -> Literal["binary_content", "unsupported_type"] | None:
        text = source.content.get_secret_value()
        if is_binary(text) or text.startswith(("%PDF-", "{\\rtf", "%!PS")):
            return "binary_content"
        # Match the absolute staging path shape seen by Betterleaks.
        path = "/input/" + source.path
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


def confirmed_paths(output: Path, files: tuple[SourceFile, ...]) -> frozenset[str]:
    # The producer writes one canonical decimal index and LF per completed file.
    limit = sum(len(str(i)) + 1 for i in range(len(files)))
    if output.is_symlink() or not output.is_file() or output.stat().st_size > limit:
        raise ValueError("invalid_native_coverage")
    with output.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or not re.fullmatch(rb"(?:(?:0|[1-9][0-9]*)\n)*", data):
        raise ValueError("invalid_native_coverage")
    indices = [int(line) for line in data.splitlines()]
    if len(set(indices)) != len(indices) or any(i >= len(files) for i in indices):
        raise ValueError("invalid_native_coverage")
    return frozenset(files[i].path for i in indices)
