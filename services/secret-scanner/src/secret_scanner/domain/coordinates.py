"""1-based Unicode code points, LF line breaks, half-open spans in original text."""

from pydantic import SecretStr

from secret_scanner.domain.models import Span


def span_offsets(content: SecretStr, span: Span) -> tuple[int, int]:
    lines = content.get_secret_value().split("\n")
    offsets = []
    for position in (span.start, span.end):
        if position.line > len(lines) or position.column > len(lines[position.line - 1]) + 1:
            raise ValueError("span_outside_source")
        offsets.append(
            sum(len(line) + 1 for line in lines[: position.line - 1]) + position.column - 1
        )
    return offsets[0], offsets[1]
