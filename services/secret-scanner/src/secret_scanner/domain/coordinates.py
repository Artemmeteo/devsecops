from bisect import bisect_right

from pydantic import SecretStr

from secret_scanner.domain.models import Position, Span


def line_starts(text: str) -> tuple[int, ...]:
    return (0, *(index + 1 for index, char in enumerate(text) if char == "\n"))


def span_offsets(
    content: SecretStr, span: Span, starts: tuple[int, ...] | None = None
) -> tuple[int, int]:
    text = content.get_secret_value()
    starts = line_starts(text) if starts is None else starts
    offsets = []
    for position in (span.start, span.end):
        if position.line > len(starts):
            raise ValueError("span_outside_source")
        start = starts[position.line - 1]
        end = starts[position.line] - 1 if position.line < len(starts) else len(text)
        offset = start + position.column - 1
        if offset > end:
            raise ValueError("span_outside_source")
        offsets.append(offset)
    return offsets[0], offsets[1]


def offsets_span(starts: tuple[int, ...], start: int, end: int) -> Span:
    def position(point: int) -> Position:
        line = bisect_right(starts, point) - 1
        return Position(line=line + 1, column=point - starts[line] + 1)

    return Span(start=position(start), end=position(end))
