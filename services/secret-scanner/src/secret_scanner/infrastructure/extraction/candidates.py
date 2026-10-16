"""Bounded source extraction; offsets always index the original Unicode text."""

import ast
import hashlib
import re
import warnings
from bisect import bisect_right
from pathlib import PurePosixPath
from typing import Literal

from pydantic import SecretStr

from secret_scanner.domain.models import Candidate, Position, SourceFile, Span

Quality = Literal["syntax", "text_fallback", "structured"]

EXTRACTOR_VERSION = "extractor-2.1"
RULES_VERSION = "rules-2.1"
KEY = re.compile(r"(?i)(pass(?:word|wd)?|pwd|secret|token|credential|api.?key|auth|private.?key)")
ASSIGN = re.compile(
    r"""(?m)(?<![\w.$-])([\w.$-]{1,128})["']?\s*[:=]\s*(?:[rubfRUBF]*["']([^\n"']+)["']|([^\s,;\#}\]]+))"""
)
LITERAL = re.compile(r"""(["'])([^\n"'\\]*(?:\\.[^\n"'\\]*)*)\1""")
PEM = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"[\s\S]{20,20000}?-----END \1-----"
)
URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^\s/@:]+:([^\s/@]+)@")
TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|(?:sk|rk)_live_[A-Za-z0-9]{20,100}|"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"
)


def offsets_span(
    text: str, start: int, end: int, line_starts: tuple[int, ...] | None = None
) -> Span:
    if not 0 <= start < end <= len(text):
        raise ValueError("invalid_offsets")

    starts = (
        line_starts if line_starts is not None else (0, *(m.end() for m in re.finditer("\n", text)))
    )

    def position(offset: int) -> Position:
        index = bisect_right(starts, offset) - 1
        return Position(line=index + 1, column=offset - starts[index] + 1)

    return Span(start=position(start), end=position(end))


def file_type(path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower().lstrip(".")
    if PurePosixPath(path).name == ".env":
        return "env"
    return suffix if re.fullmatch(r"[a-z][a-z0-9]{0,15}", suffix) else "text"


def make_candidate(
    source: SourceFile,
    start: int,
    end: int,
    *,
    variable: str = "",
    quality: Quality = "text_fallback",
    line_starts: tuple[int, ...] | None = None,
) -> Candidate:
    text = source.content.get_secret_value()
    value = text[start:end]
    prefix = text[max(0, start - 128) : start]
    if not variable:
        names = re.findall(r"""([\w.$-]+)["']?\s*[:=]\s*[rubfRUBF]*["']?$""", prefix)
        variable = names[-1] if names else ""
    rules = []
    if KEY.search(variable):
        rules.append("sensitive-assignment")
    if PEM.fullmatch(value):
        rules.append("pem-private-key")
    if TOKEN.fullmatch(value):
        rules.append("token-format")
    # All properties are available at inference; source paths and dataset IDs are not features.
    identity = hashlib.sha256(f"{source.path}:{start}:{end}".encode()).hexdigest()[:24]
    kind = file_type(source.path)
    return Candidate(
        candidate_id=identity,
        path=source.path,
        span=offsets_span(text, start, end, line_starts),
        raw_value=SecretStr(value),
        context=SecretStr(text[max(0, start - 128) : min(len(text), end + 128)][:2048]),
        variable_name=SecretStr(variable),
        language={"py": "python", "js": "javascript", "ts": "typescript"}.get(kind, kind),
        file_type=kind,
        rules=tuple(rules),
        extractor_version=EXTRACTOR_VERSION,
        extraction_quality=quality,
    )


class TextCandidateExtractor:
    """Python AST literals plus explicit generic text fallback for all text formats.

    JSON/YAML/TOML/INI/.env use original-text assignments/literals; no reserialization.
    Fallback coverage is exposed in candidate quality and FileCoverage.extraction_mode.
    """

    def extract(self, source: SourceFile) -> tuple[Candidate, ...]:
        text = source.content.get_secret_value()
        if "\x00" in text:
            raise ValueError("binary_content")
        spans: dict[tuple[int, int], tuple[str, Quality]] = {}
        for pattern in (PEM, URL, TOKEN):
            for match in pattern.finditer(text):
                start, end = match.span(1 if pattern is URL else 0)
                spans[start, end] = ("", "structured")
        protected = list(spans)
        line_starts = (0, *(m.end() for m in re.finditer("\n", text)))
        for match in ASSIGN.finditer(text):
            group = 2 if match.group(2) is not None else 3
            start, end = match.span(group)
            if start < end:
                spans.setdefault((start, end), (match.group(1), "text_fallback"))
        for match in LITERAL.finditer(text):
            start, end = match.span(2)
            if start < end:
                spans.setdefault((start, end), ("", "text_fallback"))
        if file_type(source.path) == "py":
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(text)
                lines = text.splitlines(keepends=True)
                starts = [0]
                for line in lines:
                    starts.append(starts[-1] + len(line))
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Constant)
                        and isinstance(node.value, str)
                        and node.end_lineno is not None
                        and node.end_col_offset is not None
                    ):
                        start = starts[node.lineno - 1] + len(
                            lines[node.lineno - 1].encode()[: node.col_offset].decode()
                        )
                        end = starts[node.end_lineno - 1] + len(
                            lines[node.end_lineno - 1].encode()[: node.end_col_offset].decode()
                        )
                        segment = text[start:end]
                        quoted = re.fullmatch(r"""[rubfRUBF]*("{3}|'{3}|"|')([\s\S]*)\1""", segment)
                        if quoted and quoted.group(2):
                            spans[start + quoted.start(2), start + quoted.end(2)] = ("", "syntax")
            except (SyntaxError, ValueError, RecursionError):
                pass  # Explicit text_fallback candidates remain; no file disappears.
        if len(spans) > 10000:
            raise OverflowError("candidate_limit")
        result = []
        for (start, end), (variable, quality) in sorted(spans.items()):
            if any(a <= start and end <= b and (a, b) != (start, end) for a, b in protected):
                continue
            result.append(
                make_candidate(
                    source, start, end, variable=variable, quality=quality, line_starts=line_starts
                )
            )
        if len(result) > 10000:
            raise OverflowError("candidate_limit")
        return tuple(result)
