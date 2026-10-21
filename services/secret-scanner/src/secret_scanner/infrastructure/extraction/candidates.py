import ast
import hashlib
import re
import warnings
from bisect import bisect_right
from pathlib import PurePosixPath
from typing import Literal

from pydantic import SecretStr

from secret_scanner.domain.models import Candidate, Position, SourceFile, Span
from secret_scanner.infrastructure.extraction.features import entropy
from secret_scanner.infrastructure.extraction.public_rules import PUBLIC_RULES

Quality = Literal["syntax", "text_fallback", "structured"]

EXTRACTOR_VERSION = "extractor-2.3"
RULES_VERSION = "rules-2.3"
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
    extra_rules: tuple[str, ...] = (),
) -> Candidate:
    text = source.content.get_secret_value()
    value = text[start:end]
    prefix = text[max(0, start - 128) : start]
    if not variable:
        names = re.findall(r"""([\w.$-]+)["']?\s*[:=]\s*[rubfRUBF]*["']?$""", prefix)
        variable = names[-1] if names else ""
    rules = list(extra_rules)
    if KEY.search(variable):
        rules.append("sensitive-assignment")
    if PEM.fullmatch(value):
        rules.append("pem-private-key")
    if TOKEN.fullmatch(value):
        rules.append("token-format")
    identity = hashlib.sha256(f"{source.path}:{start}:{end}".encode()).hexdigest()[:24]
    kind = file_type(source.path)
    return Candidate(
        candidate_id=identity,
        path=source.path,
        span=offsets_span(text, start, end, line_starts),
        raw_value=SecretStr(value),
        context=SecretStr(text[max(0, start - 128) : min(len(text), end + 128)][:2048]),
        context_value_start=min(start, 128),
        variable_name=SecretStr(variable),
        language={"py": "python", "js": "javascript", "ts": "typescript"}.get(kind, kind),
        file_type=kind,
        rules=tuple(rules),
        extractor_version=EXTRACTOR_VERSION,
        extraction_quality=quality,
    )


class TextCandidateExtractor:
    def __init__(self, max_candidates: int = 10000) -> None:
        self.max_candidates = max_candidates

    def extract(self, source: SourceFile) -> tuple[Candidate, ...]:
        text = source.content.get_secret_value()
        if "\x00" in text:
            raise ValueError("binary_content")
        spans: dict[tuple[int, int], tuple[str, Quality]] = {}
        public_matches: dict[tuple[int, int], list[str]] = {}
        for pattern in (PEM, URL, TOKEN):
            for match in pattern.finditer(text):
                start, end = match.span(1 if pattern is URL else 0)
                spans[start, end] = ("", "structured")
        folded = text.lower()
        for rule, pattern in PUBLIC_RULES:
            if not any(keyword in folded for keyword in rule.keywords):
                continue
            for match in pattern.finditer(text):
                start, end = match.span(rule.secret_group)
                spans[start, end] = ("", "structured")
                matched_rules = public_matches.setdefault((start, end), ["token-format"])
                matched_rules.append("public." + rule.id)
                if entropy(text[start:end]) > rule.entropy_threshold:
                    matched_rules.append("public-entropy")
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
            except SyntaxError, ValueError, RecursionError:
                pass
        if len(spans) > self.max_candidates:
            raise OverflowError("candidate_limit")
        result = []
        for (start, end), (variable, quality) in sorted(spans.items()):
            if any(a <= start and end <= b and (a, b) != (start, end) for a, b in protected):
                continue
            result.append(
                make_candidate(
                    source,
                    start,
                    end,
                    variable=variable,
                    quality=quality,
                    line_starts=line_starts,
                    extra_rules=tuple(public_matches.get((start, end), ())),
                )
            )
        if len(result) > self.max_candidates:
            raise OverflowError("candidate_limit")
        return tuple(result)
