import ast
import hashlib
import re
import warnings
from pathlib import PurePosixPath
from typing import Literal

from pydantic import SecretStr

from secret_scanner.domain.coordinates import line_starts, offsets_span
from secret_scanner.domain.models import Candidate, SourceFile, is_binary
from secret_scanner.infrastructure.extraction.features import entropy
from secret_scanner.infrastructure.extraction.public_rules import PUBLIC_RULES

Quality = Literal["syntax", "text_fallback", "structured"]

EXTRACTOR_VERSION = "extractor-2.4"
RULES_VERSION = "rules-2.4"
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


def source_offset(text: str, starts: tuple[int, ...], line: int, byte_column: int) -> int:
    begin = starts[line - 1]
    return begin + len(text[begin : begin + byte_column].encode()[:byte_column].decode())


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
    starts: tuple[int, ...] | None = None,
    extra_rules: tuple[str, ...] = (),
) -> Candidate:
    text = source.content.get_secret_value()
    if not 0 <= start < end <= len(text):
        raise ValueError("invalid_offsets")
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
        span=offsets_span(line_starts(text) if starts is None else starts, start, end),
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
        if is_binary(text):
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
                matched_rules = public_matches.setdefault((start, end), [])
                matched_rules.append("public." + rule.id)
                if (
                    entropy(text[start:end]) > rule.entropy_threshold
                    and "public-entropy" not in matched_rules
                ):
                    matched_rules.append("public-entropy")
        protected = list(spans)
        starts = line_starts(text)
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
                python_starts = (0, *(m.end() for m in re.finditer(r"\r\n?|\n", text)))
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Constant)
                        and isinstance(node.value, str)
                        and node.end_lineno is not None
                        and node.end_col_offset is not None
                    ):
                        start = source_offset(text, python_starts, node.lineno, node.col_offset)
                        end = source_offset(
                            text, python_starts, node.end_lineno, node.end_col_offset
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
                    starts=starts,
                    extra_rules=tuple(public_matches.get((start, end), ())),
                )
            )
        if len(result) > self.max_candidates:
            raise OverflowError("candidate_limit")
        return tuple(result)
