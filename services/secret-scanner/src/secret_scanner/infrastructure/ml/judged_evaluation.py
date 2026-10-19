import secrets
import time
from collections import Counter, defaultdict
from typing import TypedDict

from pydantic import SecretStr

from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import Candidate, Finding, ScanRequest, SourceFile, Span
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor, file_type
from secret_scanner.infrastructure.ml.b0 import build_backend
from secret_scanner.infrastructure.ml.bundles import HybridScorer, Scorer
from secret_scanner.infrastructure.ml.evaluation import binary_counts, end_to_end, overlap
from secret_scanner.infrastructure.ml.experiments import FileEvaluation


class JudgedScope(TypedDict):
    mode: str
    full_source_files: int
    extracted_candidates: int
    model_candidates_for_judged_quality: int
    unjudged_model_findings_exhaustive: bool
    profile_files: int
    profile_paths_sha256: str
    profile_paths: list[str]
    runtime_scope: str
    quality_scope: str


class JudgedEvaluation(TypedDict):
    metrics: dict[str, float]
    coverage: dict[str, int]
    bypass_enabled: bool
    slices: dict[str, dict[str, float]]
    scope: JudgedScope
    full_file_profile: FileEvaluation


class GivenCandidates:
    def __init__(self, candidates: tuple[Candidate, ...]) -> None:
        self.candidates = candidates

    def extract(self, source: SourceFile) -> tuple[Candidate, ...]:
        return self.candidates


def read_candidates(
    extractor: TextCandidateExtractor, path: str, content: str
) -> tuple[SourceFile, tuple[Candidate, ...]]:
    source = SourceFile(path=path, content=SecretStr(content))
    return source, extractor.extract(source)


def judged_spans(rows: list[CanonicalSample]) -> list[Span]:
    grouped: dict[Span, list[CanonicalSample]] = defaultdict(list)
    for row in rows:
        if row.span is not None:
            grouped[row.span].append(row)
    return [
        span
        for span, items in grouped.items()
        if items[0].binary_label is not None and len({r.binary_label for r in items}) == 1
    ]


def counts_metrics(counts: Counter[str], files: int, byte_count: int) -> dict[str, float]:
    result = binary_counts(counts["tp"], counts["fp"], counts["fn"])
    positive = counts["positive_annotations"]
    result.update(
        candidate_recall=counts["extracted_positive"] / positive if positive else 0.0,
        positive_annotations=float(positive),
        fp_per_file=counts["fp"] / files if files else 0.0,
        fp_per_mib=counts["fp"] / (byte_count / 1048576) if byte_count else 0.0,
        bypass_tp=float(counts["bypass_tp"]),
        bypass_fp=float(counts["bypass_fp"]),
        bypass_unjudged=float(counts["bypass_unjudged"]),
        bypass_judged=float(counts["bypass_tp"] + counts["bypass_fp"]),
        bypass_precision_defined=float(counts["bypass_tp"] + counts["bypass_fp"] > 0),
        bypass_precision=counts["bypass_tp"] / (counts["bypass_tp"] + counts["bypass_fp"])
        if counts["bypass_tp"] + counts["bypass_fp"]
        else 0.0,
        judged_overlap_needs_review=float(counts["needs_review"]),
    )
    return result


def evaluate_judged(
    records: list[CanonicalSample],
    files: dict[str, str],
    split: str,
    scorer: Scorer,
    *,
    selected_paths: list[str],
    bypass_enabled: bool = True,
) -> JudgedEvaluation:
    from secret_scanner.infrastructure.ml.experiments import evaluate_files

    started = time.perf_counter()
    annotations: dict[str, list[CanonicalSample]] = defaultdict(list)
    for r in records:
        if r.split == split:
            annotations[r.path].append(r)
    extractor = TextCandidateExtractor()
    backend = build_backend(scorer, SecretStr(secrets.token_hex(32)), bypass_enabled=bypass_enabled)
    totals: Counter[str] = Counter()
    by_type: dict[str, Counter[str]] = defaultdict(Counter)
    type_files: Counter[str] = Counter()
    type_bytes: Counter[str] = Counter()
    coverage: Counter[str] = Counter()
    byte_count = 0
    for number, (path, rows) in enumerate(sorted(annotations.items())):
        kind = file_type(path)
        type_files[kind] += 1
        content = files.get(path)
        candidates: tuple[Candidate, ...] = ()
        findings: list[Finding] = []
        if content is None:
            coverage["missing"] += 1
        else:
            size = len(content.encode())
            byte_count += size
            type_bytes[kind] += size
            try:
                source, candidates = read_candidates(extractor, path, content)
            except ValueError, OverflowError:
                coverage["resource_limit_or_encoding"] += 1
            else:
                spans = judged_spans(rows)
                selected = tuple(
                    c
                    for c in candidates
                    if any(overlap(c.span, s) for s in spans)
                    or (bypass_enabled and backend.bypass.match(c) is not None)
                )
                backend.extractor = GivenCandidates(selected)
                result = backend.scan(ScanRequest(request_id=f"quality-{number}", files=(source,)))
                if result.status == "failed":
                    raise ValueError("quality_inference_failed")
                coverage[result.coverage.files[0].status] += 1
                findings.extend(result.findings)
                totals["scored_overlap_candidates"] += len(selected)
        metrics = end_to_end(
            findings, list(candidates), rows, 1, len(content.encode()) if content else 0
        )
        stats = Counter(
            {
                k: round(metrics[k])
                for k in [
                    "tp",
                    "fp",
                    "fn",
                    "positive_annotations",
                    "bypass_tp",
                    "bypass_fp",
                    "bypass_unjudged",
                    "needs_review",
                ]
            }
        )
        stats["extracted_positive"] = round(
            metrics["candidate_recall"] * metrics["positive_annotations"]
        )
        totals.update(stats)
        by_type[kind].update(stats)
        totals["extracted_candidates"] += len(candidates)
    metrics = counts_metrics(totals, len(annotations), byte_count)
    metrics["quality_evaluation_seconds"] = time.perf_counter() - started
    selected_set = set(selected_paths)
    saved_cache = scorer.encoder.cache if isinstance(scorer, HybridScorer) else None
    if isinstance(scorer, HybridScorer):
        scorer.encoder.cache = None
    try:
        profile = evaluate_files(
            [r for r in records if r.path in selected_set],
            {p: files[p] for p in selected_paths if p in files},
            split,
            scorer,
            bypass_enabled=bypass_enabled,
        )
    finally:
        if isinstance(scorer, HybridScorer):
            scorer.encoder.cache = saved_cache
    metrics.update(
        {
            k: v
            for k, v in profile["metrics"].items()
            if k
            in {
                "runtime_seconds",
                "peak_rss_mib",
                "encoder_peak_mps_mib",
                "files_per_second",
                "candidates_per_second",
                "average_file_latency_ms",
            }
        }
    )
    import hashlib

    digest = hashlib.sha256("\n".join(selected_paths).encode()).hexdigest()
    return {
        "metrics": metrics,
        "coverage": dict(coverage),
        "bypass_enabled": bypass_enabled,
        "slices": {
            kind: counts_metrics(c, type_files[kind], type_bytes[kind])
            for kind, c in by_type.items()
        },
        "scope": {
            "mode": "all_source_judged_exact_with_full_file_profile",
            "full_source_files": len(annotations),
            "extracted_candidates": totals["extracted_candidates"],
            "model_candidates_for_judged_quality": totals["scored_overlap_candidates"],
            "unjudged_model_findings_exhaustive": False,
            "profile_files": len(selected_paths),
            "profile_paths_sha256": digest,
            "profile_paths": selected_paths,
            "runtime_scope": "complete pipeline on profile files; embedding cache disabled",
            "quality_scope": (
                "all judged annotations on every original file; extractor misses included"
            ),
        },
        "full_file_profile": profile,
    }
