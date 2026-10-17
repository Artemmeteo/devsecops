# ruff: noqa: ANN401, TRY301

import secrets
import time
from collections import Counter, defaultdict
from typing import Any

from pydantic import SecretStr

from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import Candidate, Finding, ScanRequest, SourceFile, Span
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor, file_type
from secret_scanner.infrastructure.ml.b0 import build_backend
from secret_scanner.infrastructure.ml.evaluation import binary_counts, end_to_end, overlap


class GivenCandidates:
    def __init__(self, candidates: tuple[Candidate, ...]) -> None:
        self.candidates = candidates

    def extract(self, source: SourceFile) -> tuple[Candidate, ...]:
        return self.candidates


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
    scorer: Any,
    *,
    selected_paths: list[str],
    bypass_enabled: bool = True,
) -> dict[str, Any]:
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
                source = SourceFile(path=path, content=SecretStr(content))
                candidates = extractor.extract(source)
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
            except (ValueError, OverflowError):
                # Inference errors must not masquerade as successful quality metrics.
                if candidates:
                    raise
                coverage["resource_limit_or_encoding"] += 1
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
    # Original complete scanner, all candidates, no annotation filtering or embedding cache.
    selected_set = set(selected_paths)
    saved_cache = scorer.encoder.cache if hasattr(scorer, "encoder") else None
    if hasattr(scorer, "encoder"):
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
        if hasattr(scorer, "encoder"):
            scorer.encoder.cache = saved_cache
    # Runtime/resource numbers explicitly refer to the complete-file profile.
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
