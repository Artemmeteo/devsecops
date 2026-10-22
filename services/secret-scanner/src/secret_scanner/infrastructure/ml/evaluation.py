from collections import defaultdict
from typing import TypedDict

from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import Candidate, Finding, Span


class EvaluationProtocol(TypedDict):
    version: str
    primary: str
    quality_scope: str
    quality_equivalence: str
    profile_scope: str
    test_subset_policy: str
    unjudged_and_review_scope: str
    runtime_scope: str
    split_seed: int
    test_policy: str
    match: str
    unannotated: str
    needs_review: str
    precision_target: float
    threshold_grid: list[float]
    negative_threshold: str
    training: str
    type_evaluation: str


PROTOCOL: EvaluationProtocol = {
    "version": "evaluation-3.1",
    "primary": "binary_f2",
    "quality_scope": (
        "every evaluated original file and judged annotation; full extractor; "
        "score every candidate touching a judged span"
    ),
    "quality_equivalence": (
        "other findings cannot affect judged one-to-one TP/FP/FN; no synthetic probabilities"
    ),
    "profile_scope": (
        "default 64 eligible full files per split; reduced test uses explicit subset profile; "
        "complete pipeline"
    ),
    "test_subset_policy": (
        "optional explicit fraction of test files, all annotations per file; "
        "seeded label-independent manifest shared by models; original split/groups unchanged"
    ),
    "unjudged_and_review_scope": (
        "complete-file profile only; exhaustive unjudged model findings not computed"
    ),
    "runtime_scope": (
        "complete-file profile; already loaded components, "
        "original extraction, features and ML included"
    ),
    "split_seed": 20261016,
    "test_policy": (
        "sealed until configurations frozen; explicit evaluate --split test records every use"
    ),
    "match": (
        "same path; half-open span overlap; one-to-one, positive precedence then "
        "stable coordinate order"
    ),
    "unannotated": "unjudged",
    "needs_review": "not positive at operating threshold; report separately",
    "precision_target": 0.9,
    "threshold_grid": [i / 100 for i in range(5, 96, 5)],
    "negative_threshold": "secret_min / 2",
    "training": (
        "fixed extracted candidates with unambiguous T/F span overlap; unknown/X/conflicts excluded"
    ),
    "type_evaluation": "disabled until independently adjudicated labels exist",
}


FULL_SCAN_PROTOCOL: EvaluationProtocol = {
    **PROTOCOL,
    "version": "evaluation-full-scan-3.1",
    "quality_scope": "every original file and judged annotation; score every extracted candidate",
    "quality_equivalence": "direct full-pipeline scan",
    "profile_scope": "all eligible original files in the evaluated split",
    "unjudged_and_review_scope": "all scanned original files",
    "runtime_scope": "full evaluated split; loaded pipeline; extraction, features and ML included",
}


def overlap(a: Span, b: Span) -> bool:
    return (a.start.line, a.start.column) < (b.end.line, b.end.column) and (
        b.start.line,
        b.start.column,
    ) < (a.end.line, a.end.column)


def match_label(candidate: Candidate, annotations: list[CanonicalSample]) -> bool | None:
    matched = [r for r in annotations if r.span is not None and overlap(candidate.span, r.span)]
    labels = {r.binary_label for r in matched}
    if labels == {True}:
        return True
    if labels == {False}:
        return False
    return None


def binary_counts(tp: int, fp: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "tp": float(tp),
        "fp": float(fp),
        "fn": float(fn),
        "precision": precision,
        "recall": recall,
        "f2": 5 * tp / (5 * tp + 4 * fn + fp) if 5 * tp + 4 * fn + fp else 0.0,
    }


def candidate_metrics(labels: list[int], scores: list[float], threshold: float) -> dict[str, float]:
    from sklearn.metrics import average_precision_score, precision_recall_curve

    predicted = [p >= threshold for p in scores]
    result = binary_counts(
        sum(y == 1 and p for y, p in zip(labels, predicted, strict=True)),
        sum(y == 0 and p for y, p in zip(labels, predicted, strict=True)),
        sum(y == 1 and not p for y, p in zip(labels, predicted, strict=True)),
    )
    result["pr_auc"] = float(average_precision_score(labels, scores))
    precision, recall, _ = precision_recall_curve(labels, scores)
    result["recall_at_precision_90"] = max(
        (float(r) for p, r in zip(precision, recall, strict=True) if p >= 0.9), default=0.0
    )
    result["needs_review_rate"] = sum(threshold / 2 < p < threshold for p in scores) / len(scores)
    return result


def end_to_end(
    findings: list[Finding],
    candidates: list[Candidate],
    annotations: list[CanonicalSample],
    file_count: int,
    byte_count: int,
) -> dict[str, float]:
    grouped: dict[tuple[str, Span], list[CanonicalSample]] = defaultdict(list)
    for row in annotations:
        if row.span is not None:
            grouped[row.path, row.span].append(row)
    judged = {
        key: rows[0].binary_label
        for key, rows in grouped.items()
        if len({r.binary_label for r in rows}) == 1 and rows[0].binary_label is not None
    }
    positives = {key for key, label in judged.items() if label}
    candidates_by_path: dict[str, list[Candidate]] = defaultdict(list)
    for c in candidates:
        candidates_by_path[c.path].append(c)
    extracted = sum(
        any(overlap(span, c.span) for c in candidates_by_path[path]) for path, span in positives
    )
    remaining = set(judged)
    judged_by_path: dict[str, list[tuple[str, Span]]] = defaultdict(list)
    for key in judged:
        judged_by_path[key[0]].append(key)
    tp = fp = unjudged = bypass_tp = bypass_fp = bypass_unjudged = review = 0
    seen = set()
    for finding in sorted(
        findings, key=lambda f: (f.path, f.span.start.line, f.span.start.column, f.decision_source)
    ):
        if finding.decision == "needs_review":
            review += 1
            continue
        marker = (finding.path, finding.span)
        if marker in seen:
            continue
        seen.add(marker)
        matches = [
            key
            for key in judged_by_path[finding.path]
            if key in remaining and overlap(key[1], finding.span)
        ]
        matches.sort(
            key=lambda k: (
                not judged[k],
                k[1].start.line,
                k[1].start.column,
                k[1].end.line,
                k[1].end.column,
            )
        )
        if matches:
            key = matches[0]
            remaining.remove(key)
            if judged[key]:
                tp += 1
                bypass_tp += finding.decision_source == "rule"
            else:
                fp += 1
                bypass_fp += finding.decision_source == "rule"
        elif any(overlap(key[1], finding.span) for key in judged_by_path[finding.path]):
            continue
        else:
            unjudged += 1
            bypass_unjudged += finding.decision_source == "rule"
    result = binary_counts(tp, fp, len(positives) - tp)
    result.update(
        candidate_recall=extracted / len(positives) if positives else 0.0,
        positive_annotations=float(len(positives)),
        unjudged=float(unjudged),
        needs_review=float(review),
        fp_per_file=fp / file_count if file_count else 0.0,
        fp_per_mib=fp / (byte_count / 1048576) if byte_count else 0.0,
        bypass_judged=float(bypass_tp + bypass_fp),
        bypass_precision_defined=float(bypass_tp + bypass_fp > 0),
        bypass_tp=float(bypass_tp),
        bypass_fp=float(bypass_fp),
        bypass_unjudged=float(bypass_unjudged),
        bypass_precision=bypass_tp / (bypass_tp + bypass_fp) if bypass_tp + bypass_fp else 0.0,
    )
    return result
