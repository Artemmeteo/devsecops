"""Aggregate audits only; no values, paths, repository identities or contexts in reports."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from pydantic import SecretStr

from secret_scanner.domain.models import SourceFile
from secret_scanner.infrastructure.data.snapshot import read_snapshot
from secret_scanner.infrastructure.extraction.candidates import TextCandidateExtractor
from secret_scanner.infrastructure.extraction.features import entropy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("reference", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    ref = json.loads(args.reference.read_text())
    rows, files = read_snapshot(Path(ref["local_snapshot"]), ref["digest"])
    value_splits: dict[str, set[str]] = defaultdict(set)
    by_path = {r.path: r.split for r in rows}
    support = {}
    for category in ("password", "api_token", "private_key", "unknown"):
        subset = [
            r
            for r in rows
            if r.normalized_category == category
            and r.binary_label is True
            and r.context_status == "available"
        ]
        support[category] = {
            "samples_with_valid_context": len(subset),
            "repositories": len({r.repository_id for r in subset}),
        }
    negatives = [
        r
        for r in rows
        if r.binary_label is False and r.context_status in {"available", "line_annotation"}
    ]
    support["non_secret"] = {
        "samples_with_valid_context": len(negatives),
        "repositories": len({r.repository_id for r in negatives}),
    }
    positives = [
        r
        for r in rows
        if r.binary_label is True and r.context_status in {"available", "line_annotation"}
    ]
    support["other_secret_binary"] = {
        "samples_with_valid_context": len(positives),
        "repositories": len({r.repository_id for r in positives}),
    }
    for row in rows:
        if row.raw_value.get_secret_value() and row.split != "excluded":
            value_splits[row.raw_value.get_secret_value()].add(row.split)
    cross = [value for value, splits in value_splits.items() if len(splits) > 1]
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    extractor = TextCandidateExtractor()
    for path, text in files.items():
        split = by_path[path]
        try:
            source = SourceFile(path=path, content=SecretStr(text))
            candidates = extractor.extract(source)
            counts[split]["scanned_files"] += 1
            counts[split]["candidates"] += len(candidates)
            counts[split]["syntax_candidates"] += sum(
                c.extraction_quality == "syntax" for c in candidates
            )
            counts[split]["multiline_candidates"] += sum(
                c.span.start.line != c.span.end.line for c in candidates
            )
        except (ValueError, OverflowError):
            counts[split]["files_exceeding_limits_or_binary"] += 1
    result = {
        "snapshot_sha256": ref["digest"],
        "class_suggestions_with_context": support,
        "extractor_counts": dict(counts),
        "cross_split_distinct_exact_values": len(cross),
        "cross_split_low_information_values": sum(
            len(value) < 12 or entropy(value) < 3 for value in cross
        ),
        "cross_split_informative_values": sum(
            len(value) >= 12 and entropy(value) >= 3 for value in cross
        ),
        "policy": (
            "low-information duplicates (short/common strings) are reported, "
            "not used to join unrelated repositories; no raw examples"
        ),
    }
    args.output.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
