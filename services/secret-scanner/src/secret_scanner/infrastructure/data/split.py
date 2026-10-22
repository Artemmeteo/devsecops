import hashlib
import re
from collections import defaultdict
from typing import Literal, TypedDict

from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.infrastructure.extraction.features import entropy

SPLIT_VERSION = "repository-dedup-2.1"


class RepositoryAssignment(TypedDict):
    group: str
    split: Literal["train", "validation", "test"]


class SplitAudit(TypedDict):
    version: str
    seed: int
    ratios: list[float]
    repositories: dict[str, RepositoryAssignment]
    group_leakage: int
    near_context_edges: int
    duplicate_file_groups: int
    value_groups: int
    common_values_exempted: int
    cross_split_common_values: int
    policy: str


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def split_records(
    records: list[CanonicalSample], files: dict[str, str], seed: int = 20261016
) -> tuple[list[CanonicalSample], SplitAudit]:
    parents = {r.repository_id: r.repository_id for r in records}

    def find(item: str) -> str:
        while parents[item] != item:
            parents[item] = parents[parents[item]]
            item = parents[item]
        return item

    def join(items: set[str]) -> None:
        roots = sorted({find(x) for x in items})
        for root in roots[1:]:
            parents[root] = roots[0]

    groups: dict[str, set[str]] = defaultdict(set)
    values: dict[str, set[str]] = defaultdict(set)
    contexts: dict[str, set[str]] = defaultdict(set)
    file_repos: dict[str, set[str]] = defaultdict(set)
    for r in records:
        groups["origin:" + r.repository_group].add(r.repository_id)
        file_repos[r.path].add(r.repository_id)
        value = r.raw_value.get_secret_value()
        if len(value) >= 12 and entropy(value) >= 3.0:
            values[digest(value)].add(r.repository_id)
        context = r.context.get_secret_value()
        normalized = re.sub(
            r"\s+", " ", context.replace(value, "<VALUE>") if value else context
        ).strip()
        if len(normalized) >= 80:
            contexts[digest(normalized)].add(r.repository_id)
    for path, text in files.items():
        groups["file:" + digest(text)].update(file_repos[path])
        normalized = re.sub(r"\s+", " ", text).strip()
        if len(normalized) >= 200:
            groups["file-normalized:" + digest(normalized)].update(file_repos[path])
    for key, repos in values.items():
        if len(repos) <= 10:
            groups["value:" + key].update(repos)
    for key, repos in contexts.items():
        if len(repos) <= 10:
            groups["context:" + key].update(repos)
    sketches: dict[str, list[tuple[set[str], str]]] = defaultdict(list)
    near_edges = 0
    for r in records:
        value = r.raw_value.get_secret_value()
        context = r.context.get_secret_value()
        tokens = re.findall(r"\w+|[^\w\s]", context.replace(value, "VALUE") if value else context)
        shingles = {digest(" ".join(tokens[i : i + 5]))[:16] for i in range(len(tokens) - 4)}
        if len(shingles) < 15:
            continue
        anchors = sorted(shingles)[:3]
        for anchor in anchors:
            # Ceiling: an anchor stops collecting files after 100 entries, so larger template
            # families are not near-dup joined; use MinHash LSH to lift it.
            if len(sketches[anchor]) >= 100:
                continue
            for other, repo in sketches[anchor]:
                if (
                    repo != r.repository_id
                    and len(other & shingles) / len(other | shingles) >= 0.85
                ):
                    join({repo, r.repository_id})
                    near_edges += 1
            sketches[anchor].append((shingles, r.repository_id))
    for repos in groups.values():
        join(repos)
    assignments: dict[str, RepositoryAssignment] = {}
    for repo in sorted(parents):
        group = find(repo)
        number = int(digest(f"{seed}:{group}")[:12], 16) / 16**12
        assignments[repo] = {
            "group": group,
            "split": "train" if number < 0.7 else "validation" if number < 0.85 else "test",
        }
    result = [
        r.model_copy(
            update={
                "dedup_group": assignments[r.repository_id]["group"],
                "split": assignments[r.repository_id]["split"] if r.path in files else "excluded",
            }
        )
        for r in records
    ]
    leakage = sum(
        len({assignments[repo]["split"] for repo in repos}) > 1 for repos in groups.values()
    )
    if leakage:
        raise ValueError("group_leakage")
    audit: SplitAudit = {
        "version": SPLIT_VERSION,
        "seed": seed,
        "ratios": [0.7, 0.15, 0.15],
        "repositories": assignments,
        "group_leakage": leakage,
        "near_context_edges": near_edges,
        "duplicate_file_groups": sum(
            len(v) > 1 for k, v in groups.items() if k.startswith("file:")
        ),
        "value_groups": len(values),
        "common_values_exempted": sum(len(v) > 10 for v in values.values()),
        "cross_split_common_values": sum(
            len(v) > 10 and len({assignments[x]["split"] for x in v}) > 1 for v in values.values()
        ),
        "policy": (
            "repository/origin + exact files + whitespace-normalized files + informative "
            "values (>=12 chars,entropy>=3,<=10 repos) + exact masked context + shingle "
            "Jaccard>=0.85; common templates excluded; no claim all forks identifiable"
        ),
    }
    return result, audit
