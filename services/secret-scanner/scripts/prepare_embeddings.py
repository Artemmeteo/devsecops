import argparse
import json
import os
import time
from pathlib import Path

import numpy as np

from secret_scanner.bootstrap.settings import resolve_device
from secret_scanner.infrastructure.data.snapshot import experiment_snapshot, read_snapshot
from secret_scanner.infrastructure.extraction.features import HandcraftedFeatures
from secret_scanner.infrastructure.ml.context import (
    CODEBERT,
    CODET5,
    ContextPolicy,
    FrozenContextEncoder,
)
from secret_scanner.infrastructure.ml.embeddings import log_embeddings
from secret_scanner.infrastructure.ml.experiments import fixed_candidates, start_tracking
from secret_scanner.infrastructure.registry.mlflow import use_artifact_proxy

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("--root", type=Path, required=True)
parser.add_argument("--tracking-uri", default="http://127.0.0.1:5001")
parser.add_argument("--threads", type=int, default=2)
options = parser.parse_args()
root = options.root
use_artifact_proxy()
start_tracking(options.tracking_uri)
ref, snapshot = experiment_snapshot(root, options.tracking_uri)
records, files = read_snapshot(snapshot, ref["digest"])
if {r.source for r in records} != {"creddata"}:
    raise ValueError("creddata_only_required")
metadata = json.loads((snapshot / "metadata.json").read_text())
if {s["source"] for s in metadata["sources"]} != {"creddata"}:
    raise ValueError("creddata_only_required")
print(
    json.dumps({"sources": ["creddata"], "digest": ref["digest"], "split_unchanged": True}),
    flush=True,
)
for variant, model in [("E0", CODEBERT), ("E1", CODET5)]:
    policy = ContextPolicy(pooling="mean" if variant == "E0" else "first_project_normalize")
    device = resolve_device("auto")
    try:
        encoder = FrozenContextEncoder(
            root / "encoders" / model[0].split("/")[-1],
            model,
            policy,
            device=device,
            cache=root / (variant + "-embeddings.sqlite"),
            snapshot=ref["digest"],
            threads=options.threads,
        )
        import torch

        (torch.ones(2, device=device) * 2).cpu()
    except Exception:
        if device == "cpu":
            raise
        device = "cpu"
        encoder = FrozenContextEncoder(
            root / "encoders" / model[0].split("/")[-1],
            model,
            policy,
            device=device,
            cache=root / (variant + "-embeddings.sqlite"),
            snapshot=ref["digest"],
            threads=options.threads,
        )
    for split in ["train", "validation"]:
        out = root / (variant + "-" + split + ".npz")
        if out.exists():
            continue
        started = time.perf_counter()
        candidates, labels, stats = fixed_candidates(records, files, split)
        group_by_path = {r.path: r.dedup_group for r in records if r.split == split}
        embeddings = encoder.encode(candidates)
        np.savez_compressed(
            out,
            embeddings=np.asarray(embeddings, dtype="float32"),
            features=np.asarray(HandcraftedFeatures().extract(candidates)),
            labels=np.array(labels),
            ids=np.array([c.candidate_id for c in candidates]),
            groups=np.array([group_by_path[c.path] for c in candidates]),
            digest=ref["digest"],
            model=model[0],
            revision=model[1],
            policy=policy.model_dump_json(),
            device=device,
        )
        print(
            json.dumps(
                {
                    "variant": variant,
                    "split": split,
                    "device": device,
                    "count": len(labels),
                    "seconds": time.perf_counter() - started,
                    "cache_hits": encoder.hits,
                    "encoded": encoder.misses,
                }
            ),
            flush=True,
        )
    encoder.close()
    del encoder
    import gc

    gc.collect()
    print(json.dumps(log_embeddings(root, variant, ref, records)), flush=True)
