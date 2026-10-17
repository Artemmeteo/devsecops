import argparse
import json
import os
from pathlib import Path

from huggingface_hub import snapshot_download

from secret_scanner.infrastructure.ml.context import CODEBERT, CODET5

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("--output", type=Path, required=True)
root = parser.parse_args().output
root.mkdir(parents=True, exist_ok=True)
for name, revision in [CODEBERT, CODET5]:
    destination = root / name.split("/")[-1]
    snapshot_download(
        name,
        revision=revision,
        local_dir=destination,
        token=False,
        allow_patterns=[
            "config.json",
            "pytorch_model.bin",
            "tokenizer*",
            "vocab.json",
            "merges.txt",
            "special_tokens_map.json",
            "added_tokens.json",
            "README.md",
            "LICENSE*",
        ],
    )
    print(json.dumps({"model": name, "revision": revision, "downloaded": True}), flush=True)
