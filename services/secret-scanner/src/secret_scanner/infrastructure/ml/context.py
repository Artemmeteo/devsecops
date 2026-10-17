# ruff: noqa: ANN401

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from secret_scanner.domain.base import ValueModel
from secret_scanner.domain.models import Candidate

CODEBERT = ("microsoft/codebert-base", "3b0952feddeffad0063f274080e3c23d75e7eb39")
STAR = ("bigcode/starencoder", "ad54e8bf302bc64f8429b275def2e54c488c7fc9")
CODET5 = ("Salesforce/codet5p-110m-embedding", "d9f3a534af4252f04b10cd9f78e05037542d10f6")


class ContextPolicy(ValueModel):
    version: Literal["context-3.2"] = "context-3.2"
    window_codepoints: int = Field(default=128, ge=8, le=128)
    max_tokens: int = Field(default=48, ge=24, le=256)
    mask_value: bool = True
    marker: Literal["[VALUE]"] = "[VALUE]"
    truncation: Literal["anchor_budget"] = "anchor_budget"
    pooling: Literal["mean", "first_project_normalize"] = "mean"


def context_parts(candidate: Candidate, policy: ContextPolicy) -> tuple[str, str, str]:
    context = candidate.context.get_secret_value()
    raw = candidate.raw_value.get_secret_value()
    start = candidate.context_value_start
    if start is None:
        start = context.find(raw)
        if start < 0:
            raise ValueError("candidate_context_anchor_missing")
    left = context[max(0, start - policy.window_codepoints) : start]
    right = context[start + len(raw) : start + len(raw) + policy.window_codepoints]
    value = policy.marker if policy.mask_value else raw[:128]
    anchor = candidate.variable_name.get_secret_value()[:64] + " = " + value
    return left, anchor, right


def token_ids(tokenizer: Any, candidate: Candidate, policy: ContextPolicy) -> list[int]:
    left, _anchor, right = context_parts(candidate, policy)

    def encode(text: str) -> Any:
        return tokenizer.encode(text, add_special_tokens=False)

    # Reserve the anchor before trimming surroundings. Marker is ordinary vocabulary, never added.
    special = tokenizer.num_special_tokens_to_add(pair=False)
    budget = policy.max_tokens - special
    value = policy.marker if policy.mask_value else candidate.raw_value.get_secret_value()[:128]
    value_tokens = encode(value)[: max(4, budget // 3)]
    name_tokens = encode(candidate.variable_name.get_secret_value()[:64])[:8]
    center = name_tokens + encode(" = ") + value_tokens
    center = center[-budget:]
    remaining = budget - len(center)
    prefix = encode(left)[-remaining // 2 :]
    suffix = encode(right)[: remaining - len(prefix)]
    return list(tokenizer.build_inputs_with_special_tokens(prefix + center + suffix))


def cache_key(
    snapshot: str, candidate: Candidate, model: tuple[str, str], policy: ContextPolicy
) -> str:
    payload = [
        snapshot,
        candidate.candidate_id,
        candidate.path,
        model,
        policy.model_dump(),
        hashlib.sha256(repr(context_parts(candidate, policy)).encode()).hexdigest(),
    ]
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class FrozenContextEncoder:
    def __init__(
        self,
        directory: Path,
        model: tuple[str, str],
        policy: ContextPolicy,
        device: str = "cpu",
        batch_size: int = 32,
        cache: Path | None = None,
        snapshot: str = "inference",
    ) -> None:
        import torch
        from transformers import AutoTokenizer, RobertaModel, T5Config, T5EncoderModel

        torch.set_num_threads(2)
        self.torch = torch
        self.model_id = model
        self.policy = policy
        self.device = device
        self.batch_size = batch_size
        self.snapshot = snapshot
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(directory), local_files_only=True, trust_remote_code=False
        )
        self.projection = None
        if model[0] == CODEBERT[0]:
            self.model = RobertaModel.from_pretrained(str(directory), local_files_only=True)
            self.dimension = 768
        elif model[0] == CODET5[0]:
            # Matches pinned Salesforce implementation, reviewed during acquisition. No remote code.
            config = json.loads((directory / "config.json").read_text())
            config.pop("model_type", None)
            self.model = T5EncoderModel(T5Config(**config))
            if (directory / "model.safetensors.index.json").is_file():
                from safetensors.torch import load_file

                index = json.loads((directory / "model.safetensors.index.json").read_text())[
                    "weight_map"
                ]
                state = {}
                for filename in sorted(set(index.values())):
                    path = directory / filename
                    if not path.resolve().is_relative_to(directory.resolve()) or path.is_symlink():
                        raise ValueError("encoder_shard_path")
                    state.update(load_file(str(path)))
            else:
                state = torch.load(
                    directory / "pytorch_model.bin", map_location="cpu", weights_only=True
                )
            self.projection = torch.nn.Linear(self.model.config.d_model, 256)
            self.projection.load_state_dict(
                {k[5:]: v for k, v in state.items() if k.startswith("proj.")}
            )
            self.model.load_state_dict(
                {k: v for k, v in state.items() if not k.startswith("proj.")}, strict=True
            )
            self.projection.eval().requires_grad_(False).to(device)
            self.dimension = 256
        else:
            raise ValueError("unsupported_pinned_encoder")
        self.model.eval().requires_grad_(False).to(device)
        self.cache = None
        if cache:
            cache.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.cache = sqlite3.connect(cache)
            self.cache.execute(
                "CREATE TABLE IF NOT EXISTS vectors (key TEXT PRIMARY KEY, vector BLOB NOT NULL)"
            )
        self.hits = 0
        self.misses = 0
        self.fallback = "none"
        self.peak_mps_bytes = 0

    def encode(self, candidates: tuple[Candidate, ...]) -> tuple[tuple[float, ...], ...]:
        import numpy as np

        torch = self.torch
        result: list[Any] = [None] * len(candidates)
        pending: dict[str, tuple[list[int], list[int], str]] = {}
        for index, candidate in enumerate(candidates):
            key = cache_key(self.snapshot, candidate, self.model_id, self.policy)
            row = (
                self.cache.execute("SELECT vector FROM vectors WHERE key=?", (key,)).fetchone()
                if self.cache
                else None
            )
            if row is not None:
                vector: Any = np.frombuffer(row[0], dtype="float32")
                if len(vector) != self.dimension or not np.isfinite(vector).all():
                    raise ValueError("invalid_embedding_cache")
                result[index] = tuple(vector.tolist())
                self.hits += 1
                continue
            ids = token_ids(self.tokenizer, candidate, self.policy)
            token_key = hashlib.sha256(json.dumps(ids).encode()).hexdigest()
            if token_key not in pending:
                pending[token_key] = (ids, [], key)
            pending[token_key][1].append(index)
        items = list(pending.values())
        for offset in range(0, len(items), self.batch_size):
            batch = items[offset : offset + self.batch_size]
            ids_batch = [b[0] for b in batch]
            ids_batch += [ids_batch[0]] * (self.batch_size - len(ids_batch))
            inputs = self.tokenizer.pad(
                {"input_ids": ids_batch},
                padding="max_length",
                max_length=self.policy.max_tokens,
                return_tensors="pt",
            )
            inputs = {
                k: v.to(self.device)
                for k, v in inputs.items()
                if k in {"input_ids", "attention_mask"}
            }
            try:
                vectors = self._forward(inputs)
            except RuntimeError:
                if self.device != "mps":
                    raise
                self.model.to("cpu")
                if self.projection is not None:
                    self.projection.to("cpu")
                self.device = "cpu"
                self.fallback = "mps_runtime_operation_failed_cpu"
                torch.mps.empty_cache()
                inputs = {k: v.cpu() for k, v in inputs.items()}
                vectors = self._forward(inputs)
            if self.device == "mps":
                self.peak_mps_bytes = max(self.peak_mps_bytes, torch.mps.driver_allocated_memory())
            values = vectors[: len(batch)].float().cpu().numpy()
            for (_, indices, _), vector in zip(batch, values, strict=True):
                if not np.isfinite(vector).all():
                    raise ValueError("nonfinite_embedding")
                for index in indices:
                    result[index] = tuple(vector.tolist())
                    if self.cache:
                        key = cache_key(
                            self.snapshot, candidates[index], self.model_id, self.policy
                        )
                        self.cache.execute(
                            "INSERT OR REPLACE INTO vectors VALUES (?,?)", (key, vector.tobytes())
                        )
                self.misses += 1
            if self.cache:
                self.cache.commit()
        return tuple(result)

    def _forward(self, inputs: dict[str, Any]) -> Any:
        torch = self.torch
        with torch.inference_mode():
            hidden = self.model(**inputs).last_hidden_state
            if self.projection is not None:
                return torch.nn.functional.normalize(self.projection(hidden[:, 0, :]), dim=-1)
            mask = inputs["attention_mask"].unsqueeze(-1)
            return (hidden * mask).sum(1) / mask.sum(1)

    def close(self) -> None:
        if self.cache:
            self.cache.close()
            self.cache = None
        self.model.to("cpu")
        if self.projection is not None:
            self.projection.to("cpu")
        if self.device == "mps":
            self.torch.mps.empty_cache()
