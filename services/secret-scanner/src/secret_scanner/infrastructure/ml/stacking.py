# ruff: noqa: ANN401

import hashlib
from typing import Any

from pydantic import Field

from secret_scanner.domain.base import ValueModel


class StackConfig(ValueModel):
    seed: int = 20261016
    folds: int = Field(default=3, ge=2, le=10)
    base_iterations: int = 250
    base_depth: int = 6
    meta_iterations: int = 160
    meta_depth: int = 3
    meta_l2: float = 10.0
    head_epochs: int = 16
    head_hidden: int = 32
    head_weight_decay: float = 0.01
    stopping: str = (
        "fixed training-only budgets; depth 3 / L2 10 meta; no test or validation early stopping"
    )


def fit_a(x: Any, y: Any, config: StackConfig) -> Any:
    from catboost import CatBoostClassifier

    model = CatBoostClassifier(
        iterations=config.base_iterations,
        depth=config.base_depth,
        learning_rate=0.06,
        loss_function="Logloss",
        random_seed=config.seed,
        task_type="CPU",
        thread_count=2,
        allow_writing_files=False,
        verbose=False,
    )
    model.fit(x, y)
    return model


class MLPHead:
    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    def predict(self, values: Any) -> Any:
        import numpy as np

        s = self.state
        x = (np.asarray(values, dtype="float32") - s["mean"]) / s["scale"]
        h = np.tanh(x @ s["w1"].T + s["b1"])
        z = np.clip((h @ s["w2"].T + s["b2"]).reshape(-1), -40, 40)
        return 1 / (1 + np.exp(-z))

    @classmethod
    def fit(cls, x: Any, y: Any, config: StackConfig) -> "MLPHead":
        import numpy as np
        import torch

        torch.set_num_threads(2)
        torch.manual_seed(config.seed)
        mean = x.mean(0).astype("float32")
        scale = np.maximum(x.std(0), 1e-5).astype("float32")
        values = torch.tensor((x - mean) / scale, dtype=torch.float32)
        labels = torch.tensor(y, dtype=torch.float32).reshape(-1, 1)
        model = torch.nn.Sequential(
            torch.nn.Linear(x.shape[1], config.head_hidden),
            torch.nn.Tanh(),
            torch.nn.Linear(config.head_hidden, 1),
        )
        optimizer = torch.optim.AdamW(
            model.parameters(), lr=0.001, weight_decay=config.head_weight_decay
        )
        generator = torch.Generator().manual_seed(config.seed)
        model.train()
        for _ in range(config.head_epochs):
            for indices in torch.randperm(len(y), generator=generator).split(256):
                optimizer.zero_grad()
                loss = torch.nn.functional.binary_cross_entropy_with_logits(
                    model(values[indices]), labels[indices]
                )
                loss.backward()
                optimizer.step()
        return cls(
            {
                "mean": mean,
                "scale": scale,
                "w1": model[0].weight.detach().numpy(),
                "b1": model[0].bias.detach().numpy(),
                "w2": model[2].weight.detach().numpy(),
                "b2": model[2].bias.detach().numpy(),
            }
        )


def meta_features(a: Any, b: Any, x: Any) -> Any:
    import numpy as np

    return np.column_stack(
        [a, b, np.abs(a - b), np.minimum(a, b), np.maximum(a, b), x[:, 0], x[:, -1]]
    )


def group_folds(y: Any, groups: Any, config: StackConfig) -> Any:
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    if len(set(groups)) < config.folds:
        raise ValueError("insufficient_oof_groups")
    folds = list(
        StratifiedGroupKFold(config.folds, shuffle=True, random_state=config.seed).split(
            np.zeros(len(y)), y, groups
        )
    )
    seen: set[int] = set()
    for train, hold in folds:
        if set(groups[train]) & set(groups[hold]) or set(hold) & seen or set(y[train]) != {0, 1}:
            raise ValueError("oof_separation_failed")
        seen.update(hold)
    if seen != set(range(len(y))):
        raise ValueError("oof_coverage_failed")
    return folds


def fit_stack(
    x: Any, embeddings: Any, y: Any, groups: Any, ids: Any, config: StackConfig
) -> tuple[Any, MLPHead, Any, dict[str, Any]]:
    import numpy as np
    from catboost import CatBoostClassifier

    oof_a = np.full(len(y), np.nan)
    oof_b = np.full(len(y), np.nan)
    provenance = []
    for number, (train, hold) in enumerate(group_folds(y, groups, config)):
        a = fit_a(x[train], y[train], config)
        b = MLPHead.fit(embeddings[train], y[train], config)
        oof_a[hold] = a.predict_proba(x[hold], thread_count=2)[:, 1]
        oof_b[hold] = b.predict(embeddings[hold])
        train_groups = sorted(set(str(g) for g in groups[train]))
        provenance.append(
            {
                "fold": number,
                "train_groups": train_groups,
                "train_groups_sha256": hashlib.sha256("\n".join(train_groups).encode()).hexdigest(),
                "heldout_groups": sorted(set(str(g) for g in groups[hold])),
                "predictions": [
                    {
                        "candidate_id": str(ids[i]),
                        "group": str(groups[i]),
                        "p_a": float(oof_a[i]),
                        "p_b": float(oof_b[i]),
                    }
                    for i in hold
                ],
            }
        )
    if not np.isfinite(oof_a).all() or not np.isfinite(oof_b).all():
        raise ValueError("incomplete_oof")
    meta = CatBoostClassifier(
        iterations=config.meta_iterations,
        depth=config.meta_depth,
        l2_leaf_reg=config.meta_l2,
        learning_rate=0.04,
        loss_function="Logloss",
        random_seed=config.seed,
        task_type="CPU",
        thread_count=2,
        allow_writing_files=False,
        verbose=False,
    )
    meta.fit(meta_features(oof_a, oof_b, x), y)
    a = fit_a(x, y, config)
    b = MLPHead.fit(embeddings, y, config)
    return (
        a,
        b,
        meta,
        {"version": "group-oof-3.1", "folds": provenance, "config": config.model_dump()},
    )
