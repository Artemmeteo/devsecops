# Secret Scanner

Stage 2: reproducible dataset snapshots, conservative binary labels, EDA, source
candidate extraction, structural key bypass, CPU CatBoost B0 and a shared evaluator.
The production `/process` route is reserved for stage 4. `/readyz` remains 503.

Runtime/domain/application require only Pydantic. Optional extras:

- `http`, `registry`: stage-1 HTTP contracts and MLflow adapters;
- `data`: the pinned CredData obfuscator's base62 dependency;
- `b0`: CPU CatBoost, MLflow, EDA and local private-key parsing;
- `training`: future encoder work (torch/transformers), unnecessary for B0;
- `credsweeper`: reserved for stage 3.

```bash
uv sync --project services/secret-scanner --frozen --extra http --extra registry --extra b0 --extra data
uv run --project services/secret-scanner --no-sync secret-scanner --help
uv run --project services/secret-scanner --no-sync ruff check services/secret-scanner
cd services/secret-scanner
uv run --no-sync ty check
uv run --no-sync pytest -q
```

All source corpora, caches and trained artifacts belong in the private `.local/`
directory (Git-ignored). Do not print source values, use MLflow autologging with
input examples, or treat the local unauthenticated MLflow server as public hosting.
Dataset references contain run URIs and manifest SHA-256; the loader verifies all
components. A laptop path alone is not a dataset reference.

See [stage 2 results and commands](docs/implementation/stage-02.md),
[contracts](docs/implementation/CONTRACTS.md) and [handoff](docs/implementation/HANDOFF.md).
