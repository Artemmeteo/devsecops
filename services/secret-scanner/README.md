# Secret Scanner

Stage 1 foundation only. No detector, trained model or production `/process` route.
Runtime contracts require only Pydantic. Optional extras: `http`, `registry`,
`training`, `credsweeper`; Betterleaks will be an independently pinned executable.

```bash
uv sync --project services/secret-scanner --frozen --extra http --extra registry
uv run --project services/secret-scanner pytest
uv run --project services/secret-scanner mypy
uv run --project services/secret-scanner uvicorn --factory secret_scanner.presentation.http.app:create_app --port 8001 --no-access-log
```

`/healthz` reports process liveness; `/readyz` always returns 503 at this stage.
See [implementation handoff](docs/implementation/HANDOFF.md).
