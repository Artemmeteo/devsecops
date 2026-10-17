# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.11.23 AS uv
FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
COPY --from=uv /uv /bin/uv
WORKDIR /app
ARG BACKEND_EXTRAS="--extra registry --extra b0"
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy SECRET_SCANNER_DEVICE=cpu SECRET_SCANNER_IN_CONTAINER=true HOME=/tmp HF_HOME=/tmp/huggingface HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 MLFLOW_ENABLE_ARTIFACTS_PROGRESS_BAR=false
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra http ${BACKEND_EXTRAS} --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra http ${BACKEND_EXTRAS}
USER 10001:10001
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/readyz', timeout=3)"]
CMD ["uvicorn", "--factory", "secret_scanner.presentation.http.app:create_app", "--host", "0.0.0.0", "--port", "8001", "--workers", "1", "--no-access-log"]
