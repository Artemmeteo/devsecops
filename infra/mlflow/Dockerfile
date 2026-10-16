# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.11.23 AS uv
FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
COPY --from=uv /uv /bin/uv
WORKDIR /opt/mlflow
ENV PATH="/opt/mlflow/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev
COPY server.py init_bucket.py smoke.py ./
USER 10001:10001
CMD ["python", "server.py"]
