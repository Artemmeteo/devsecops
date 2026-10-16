# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.11.23 AS uv
FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
COPY --from=uv /uv /bin/uv
WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy SECRET_SCANNER_DEVICE=cpu SECRET_SCANNER_IN_CONTAINER=true
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra http --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra http
USER 10001:10001
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/healthz', timeout=3)"]
CMD ["uvicorn", "--factory", "secret_scanner.presentation.http.app:create_app", "--host", "0.0.0.0", "--port", "8001", "--no-access-log", "--log-level", "critical"]
