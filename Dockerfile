# syntax=docker/dockerfile:1.7

FROM ghcr.io/astral-sh/uv:0.11.23 AS uv

FROM python:3.14-slim-bookworm AS runtime

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

COPY --from=uv /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md ./
COPY services/secret-scanner/pyproject.toml services/secret-scanner/README.md ./services/secret-scanner/
COPY services/secret-scanner/src ./services/secret-scanner/src

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra secret-scan --no-install-project

COPY src/ ./src/

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra secret-scan \
    && groupadd --system --gid 10001 agenticsec \
    && useradd --system --uid 10001 --gid agenticsec --home-dir /app agenticsec \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/agenticsec/snapshots /var/lib/agenticsec/snapshots/.tmp

USER 10001:10001

ENV TMPDIR=/var/lib/agenticsec/snapshots/.tmp
RUN test "$(id -u)" = 10001 && test -w "$TMPDIR" && test -x "$TMPDIR"

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

CMD ["uvicorn", "--factory", "agenticsec.app:get_app", "--host", "0.0.0.0", "--port", "8000"]
