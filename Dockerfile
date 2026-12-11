# syntax=docker/dockerfile:1.7

FROM ghcr.io/astral-sh/uv:0.11.23 AS uv

FROM python:3.14-slim-bookworm AS application

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

COPY --from=uv /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md ./

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

COPY src/ ./src/

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev \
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

FROM application AS code-worker

USER root
ARG TARGETARCH
COPY services/code-analyzer/pyproject.toml services/code-analyzer/uv.lock services/code-analyzer/README.md ./services/code-analyzer/
COPY services/code-analyzer/src ./services/code-analyzer/src
COPY services/code-analyzer/rules/semgrep ./services/code-analyzer/rules/semgrep
RUN --mount=type=cache,target=/root/.cache/uv \
    case "$TARGETARCH" in \
        amd64|arm64) ;; \
        *) echo "Semgrep worker supports linux/amd64 and linux/arm64" >&2; exit 1 ;; \
    esac \
    && uv sync --frozen --no-dev --no-editable --extra code-scan \
    && UV_PROJECT_ENVIRONMENT=/opt/semgrep/.venv uv sync --project /app/services/code-analyzer \
        --frozen --no-dev --extra semgrep --no-install-project --no-build-package semgrep \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/agenticsec/semgrep

USER 10001:10001
ENV TMPDIR=/var/lib/agenticsec/semgrep
RUN test "$(id -u)" = 10001 && test "$(id -g)" = 10001 && test -w "$TMPDIR" \
    && test "$(SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off \
               SEMGREP_SETTINGS_FILE="$TMPDIR/build-settings.yml" SEMGREP_LOG_FILE=/dev/null \
               /opt/semgrep/.venv/bin/semgrep --version)" = 1.187.0 \
    && rm -f "$TMPDIR/build-settings.yml"

HEALTHCHECK NONE
CMD ["python", "-m", "agenticsec.bootstrap.project_pipeline", "worker", "--pool", "code"]

FROM python:3.14-slim-bookworm AS config-tools
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libseccomp-dev
COPY services/config-analyzer/runtime/trivy-offline.c /build/
RUN gcc -O2 -Wall -Wextra -Werror /build/trivy-offline.c -lseccomp -o /build/trivy-offline \
    && cp -L /usr/lib/*/libseccomp.so.2 /build/libseccomp.so.2

FROM python:3.14-slim-bookworm AS trivy-config-release
ARG TARGETARCH
COPY services/config-analyzer/trivy-release.json /build/
RUN python - <<'PY'
import hashlib, json, os, shutil, tarfile, urllib.request
from pathlib import Path

root = Path("/build")
manifest = json.loads((root / "trivy-release.json").read_bytes())
artifact = manifest["linux"][os.environ["TARGETARCH"]]
archive = root / artifact["archive"]
with urllib.request.urlopen(manifest["source"] + archive.name, timeout=60) as response:
    with archive.open("wb") as dest:
        shutil.copyfileobj(response, dest)
with archive.open("rb") as stream:
    if hashlib.file_digest(stream, "sha256").hexdigest() != artifact["archive_sha256"]:
        raise SystemExit("trivy_archive_digest_mismatch")
with tarfile.open(archive) as bundle:
    for name in ("trivy", "LICENSE"):
        with bundle.extractfile(name) as source, (root / name).open("wb") as dest:
            shutil.copyfileobj(source, dest)
with (root / "trivy").open("rb") as stream:
    if hashlib.file_digest(stream, "sha256").hexdigest() != artifact["binary_sha256"]:
        raise SystemExit("trivy_binary_digest_mismatch")
PY

FROM application AS config-worker
USER root
ENV TMPDIR=/work \
    AGENTICSEC_TRIVY_CONFIG__STAGING_ROOT=/work \
    AGENTICSEC_TRIVY_CONFIG__EXECUTABLE=/opt/agenticsec/bin/trivy \
    AGENTICSEC_TRIVY_CONFIG__SANDBOX_EXECUTABLE=/opt/agenticsec/bin/trivy-offline
COPY services/config-analyzer/pyproject.toml services/config-analyzer/README.md services/config-analyzer/trivy-release.json ./services/config-analyzer/
COPY services/config-analyzer/src ./services/config-analyzer/src
RUN --mount=type=cache,target=/root/.cache/uv \
    install -d -m 0700 -o 10001 -g 10001 /work \
    && uv sync --frozen --no-dev --extra config-scan
COPY --from=config-tools /build/libseccomp.so.2 /lib/libseccomp.so.2
COPY --from=config-tools /usr/share/doc/libseccomp2/copyright /opt/agenticsec/LICENSE.libseccomp
COPY --from=config-tools --chmod=0555 /build/trivy-offline /opt/agenticsec/bin/
COPY --from=trivy-config-release --chmod=0555 /build/trivy /opt/agenticsec/bin/
COPY --from=trivy-config-release /build/LICENSE /opt/agenticsec/LICENSE.trivy
COPY services/config-analyzer/runtime/LICENSE.trivy-checks /opt/agenticsec/
USER 10001:10001
HEALTHCHECK NONE
CMD ["python", "-m", "agenticsec.bootstrap.project_pipeline", "worker", "--pool", "config"]

FROM config-tools AS probe-build
COPY services/config-analyzer/runtime/network-probe.c /build/
RUN gcc -O2 -Wall -Wextra -Werror -static /build/network-probe.c -o /build/network-probe

FROM config-worker AS config-worker-test
COPY --from=probe-build --chmod=0555 /build/network-probe /opt/network-probe
COPY tests/trivy_offline_smoke.py /opt/
CMD ["python", "/opt/trivy_offline_smoke.py"]

FROM --platform=$BUILDPLATFORM python:3.14-slim-bookworm AS supply-chain-releases
ARG TARGETARCH
WORKDIR /build
COPY services/supply-chain-analyzer/runtime/releases.json ./
COPY infra/supply-chain/fetch_release.py ./

FROM supply-chain-releases AS trivy-supply-chain-release
RUN python fetch_release.py trivy

FROM supply-chain-releases AS grype-release
RUN python fetch_release.py grype

FROM supply-chain-releases AS skopeo-release
RUN python fetch_release.py skopeo

FROM alpine:edge AS skopeo-libraries
COPY --from=skopeo-release /build/out/skopeo.apk /tmp/skopeo.apk
COPY --from=skopeo-release /build/out/skopeo /tmp/pinned-skopeo
RUN apk add --no-cache /tmp/skopeo.apk \
    && cmp /usr/bin/skopeo /tmp/pinned-skopeo \
    && mkdir -p /out/loader /out/libs /out/etc \
    && for loader in /lib/ld-musl-*.so.1; do \
        cp -L "$loader" /out/loader/ && printf '%s\n' /opt/agenticsec/skopeo/lib \
            > "/out/etc/$(basename "${loader%.so.1}").path" || exit 1; \
    done \
    && ldd /usr/bin/skopeo >/tmp/libraries \
    && awk '$2 == "=>" { print $1, $3 }' /tmp/libraries | while read -r name path; do \
        test "${path#/}" != "$path" && cp -L "$path" "/out/libs/$name" || exit 1; \
    done \
    && /usr/bin/skopeo --version

FROM python:3.14-slim-bookworm AS supply-chain-launcher
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev libseccomp-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
COPY services/supply-chain-analyzer/runtime/offline.c /build/
RUN cc -O2 -Wall -Wextra -Werror /build/offline.c -lseccomp -o /build/offline \
    && cp -L /usr/lib/*/libseccomp.so.2 /build/libseccomp.so.2

FROM application AS supply-chain-worker
USER root
ENV TMPDIR=/work
COPY services/supply-chain-analyzer/pyproject.toml services/supply-chain-analyzer/README.md ./services/supply-chain-analyzer/
COPY services/supply-chain-analyzer/src ./services/supply-chain-analyzer/src
COPY services/supply-chain-analyzer/runtime ./services/supply-chain-analyzer/runtime
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra supply-chain-scan \
    && install -d -m 0700 -o 10001 -g 10001 /work /scratch /staging
COPY --from=supply-chain-launcher /build/libseccomp.so.2 /usr/local/lib/
COPY --from=supply-chain-launcher /usr/share/doc/libseccomp2/copyright /opt/agenticsec/licenses/libseccomp
COPY --from=supply-chain-launcher --chmod=0555 /build/offline /opt/agenticsec/bin/
COPY --from=trivy-supply-chain-release --chmod=0555 /build/out/trivy /opt/agenticsec/bin/
COPY --from=trivy-supply-chain-release /build/out/licenses/ /opt/agenticsec/licenses/trivy/
RUN ldconfig
USER 10001:10001
HEALTHCHECK NONE

FROM supply-chain-worker AS dependencies-worker
COPY --from=grype-release --chmod=0555 /build/out/grype /opt/agenticsec/bin/
COPY --from=grype-release /build/out/licenses/ /opt/agenticsec/licenses/grype/
CMD ["python", "-m", "agenticsec.bootstrap.project_pipeline", "worker", "--pool", "dependencies"]

FROM supply-chain-worker AS image-worker
COPY --from=skopeo-libraries /out/loader/ /usr/lib/
COPY --from=skopeo-libraries /out/libs/ /opt/agenticsec/skopeo/lib/
COPY --from=skopeo-libraries /out/etc/ /etc/
COPY --from=skopeo-release --chmod=0555 /build/out/skopeo /opt/agenticsec/bin/
COPY --from=skopeo-release /build/out/licenses/ /opt/agenticsec/licenses/skopeo/
COPY --from=application /usr/share/common-licenses/Apache-2.0 /opt/agenticsec/licenses/skopeo/Apache-2.0
RUN /opt/agenticsec/bin/skopeo --version
CMD ["python", "-m", "agenticsec.bootstrap.project_pipeline", "worker", "--pool", "image"]

FROM application AS project-review-runtime
USER root
COPY services/project-review/pyproject.toml services/project-review/README.md ./services/project-review/
COPY services/project-review/src ./services/project-review/src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra project-review
USER 10001:10001

FROM project-review-runtime AS project-review-exporter
USER root
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra project-review --extra project-review-telemetry
USER 10001:10001

FROM project-review-runtime AS project-review-worker
USER root
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra project-review-llm --extra project-review-telemetry
USER 10001:10001
HEALTHCHECK NONE
CMD ["python", "-m", "agenticsec.bootstrap.project_review", "worker"]

FROM application AS secret-worker
USER root
COPY services/secret-scanner/pyproject.toml services/secret-scanner/README.md ./services/secret-scanner/
COPY services/secret-scanner/src ./services/secret-scanner/src
COPY services/secret-scanner/scanners/betterleaks-catalog.json services/secret-scanner/scanners/betterleaks.toml \
    ./services/secret-scanner/scanners/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra secret-scan
USER 10001:10001
HEALTHCHECK NONE
CMD ["python", "-m", "agenticsec.bootstrap.project_pipeline", "worker", "--pool", "secret"]

FROM application AS app
