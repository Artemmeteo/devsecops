const PROJECT_PATH = /^\/api\/v1\/projects\/[^/?#\\]+\/(snapshots|runs)$/;
const RUN_PATH = /^\/api\/v1\/runs\/[^/?#\\]+(?:\/report(?:\/coverage)?|\/reviews)?$/;
const REVIEW_PATH = /^\/api\/v1\/reviews\/[^/?#\\]+$/;
const REVISION = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const DIGEST = /^[0-9a-f]{64}$/;
const IMAGE_DIGEST_REF = /^(?:[^\s/@]+\/)*[^\s/:@]+@sha256:[0-9a-f]{64}$/;
const SBOM_MEDIA_TYPES = new Set(["application/spdx+json", "application/vnd.cyclonedx+json"]);
const SBOM_PART_NAME = "sbom";
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const ERRORS_BY_STATUS = new Map([
  [400, "API отклонил запрос."],
  [401, "Требуется действующий Bearer-токен."],
  [403, "Нет доступа к проекту."],
  [404, "Запрашиваемый ресурс не найден."],
  [408, "Истекло время загрузки архива."],
  [409, "Запрос конфликтует с состоянием запуска."],
  [413, "Превышен лимит загрузки."],
  [415, "Неподдерживаемый формат запроса."],
  [422, "API отклонил данные запроса."],
  [503, "API временно недоступен."],
]);
const ERRORS_BY_CODE = {
  invalid_token: "Требуется действующий Bearer-токен.",
  project_access_denied: "Нет доступа к проекту.",
  invalid_archive: "Не удалось прочитать архив .tar.gz.",
  archive_sha256_mismatch: "Контрольная сумма архива не совпала.",
  invalid_snapshot_metadata: "API отклонил метаданные снимка.",
  invalid_sbom: "API отклонил формат или содержимое SBOM.",
  sbom_sha256_mismatch: "Контрольная сумма SBOM не совпала.",
  upload_limit_exceeded: "Превышен лимит загрузки.",
  snapshot_not_found: "Снимок проекта не найден.",
  profile_not_found: "Выбранный профиль анализа недоступен.",
  run_not_found: "Запуск не найден или недоступен для этого токена.",
  report_not_ready: "Отчёт ещё не готов.",
  idempotency_conflict: "Этот ключ запуска уже использован для другого запроса.",
  snapshot_ingest_overloaded: "Загрузка снимков временно перегружена.",
  snapshot_ingest_unavailable: "Загрузка снимков недоступна.",
  run_admission_full: "Очередь запусков заполнена.",
  run_store_unavailable: "Хранилище запусков временно недоступно.",
  review_not_found: "Review не найден или недоступен для этого токена.",
  review_admission_full: "Очередь Review заполнена.",
  review_store_unavailable: "Хранилище Review временно недоступно.",
};

export class DemoError extends Error {
  constructor(message, status, retryAfterMs, code) {
    super(message);
    this.status = status;
    this.retryAfterMs = retryAfterMs;
    this.code = code;
  }
}

function retryAfterMs(value) {
  if (value === null) return undefined;
  if (/^\d+$/.test(value)) return Number(value) * 1000;
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, date - Date.now());
}

export async function requestJson(path, { method = "GET", token, body, key, signal } = {}) {
  const url = new URL(path, window.location.origin);
  const isApi = PROJECT_PATH.test(path) || RUN_PATH.test(path) || REVIEW_PATH.test(path);
  if (url.origin !== window.location.origin || url.pathname !== path ||
      (!isApi && path !== "/demo/config")) {
    throw new DemoError("Недопустимый адрес API.");
  }

  const headers = new Headers({ Accept: "application/json" });
  if (isApi && token) headers.set("Authorization", `Bearer ${token}`);
  if (key) headers.set("Idempotency-Key", key);
  if (typeof body === "string") headers.set("Content-Type", "application/json");

  let response;
  try {
    response = await fetch(url, {
      method, headers, body, signal,
      mode: "same-origin", credentials: "omit", redirect: "error", cache: "no-store",
    });
  } catch {
    signal?.throwIfAborted();
    throw new DemoError("Не удалось связаться с API.", 0);
  }

  let data;
  try {
    data = await response.json();
  } catch (error) {
    signal?.throwIfAborted();
    if (response.ok && error instanceof TypeError) {
      throw new DemoError("Ответ API был прерван.", 0);
    }
  }

  if (!response.ok) {
    const code = typeof data?.code === "string" && Object.hasOwn(ERRORS_BY_CODE, data.code)
      ? data.code : undefined;
    const description = ERRORS_BY_CODE[code] ?? ERRORS_BY_STATUS.get(response.status) ?? "Ошибка ответа API.";
    throw new DemoError(`${description} (HTTP ${response.status})`, response.status,
      retryAfterMs(response.headers.get("Retry-After")), code);
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new DemoError("API вернул некорректный ответ.");
  }
  return data;
}

export async function sha256Hex(blob) {
  const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function archiveIssue(archive, limits) {
  if (!archive || archive.size === 0) return "Выберите непустой архив .tar.gz.";
  if (!archive.name.toLowerCase().endsWith(".tar.gz")) return "Выберите архив .tar.gz.";
  if (archive.size > limits.max_archive_bytes) return "Размер архива превышает лимит загрузки.";
  return "";
}

export async function registerSnapshot(
  { projectId, repositoryId, revision, archive, sbom, image }, limits, token, signal,
) {
  const issue = archiveIssue(archive, limits);
  if (issue) throw new DemoError(issue);
  if (!REVISION.test(revision)) throw new DemoError("Укажите полный хеш ревизии Git.");

  const sbomFile = sbom?.file;
  if (sbomFile) {
    if (sbomFile.size > limits.max_sbom_bytes) throw new DemoError("Размер SBOM превышает лимит загрузки.");
    if (sbomFile.size === 0) throw new DemoError("Выберите непустой файл SBOM.");
    if (!SBOM_MEDIA_TYPES.has(sbom.mediaType)) throw new DemoError("Выберите формат SBOM.");
  }
  const metadataFields = { repository_id: repositoryId, revision };
  if (image?.reference) {
    const { reference, os, architecture, variant } = image;
    if (!IMAGE_DIGEST_REF.test(reference)) {
      throw new DemoError("Укажите ссылку на OCI-образ с @sha256 и 64 шестнадцатеричными символами.");
    }
    if (!os || !architecture) throw new DemoError("Для OCI-образа укажите ОС и архитектуру.");
    const platform = { os, architecture };
    if (variant) platform.variant = variant;
    metadataFields.image = { image: { reference }, platform };
  }

  signal.throwIfAborted();
  metadataFields.archive_sha256 = await sha256Hex(archive);
  signal.throwIfAborted();
  if (sbomFile) {
    const sha256 = await sha256Hex(sbomFile);
    signal.throwIfAborted();
    metadataFields.sboms = [{
      part_name: SBOM_PART_NAME, media_type: sbom.mediaType, sha256, subject: { kind: "revision", revision },
    }];
  }
  const metadata = new Blob([JSON.stringify(metadataFields)], { type: "application/json" });
  // The server also checks the multipart framing, whose boundary is set by the browser.
  const payloadSize = archive.size + metadata.size + (sbomFile?.size ?? 0);
  if (metadata.size > limits.max_metadata_bytes || payloadSize >= limits.max_body_bytes) {
    throw new DemoError("Размер данных снимка превышает лимит загрузки.");
  }

  const body = new FormData();
  body.append("archive", archive, "archive.tar.gz");
  body.append("metadata", metadata, "metadata.json");
  if (sbomFile) {
    body.append(SBOM_PART_NAME, new Blob([sbomFile], { type: sbom.mediaType }), "sbom.json");
  }
  const data = await requestJson(`/api/v1/projects/${encodeURIComponent(projectId)}/snapshots`,
    { method: "POST", body, token, signal });
  if (typeof data.snapshot_id !== "string" || !DIGEST.test(data.snapshot_id)) {
    throw new DemoError("API вернул некорректный идентификатор снимка.");
  }
  return data;
}

export async function createRun(projectId, body, key, token, signal) {
  const data = await requestJson(`/api/v1/projects/${encodeURIComponent(projectId)}/runs`,
    { method: "POST", body, key, token, signal });
  if (typeof data.run_id !== "string" || !UUID.test(data.run_id)) {
    throw new DemoError("API вернул некорректный идентификатор запуска.");
  }
  return data;
}

export function getRunStatus(runId, token, signal) {
  return requestJson(`/api/v1/runs/${encodeURIComponent(runId)}`, { token, signal });
}

export function getRunReport(runId, token, signal) {
  return requestJson(`/api/v1/runs/${encodeURIComponent(runId)}/report`, { token, signal });
}

export function getRunCoverage(runId, token, signal) {
  return requestJson(`/api/v1/runs/${encodeURIComponent(runId)}/report/coverage`, { token, signal });
}

export async function createReview(runId, key, token, signal) {
  const accepted = await requestJson(`/api/v1/runs/${encodeURIComponent(runId)}/reviews`,
    { method: "POST", key, token, signal });
  if (typeof accepted.review_id !== "string" || !UUID.test(accepted.review_id)) {
    throw new DemoError("API вернул некорректный идентификатор Review.");
  }
  return accepted;
}

export function getReviewStatus(reviewId, token, signal) {
  return requestJson(`/api/v1/reviews/${encodeURIComponent(reviewId)}`, { token, signal });
}
