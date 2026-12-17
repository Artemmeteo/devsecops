import {
  DemoError, createReview, createRun, getReviewStatus, getRunCoverage, getRunReport,
  getRunStatus, registerSnapshot, requestJson,
} from "./api.js";
import { isTemporary, pollUntil } from "./polling.js";
import { renderRunCoverage, renderRunReport } from "./report.js";
import { renderReviewResult } from "./review.js";
import { ARCHIVE_LIMIT_KEYS } from "./archive_tar.js";
import { createSnapshotInput } from "./snapshot_input.js";

const form = document.querySelector("#snapshot-form");
const projectInput = document.querySelector("#project-id");
const repositoryInput = document.querySelector("#repository-id");
const revisionInput = document.querySelector("#revision");
const tokenInput = document.querySelector("#token");
const archiveHint = document.querySelector("#archive-hint");
const additionalInputs = document.querySelector("#additional-inputs");
const sbomInput = document.querySelector("#sbom");
const sbomFormatInput = document.querySelector("#sbom-format");
const sbomHint = document.querySelector("#sbom-hint");
const imageInput = document.querySelector("#image-reference");
const imageOsInput = document.querySelector("#image-os");
const imageArchitectureInput = document.querySelector("#image-architecture");
const imageVariantInput = document.querySelector("#image-variant");
const submitButton = document.querySelector("#scan-submit");
const stopButton = document.querySelector("#poll-stop");
const resumeButton = document.querySelector("#poll-resume");
const stageName = document.querySelector("#stage-name");
const stageDetail = document.querySelector("#stage-detail");
const coverageRoot = document.querySelector("#coverage-content");
const coverageMessage = document.querySelector("#coverage-message");
const findingsRoot = document.querySelector("#findings-content");
const reviewStatus = document.querySelector("#review-status");
const reviewSubmit = document.querySelector("#review-submit");
const reviewResume = document.querySelector("#review-resume");
const reviewContent = document.querySelector("#review-content");

const REQUEST_TIMEOUT_MS = 20_000;
const POLLING_TIMEOUT_MS = 120_000;
const REVIEW_POLLING_TIMEOUT_MS = 300_000;
const STATUS_LABELS = new Map([
  ["pending_dispatch", "Ожидает отправки"],
  ["queued", "В очереди"],
  ["running", "Анализ выполняется"],
  ["finished", "Анализ завершён"],
]);
const REVIEW_STATUS_LABELS = new Map([
  ["pending_dispatch", "Review ожидает отправки."],
  ["queued", "Review в очереди."],
  ["running", "Review выполняется."],
]);
const REVIEW_BEFORE_REPORT = "Рекомендации доступны после получения отчёта Scan.";
const OUTCOMES = new Set(["completed", "skipped", "partial", "failed"]);
const numberFormat = new Intl.NumberFormat("ru");
let limits;
let project = projectInput.value;
let active;
let pendingSubmission;
let runId;
let canResume = false;
let reportView;
let reviewRequest;
let activeReview;
const snapshotInput = createSnapshotInput(form, () => {
  pendingSubmission = undefined;
  updateControls();
});

function showStage(title, detail = "") {
  stageName.textContent = title;
  stageDetail.textContent = detail;
}

function resetReport() {
  coverageRoot.textContent = "Ожидает отчёта анализа.";
  findingsRoot.textContent = "Ожидают отчёта анализа.";
  coverageMessage.textContent = "";
  const previous = activeReview;
  activeReview = undefined;
  previous?.abort();
  reportView = undefined;
  reviewRequest = undefined;
  reviewContent.replaceChildren();
  if (limits?.review_enabled) reviewStatus.textContent = REVIEW_BEFORE_REPORT;
  updateReviewControls();
}

function updateControls() {
  submitButton.disabled = !limits?.scan_profile || !snapshotInput.archive || Boolean(active);
  submitButton.textContent = pendingSubmission ? "Повторить запуск" : "Запустить анализ";
  resumeButton.hidden = !canResume || Boolean(active);
  for (const input of [repositoryInput, revisionInput]) input.disabled = Boolean(active);
  additionalInputs.disabled = !limits?.scan_profile || Boolean(active);
  snapshotInput.setDisabled(Boolean(active));
}

function updateReviewControls() {
  const available = Boolean(limits?.review_enabled && reportView);
  reviewSubmit.hidden = !available || Boolean(reviewRequest?.id);
  reviewSubmit.disabled = Boolean(activeReview);
  reviewSubmit.textContent = reviewRequest && !activeReview
    ? "Повторить запрос Review" : "Получить рекомендации";
  reviewResume.hidden = !available || !reviewRequest?.id || Boolean(activeReview);
}

function describeError(error) {
  return error instanceof DemoError ? error.message : "Не удалось обработать данные анализа.";
}

async function loadConfig() {
  try {
    const config = await requestJson("/demo/config", { signal: AbortSignal.timeout(10_000) });
    const keys = [...ARCHIVE_LIMIT_KEYS, "max_body_bytes", "max_metadata_bytes", "max_sbom_bytes"];
    if (!keys.every((key) => Number.isSafeInteger(config[key]) && config[key] > 0)) throw new Error();
    archiveHint.textContent = config.scan_profile
      ? `Максимальный размер — ${numberFormat.format(config.max_archive_bytes)} байт.`
      : "Профиль project-pilot v1 не включён";
    sbomHint.textContent = `Максимальный размер — ${numberFormat.format(config.max_sbom_bytes)} байт.`;
    reviewStatus.textContent = config.review_enabled
      ? REVIEW_BEFORE_REPORT
      : "Review выключен в настройках.";
    if (!crypto.subtle || !crypto.randomUUID) {
      showStage("Подготовка снимка", "Для загрузки откройте страницу через HTTPS или localhost.");
      return;
    }
    limits = config;
    snapshotInput.setLimits(config);
    updateControls();
  } catch {
    archiveHint.textContent = "Не удалось получить лимиты загрузки. Обновите страницу для повтора.";
    reviewStatus.textContent = "Не удалось получить настройку Review.";
  }
}

function showRunStatus(status) {
  const label = STATUS_LABELS.get(status);
  if (!label) throw new DemoError("API вернул неизвестный статус запуска.");
  showStage(label, `Запуск ${runId} · ${status}`);
}

async function trackRun(token, signal) {
  stopButton.hidden = false;
  canResume = false;
  coverageMessage.textContent = "";
  try {
    await pollUntil((pollSignal) => getRunStatus(runId, token, pollSignal), {
      signal,
      timeoutMs: POLLING_TIMEOUT_MS,
      done: ({ status }) => {
        showRunStatus(status);
        return status === "finished";
      },
      onTemporary: (error) => showStage("Ожидание API", error.message),
    });

    showStage("Загрузка отчёта", `Запуск ${runId}`);
    const report = await pollUntil((pollSignal) => getRunReport(runId, token, pollSignal), {
      signal, timeoutMs: REQUEST_TIMEOUT_MS,
      onTemporary: (error) => showStage("Ожидание отчёта", error.message),
    });
    signal.throwIfAborted();
    if (report.run_id !== runId || typeof report.snapshot_id !== "string" ||
        !/^[0-9a-f]{64}$/.test(report.snapshot_id) || !OUTCOMES.has(report.outcome) ||
        !Array.isArray(report.results) || !Array.isArray(report.omissions)) {
      throw new DemoError("API вернул некорректный отчёт.");
    }
    if (reportView) {
      if (report.snapshot_id !== reportView.snapshotId) {
        throw new DemoError("Снимок в отчёте Scan изменился.");
      }
      renderRunCoverage(coverageRoot, report);
    } else {
      const findingIndex = renderRunReport(coverageRoot, findingsRoot, report);
      reportView = { runId: report.run_id, snapshotId: report.snapshot_id, projectId: project, findingIndex };
      if (limits.review_enabled) {
        reviewStatus.textContent = "Отчёт Scan готов. Можно запросить рекомендации.";
        updateReviewControls();
      }
    }
    showRunStatus("finished");

    try {
      const coverage = await pollUntil((pollSignal) => getRunCoverage(runId, token, pollSignal), {
        signal, timeoutMs: REQUEST_TIMEOUT_MS,
        onTemporary: (error) => {
          coverageMessage.textContent = `Ожидание детализации покрытия. ${error.message}`;
        },
      });
      signal.throwIfAborted();
      if (coverage.run_id !== runId || coverage.snapshot_id !== report.snapshot_id ||
          !Array.isArray(coverage.results)) {
        throw new DemoError("Детализация покрытия не соответствует отчёту.");
      }
      renderRunCoverage(coverageRoot, report, coverage);
      coverageMessage.textContent = "";
    } catch (error) {
      signal.throwIfAborted();
      if (error.name === "TimeoutError") {
        coverageMessage.textContent = "Истекло время ожидания детализации покрытия.";
        throw error;
      }
      coverageMessage.textContent = `Не удалось загрузить детализацию покрытия. ${describeError(error)}`;
    }
  } catch (error) {
    if (active?.signal !== signal) return;
    if (signal.aborted || error.name === "TimeoutError") {
      showStage("Опрос остановлен", `Запуск ${runId}. Опрос можно возобновить.`);
      canResume = true;
    } else {
      showStage("Ошибка Scan", describeError(error));
      canResume = error.status !== 403 && error.status !== 404;
    }
  }
}

async function submitScan(token, signal) {
  const profile = limits?.scan_profile;
  if (!profile) return;
  canResume = false;
  runId = undefined;
  resetReport();
  try {
    if (!pendingSubmission) {
      const input = {
        projectId: projectInput.value,
        repositoryId: repositoryInput.value,
        revision: revisionInput.value,
        archive: snapshotInput.archive,
        sbom: { file: sbomInput.files[0], mediaType: sbomFormatInput.value },
        image: {
          reference: imageInput.value.trim(),
          os: imageOsInput.value.trim(),
          architecture: imageArchitectureInput.value.trim(),
          variant: imageVariantInput.value.trim(),
        },
      };
      const key = crypto.randomUUID();
      const ciRunId = crypto.randomUUID();
      showStage("Загрузка снимка", "Проверяем архив и регистрируем снимок.");
      const { snapshot_id } = await registerSnapshot(input, limits, token, signal);
      signal.throwIfAborted();
      pendingSubmission = {
        projectId: input.projectId,
        key,
        body: JSON.stringify({
          snapshot_id, profile_id: profile.profile_id, profile_version: profile.profile_version,
          ci_run_id: ciRunId,
        }),
      };
    }
    const { projectId, key, body } = pendingSubmission;
    showStage("Создание запуска", "Передаём снимок в Project Scan.");
    const run = await pollUntil((pollSignal) => createRun(projectId, body, key, token, pollSignal), {
      signal, timeoutMs: REQUEST_TIMEOUT_MS,
      onTemporary: (error) => showStage("Ожидание запуска", error.message),
    });
    signal.throwIfAborted();
    pendingSubmission = undefined;
    runId = run.run_id;
    showRunStatus(run.status);
  } catch (error) {
    if (signal.aborted) return;
    if (error.name === "TimeoutError" && pendingSubmission) {
      showStage("Запуск не подтверждён", "Повторите запрос запуска с тем же ключом.");
    } else {
      if (!isTemporary(error)) pendingSubmission = undefined;
      showStage("Ошибка Scan", describeError(error));
    }
    return;
  }
  await trackRun(token, signal);
}

async function runOperation(operation) {
  if (active || !tokenInput.reportValidity()) return;
  const controller = new AbortController();
  active = controller;
  updateControls();
  try {
    await operation(tokenInput.value, controller.signal);
  } finally {
    if (active === controller) {
      active = undefined;
      stopButton.hidden = true;
      updateControls();
    }
  }
}

async function runReview() {
  if (!limits?.review_enabled || !reportView || activeReview || !tokenInput.reportValidity()) return;
  const source = reportView;
  const token = tokenInput.value;
  const controller = new AbortController();
  const { signal } = controller;
  if (!reviewRequest) {
    reviewRequest = { key: crypto.randomUUID() };
    reviewContent.replaceChildren();
  }
  const request = reviewRequest;
  activeReview = controller;
  updateReviewControls();

  try {
    if (!request.id) {
      reviewStatus.textContent = "Создаём Review.";
      const accepted = await pollUntil(
        (pollSignal) => createReview(source.runId, request.key, token, pollSignal),
        {
          signal, timeoutMs: REQUEST_TIMEOUT_MS,
          retryIf: (error) => isTemporary(error) ||
            (error instanceof DemoError && error.status === 409 && error.code === "report_not_ready"),
          onTemporary: (error) => {
            reviewStatus.textContent = `Ожидание запуска Review. ${error.message}`;
          },
        },
      );
      signal.throwIfAborted();
      request.id = accepted.review_id;
      updateReviewControls();
    }

    reviewStatus.textContent = "Проверяем статус Review.";
    const state = await pollUntil((pollSignal) => getReviewStatus(request.id, token, pollSignal), {
      signal, timeoutMs: REVIEW_POLLING_TIMEOUT_MS,
      done: (status) => {
        if (status.review_id !== request.id || status.run_id !== source.runId ||
            status.snapshot_id !== source.snapshotId) {
          throw new DemoError("Ответ Review не соответствует отчёту Scan.");
        }
        if (status.status === "finished" || status.status === "failed") return true;
        const label = REVIEW_STATUS_LABELS.get(status.status);
        if (!label) throw new DemoError("API вернул неизвестный статус Review.");
        reviewStatus.textContent = label;
        return false;
      },
      onTemporary: (error) => {
        reviewStatus.textContent = `Ожидание Review. ${error.message}`;
      },
    });
    signal.throwIfAborted();

    if (state.status === "failed") {
      reviewStatus.textContent = "Review завершился с ошибкой.";
    } else {
      const result = state.result;
      if (result?.review_id !== request.id || result.scan?.run_id !== source.runId ||
          result.scan.snapshot_id !== source.snapshotId || result.scan.project_id !== source.projectId) {
        throw new DemoError("Результат Review не соответствует отчёту Scan.");
      }
      renderReviewResult(reviewContent, result, source.findingIndex);
      reviewStatus.textContent = result.schema_version === 2 && result.outcome === "partial"
        ? "Ревью выполнено частично" : "Review завершён.";
    }
    reviewRequest = undefined;
  } catch (error) {
    if (activeReview !== controller) return;
    if (error.name === "TimeoutError") {
      reviewStatus.textContent = request.id
        ? "Опрос Review остановлен. Его можно возобновить."
        : "Запуск Review не подтверждён. Запрос можно повторить с тем же ключом.";
    } else {
      if (error instanceof DemoError && error.status === 409 && error.code === "idempotency_conflict") {
        reviewRequest = undefined;
      }
      reviewStatus.textContent = `Ошибка Review. ${describeError(error)}`;
    }
  } finally {
    if (activeReview === controller) {
      activeReview = undefined;
      updateReviewControls();
    }
  }
}

for (const button of [reviewSubmit, reviewResume]) {
  button.addEventListener("click", () => void runReview());
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (snapshotInput.archive) void runOperation(submitScan);
});
stopButton.addEventListener("click", () => active?.abort());
resumeButton.addEventListener("click", () => {
  if (!canResume || !runId) return;
  showStage("Возобновляем опрос", `Запуск ${runId}`);
  void runOperation(trackRun);
});
projectInput.addEventListener("input", () => {
  if (project === projectInput.value) return;
  project = projectInput.value;
  const previous = active;
  active = undefined;
  previous?.abort();
  pendingSubmission = undefined;
  runId = undefined;
  canResume = false;
  stopButton.hidden = true;
  resetReport();
  showStage("Подготовка снимка", "Проверьте выбранный архив или папку для нового запуска.");
  updateControls();
});
for (const input of [repositoryInput, revisionInput, additionalInputs]) {
  input.addEventListener("input", () => {
    pendingSubmission = undefined;
    updateControls();
  });
}
void loadConfig();
