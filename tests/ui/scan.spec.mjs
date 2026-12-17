import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  ARCHIVE, PROJECT_URL, REVISION, RUN_ID, RUN_URL, SCAN_PROFILE, SNAPSHOT_ID,
  accepted, fillForm, openDemo, progress, snapshot,
} from "./demo-fixtures.mjs";

const EXECUTION_ID = "00000000-0000-4000-8000-000000000002";
const RESULT_ID = "00000000-0000-4000-8000-000000000003";
const FINDING_ID = "00000000-0000-4000-8000-000000000004";
const IMAGE_REF = `registry.example.test/demo/app@sha256:${"d".repeat(64)}`;
const CYCLONEDX = Buffer.from('{"bomFormat":"CycloneDX","specVersion":"1.7"}\n');
const SPDX = Buffer.from(JSON.stringify({
  spdxVersion: "SPDX-2.3", SPDXID: "SPDXRef-DOCUMENT", dataLicense: "CC0-1.0",
  name: "fixture", documentNamespace: "https://example.test/fixture",
}));

const fileCounts = { expected: 2, checked: 2, skipped: 0, failed: 0 };
const limitation = "inline_suppressions_unobservable";
const target = { kind: "source_tree", root: null };
const trivyResult = {
  schema_version: 1,
  run_id: RUN_ID,
  snapshot_id: SNAPSHOT_ID,
  execution_id: EXECUTION_ID,
  result_id: RESULT_ID,
  attempt_id: "00000000-0000-4000-8000-000000000005",
  analyzer_key: "trivy.config.v0.77.0.embedded.v1",
  target_id: createHash("sha256").update(JSON.stringify({ target, version: 1 })).digest("hex"),
  target,
  outcome: "partial",
  reason_code: limitation,
  coverage: { unit: "file", ...fileCounts, reason_codes: [], limitations: [limitation] },
  findings: [],
  provenance: [],
  artifacts: [{
    artifact_id: "00000000-0000-4000-8000-000000000006",
    artifact_type: "synthetic-raw-artifact",
    media_type: "application/json",
    sha256: "c".repeat(64),
  }],
};
const baseReport = {
  run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, ...SCAN_PROFILE,
  outcome: "partial",
  results: [trivyResult],
  omissions: [{ step_key: "grype-sbom", target_kind: "sbom", requirement: "required",
    reason_code: "sbom_missing" }],
};
const fileDetail = {
  languages: { dockerfile: { ...fileCounts, reasons: {} } },
  policy_exclusions: { policy_excluded: { count: 1, sample_paths: ["excluded/Dockerfile"] } },
};
const finishedScan = {
  [`GET ${RUN_URL}`]: (route) => progress(route, "finished"),
  [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: baseReport }),
  [`GET ${RUN_URL}/report/coverage`]: (route) => route.fulfill({ json: {
    run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, results: [],
  } }),
};

async function openAdditionalInputs(page) {
  await page.locator("#additional-inputs-title").click();
}

for (const [label, mediaType, sbomBytes, platform] of [
  ["CycloneDX JSON", "application/vnd.cyclonedx+json", CYCLONEDX,
    { os: "linux", architecture: "arm64", variant: "v8" }],
  ["SPDX JSON", "application/spdx+json", SPDX, { os: "linux", architecture: "amd64" }],
]) {
  test(`uploads ${label} and OCI metadata in the snapshot multipart`, async ({ page, baseURL }) => {
    let releaseUpload;
    const uploadCanFinish = new Promise((resolve) => { releaseUpload = resolve; });
    const unexpected = await openDemo(page, baseURL, {
      [`POST ${PROJECT_URL}/snapshots`]: async (route, request) => {
        const multipart = await new Response(request.postDataBuffer(), {
          headers: { "Content-Type": request.headers()["content-type"] },
        }).formData();
        expect([...multipart.keys()]).toEqual(["archive", "metadata", "sbom"]);
        expect(Buffer.from(await multipart.get("archive").arrayBuffer())).toEqual(ARCHIVE);
        const sbom = multipart.get("sbom");
        expect(sbom.type).toBe(mediaType);
        expect(Buffer.from(await sbom.arrayBuffer())).toEqual(sbomBytes);
        const metadata = multipart.get("metadata");
        expect(metadata.type).toBe("application/json");
        expect(JSON.parse(await metadata.text())).toEqual({
          repository_id: "demo/repository",
          revision: REVISION,
          archive_sha256: createHash("sha256").update(ARCHIVE).digest("hex"),
          image: { image: { reference: IMAGE_REF }, platform },
          sboms: [{
            part_name: "sbom",
            media_type: mediaType,
            sha256: createHash("sha256").update(sbomBytes).digest("hex"),
            subject: { kind: "revision", revision: REVISION },
          }],
        });
        await uploadCanFinish;
        await snapshot(route, 201);
      },
      [`POST ${PROJECT_URL}/runs`]: (route) => accepted(route),
      ...finishedScan,
    });
    await fillForm(page);
    await openAdditionalInputs(page);
    await page.getByLabel("Файл SBOM").setInputFiles({
      name: "fixture.json", mimeType: "application/octet-stream", buffer: sbomBytes,
    });
    await page.getByLabel("Формат SBOM").selectOption({ label });
    await page.getByLabel("Ссылка на OCI-образ").fill(IMAGE_REF);
    await page.getByLabel("ОС", { exact: true }).fill(platform.os);
    await page.getByLabel("Архитектура").fill(platform.architecture);
    if (platform.variant) await page.getByLabel("Вариант (необязательно)").fill(platform.variant);

    try {
      await page.getByRole("button", { name: "Запустить анализ" }).click();
      await expect(page.locator("#stage-status")).toContainText("Загрузка снимка");
      for (const field of ["Файл SBOM", "Формат SBOM", "Ссылка на OCI-образ", "ОС", "Архитектура",
        "Вариант (необязательно)"]) {
        await expect(page.getByLabel(field, { exact: true })).toBeDisabled();
      }
    } finally {
      releaseUpload();
    }
    await expect(page.locator("#stage-status")).toContainText("finished");
    await expect(page.getByLabel("Файл SBOM")).toBeEnabled();
    expect(unexpected).toEqual([]);
  });
}

for (const { name, fields, sbomBytes, config, error } of [
  {
    name: "missing OCI architecture",
    fields: { "Ссылка на OCI-образ": IMAGE_REF, "ОС": "linux" },
    error: "Для OCI-образа укажите ОС и архитектуру.",
  },
  {
    name: "OCI tag without a digest",
    fields: { "Ссылка на OCI-образ": "registry.example.test/demo/app:latest", "ОС": "linux",
      "Архитектура": "amd64" },
    error: "Укажите ссылку на OCI-образ с @sha256",
  },
  {
    name: "invalid OCI digest",
    fields: { "Ссылка на OCI-образ": IMAGE_REF.replace(/d$/, "z"), "ОС": "linux",
      "Архитектура": "amd64" },
    error: "Укажите ссылку на OCI-образ с @sha256",
  },
  {
    name: "oversized SBOM",
    fields: {},
    sbomBytes: CYCLONEDX,
    config: { max_sbom_bytes: CYCLONEDX.length - 1 },
    error: "Размер SBOM превышает лимит загрузки.",
  },
  {
    name: "combined upload exceeding the body limit",
    fields: {},
    sbomBytes: Buffer.concat([CYCLONEDX, Buffer.alloc(450, " ")]),
    config: { max_body_bytes: 600 },
    error: "Размер данных снимка превышает лимит загрузки.",
  },
]) {
  test(`rejects ${name} before the upload`, async ({ page, baseURL }) => {
    if (config) {
      await page.route("**/demo/config", async (route) => {
        const response = await route.fetch();
        await route.fulfill({ response, json: { ...await response.json(), ...config } });
      });
    }
    const unexpected = await openDemo(page, baseURL, {});
    await fillForm(page);
    await openAdditionalInputs(page);
    if (sbomBytes) {
      await page.getByLabel("Файл SBOM").setInputFiles({
        name: "fixture.json", mimeType: "application/json", buffer: sbomBytes,
      });
    }
    for (const [field, value] of Object.entries(fields)) {
      await page.getByLabel(field, { exact: true }).fill(value);
    }
    await page.getByRole("button", { name: "Запустить анализ" }).click();
    await expect(page.locator("#stage-status")).toContainText(error);
    expect(unexpected).toEqual([]);
  });
}

test("uploads the archive, replays the same POST and renders partial Trivy coverage", async ({ page, baseURL }) => {
  let uploads = 0;
  const posts = [];
  const states = ["queued", "running", "finished"];
  let retryAfterAt;
  let releaseFirstPoll;
  const firstPoll = new Promise((resolve) => { releaseFirstPoll = resolve; });
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: async (route, request) => {
      uploads++;
      const contentType = request.headers()["content-type"];
      expect(contentType).toMatch(/^multipart\/form-data; boundary=.+/);
      const multipart = await new Response(request.postDataBuffer(), {
        headers: { "Content-Type": contentType },
      }).formData();
      expect([...multipart.keys()]).toEqual(["archive", "metadata"]);
      const archive = multipart.get("archive");
      expect(Buffer.from(await archive.arrayBuffer())).toEqual(ARCHIVE);
      const metadata = multipart.get("metadata");
      expect(metadata.name).toBe("metadata.json");
      expect(metadata.type).toBe("application/json");
      expect(JSON.parse(await metadata.text())).toEqual({
        repository_id: "demo/repository",
        revision: REVISION,
        archive_sha256: createHash("sha256").update(ARCHIVE).digest("hex"),
      });
      await snapshot(route, uploads === 1 ? 201 : 200);
    },
    [`POST ${PROJECT_URL}/runs`]: async (route, request) => {
      posts.push({ key: request.headers()["idempotency-key"], body: request.postData() });
      if (posts.length === 1) return route.abort("connectionreset");
      if (posts.length === 2) {
        return route.fulfill({ status: 503, headers: { "Retry-After": "0" },
          json: { code: "run_admission_full" } });
      }
      return accepted(route);
    },
    [`GET ${RUN_URL}`]: async (route) => {
      if (!retryAfterAt) {
        await firstPoll;
        retryAfterAt = Date.now();
        return route.fulfill({ status: 503, headers: { "Retry-After": "2" },
          json: { code: "run_store_unavailable" } });
      }
      if (states[0] === "queued") expect(Date.now() - retryAfterAt).toBeGreaterThanOrEqual(1900);
      return progress(route, states.shift() ?? "finished");
    },
    [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: baseReport }),
    [`GET ${RUN_URL}/report/coverage`]: (route) => route.fulfill({ json: {
      run_id: RUN_ID, snapshot_id: SNAPSHOT_ID,
      results: [
        { execution_id: EXECUTION_ID, result_id: RESULT_ID, coverage_detail: fileDetail },
        { execution_id: EXECUTION_ID, result_id: FINDING_ID,
          coverage_detail: { languages: { stale: {} }, policy_exclusions: {} } },
      ],
    } }),
  });
  await expect(page.getByText("Review выключен в настройках.")).toBeVisible();
  await page.context().addCookies([{ name: "synthetic-cookie", value: "omit-me", url: baseURL }]);
  await fillForm(page);
  const submit = page.getByRole("button", { name: "Запустить анализ" });
  await submit.click();
  await expect(submit).toBeDisabled();
  const status = page.locator("#stage-status");
  await expect(status).toContainText("pending_dispatch");
  releaseFirstPoll();
  await expect(status).toContainText("Ожидание API");
  await expect(status).toContainText("queued");
  await expect(status).toContainText("running");
  await expect(status).toContainText("finished");
  const coverage = page.getByRole("region", { name: "Покрытие" });
  await expect(coverage).toContainText("Исход анализа: partial");
  await expect(coverage).toContainText("sbom_missing");
  await expect(coverage).toContainText("trivy.config.v0.77.0.embedded.v1 · partial");
  await expect(coverage).toContainText(EXECUTION_ID);
  await expect(coverage).toContainText("Единица покрытия: file");
  await expect(coverage).toContainText("Ожидалось: 2 · Проверено: 2 · Пропущено: 0 · Ошибок: 0");
  await expect(coverage).toContainText(`Ограничения: ${limitation}`);
  await coverage.getByText("Файловая детализация", { exact: true }).click();
  await expect(coverage.getByText("dockerfile", { exact: true })).toBeVisible();
  await expect(coverage).toContainText("excluded/Dockerfile");
  await expect(coverage).not.toContainText("stale");
  await expect(page.getByText("Отчёт не содержит находок.")).toBeVisible();
  await expect(page.locator("main")).not.toContainText("synthetic-raw-artifact");
  expect(uploads).toBe(1);
  expect(posts).toHaveLength(3);
  expect(posts[0].key).toMatch(/^[a-f0-9-]{36}$/);
  expect(posts[1]).toEqual(posts[0]);
  expect(posts[2]).toEqual(posts[0]);
  const body = JSON.parse(posts[0].body);
  expect(body).toEqual({ snapshot_id: SNAPSHOT_ID, ...SCAN_PROFILE,
    ci_run_id: expect.stringMatching(/^[a-f0-9-]{36}$/) });
  await submit.click();
  await expect.poll(() => posts.length).toBe(4);
  expect(uploads).toBe(2);
  expect(posts[3].key).not.toBe(posts[0].key);
  expect(JSON.parse(posts[3].body).ci_run_id).not.toBe(body.ci_run_id);
  await expect(status).toContainText("finished");
  expect(unexpected).toEqual([]);
});

test("keeps submission disabled and sends no archive when Project Pilot is disabled", async ({ page, baseURL }) => {
  await page.route("**/demo/config", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), scan_profile: null } });
  });
  const unexpected = await openDemo(page, baseURL, {});
  await fillForm(page);
  await expect(page.getByText("Профиль project-pilot v1 не включён", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Запустить анализ" })).toBeDisabled();
  const noUpload = expect(page.waitForRequest(
    (request) => request.method() === "POST" && request.url().endsWith("/snapshots"),
    { timeout: 500 },
  )).rejects.toThrow("Timeout");
  await page.locator("#snapshot-form").evaluate((form) => form.requestSubmit());
  await noUpload;
  expect(unexpected).toEqual([]);
});

test("reuses the Scan request after a temporary failure and resets it when an input changes", async ({ page, baseURL }) => {
  await page.addInitScript(() => {
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    AbortSignal.timeout = (milliseconds) => timeout(milliseconds === 20_000 ? 400 : milliseconds);
  });
  let uploads = 0;
  const posts = [];
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: (route) => { uploads++; return snapshot(route); },
    [`POST ${PROJECT_URL}/runs`]: (route, request) => {
      posts.push({ key: request.headers()["idempotency-key"], body: request.postData() });
      if (posts.length <= 2) {
        return route.fulfill({ status: 503, headers: { "Retry-After": "30" },
          json: { code: "run_admission_full" } });
      }
      return accepted(route);
    },
    ...finishedScan,
  });
  await fillForm(page);
  await openAdditionalInputs(page);
  await page.getByLabel("Ссылка на OCI-образ").fill(IMAGE_REF);
  await page.getByLabel("ОС", { exact: true }).fill("linux");
  await page.getByLabel("Архитектура").fill("arm64");
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.locator("#stage-status")).toContainText("Запуск не подтверждён");
  const retry = page.getByRole("button", { name: "Повторить запуск" });
  await retry.click();
  await expect.poll(() => posts.length).toBe(2);
  await expect(retry).toBeEnabled();
  expect(uploads).toBe(1);
  expect(posts[0].key).toMatch(/^[a-f0-9-]{36}$/);
  expect(posts[1]).toEqual(posts[0]);

  await page.getByLabel("Вариант (необязательно)").fill("v8");
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.locator("#stage-status")).toContainText("finished");
  expect(uploads).toBe(2);
  expect(posts).toHaveLength(3);
  expect(posts[2].key).not.toBe(posts[0].key);
  expect(unexpected).toEqual([]);
});

for (const [status, code, message] of [
  [404, "profile_not_found", "Выбранный профиль анализа недоступен. (HTTP 404)"],
  [409, "idempotency_conflict", "Этот ключ запуска уже использован для другого запроса. (HTTP 409)"],
]) {
  test(`shows the Scan rejection and clears the pending submission after HTTP ${status}`, async ({ page, baseURL }) => {
    const unexpected = await openDemo(page, baseURL, {
      [`POST ${PROJECT_URL}/snapshots`]: (route) => snapshot(route),
      [`POST ${PROJECT_URL}/runs`]: (route) => route.fulfill({ status, json: { code } }),
    });
    await fillForm(page);
    await page.getByRole("button", { name: "Запустить анализ" }).click();
    await expect(page.locator("#stage-status")).toContainText(message);
    await expect(page.getByRole("button", { name: "Запустить анализ" })).toBeEnabled();
    expect(unexpected).toEqual([]);
  });
}

test("stops and resumes polling by run ID, keeping findings when coverage is unavailable", async ({ page, baseURL }) => {
  let creations = 0;
  let finished = false;
  const finding = {
    finding_id: FINDING_ID, rule_id: "FIXTURE-RULE", severity: "low",
    location: { kind: "file", path: "<b>fixture.yml</b>", start_line: 2, end_line: 4 },
  };
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: (route) => snapshot(route),
    [`POST ${PROJECT_URL}/runs`]: (route) => { creations++; return accepted(route, "queued"); },
    [`GET ${RUN_URL}`]: (route) => progress(route, finished ? "finished" : "running"),
    [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: {
      ...baseReport, results: [{ ...trivyResult, findings: [finding] }],
    } }),
    [`GET ${RUN_URL}/report/coverage`]: (route) => route.fulfill({
      status: 404, json: { code: "run_not_found" },
    }),
  });
  await fillForm(page);
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.locator("#stage-status")).toContainText("running");
  await page.getByRole("button", { name: "Остановить опрос" }).click();
  await expect(page.locator("#stage-status")).toContainText("Опрос остановлен");
  finished = true;
  await page.getByRole("button", { name: "Возобновить опрос" }).click();
  await expect(page.locator("#coverage-message")).toContainText("HTTP 404");
  await expect(page.getByText("Исход анализа: partial")).toBeVisible();
  const row = page.getByRole("row", { name: /FIXTURE-RULE/ });
  await expect(row).toContainText("<b>fixture.yml</b>:2–4");
  await expect(row.locator("b")).toHaveCount(0);
  await expect(row).toHaveAttribute("data-finding-ref", `${EXECUTION_ID}:${RESULT_ID}:${FINDING_ID}`);
  expect(creations).toBe(1);
  expect(unexpected).toEqual([]);
});

test("stops at the polling deadline and offers to resume the same run", async ({ page, baseURL }) => {
  await page.addInitScript(() => {
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    AbortSignal.timeout = (milliseconds) => timeout(milliseconds > 60_000 ? 200 : milliseconds);
  });
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: (route) => snapshot(route),
    [`POST ${PROJECT_URL}/runs`]: (route) => accepted(route, "queued"),
    [`GET ${RUN_URL}`]: (route) => progress(route, "running"),
  });
  await fillForm(page);
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  const status = page.locator("#stage-status");
  await expect(status).toContainText("Опрос остановлен");
  await expect(status).toContainText(RUN_ID);
  await expect(page.getByRole("button", { name: "Возобновить опрос" })).toBeVisible();
  expect(unexpected).toEqual([]);
});

test("clears the previous run on project change and displays a safe refusal", async ({ page, baseURL }) => {
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: (route) => snapshot(route),
    [`POST ${PROJECT_URL}/runs`]: (route) => accepted(route, "queued"),
    [`GET ${RUN_URL}`]: (route) => progress(route, "running"),
    "POST /api/v1/projects/other/snapshots": (route) => route.fulfill({
      status: 403, json: { code: "project_access_denied", detail: "private-backend-value" },
    }),
  });
  await fillForm(page);
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.locator("#stage-status")).toContainText("running");
  await page.getByLabel("Идентификатор проекта").fill("other");
  await expect(page.locator("#stage-status")).toContainText("Подготовка снимка");
  await expect(page.locator("#stage-status")).not.toContainText(RUN_ID);
  await expect(page.getByRole("button", { name: "Возобновить опрос" })).toBeHidden();
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.locator("#stage-status")).toContainText("Нет доступа к проекту. (HTTP 403)");
  await expect(page.locator("main")).not.toContainText("private-backend-value");
  expect(unexpected).toEqual([]);
});
