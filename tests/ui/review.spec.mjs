import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  PROJECT, PROJECT_URL, RUN_ID, RUN_URL, SCAN_PROFILE, SNAPSHOT_ID,
  accepted, fillForm, openDemo, progress, snapshot,
} from "./demo-fixtures.mjs";

const REVIEW_ID = "00000000-0000-4000-8000-000000000010";
const FINDING_ID = "00000000-0000-4000-8000-000000000011";
const REVIEW_POST = `POST ${RUN_URL}/reviews`;
const REVIEW_GET = `GET /api/v1/reviews/${REVIEW_ID}`;
const scan = {
  project_id: PROJECT, run_id: RUN_ID, snapshot_id: SNAPSHOT_ID,
  ...SCAN_PROFILE,
};
const fileCounts = { expected: 1, checked: 1, skipped: 0, failed: 0 };
const coverage = { unit: "file", ...fileCounts, reason_codes: [] };
const target = { kind: "source_tree", root: null };
const targetId = createHash("sha256").update(JSON.stringify({ target, version: 1 })).digest("hex");

function reportResult(suffix, analyzer, rule) {
  return {
    schema_version: 1, run_id: RUN_ID, snapshot_id: SNAPSHOT_ID,
    execution_id: `00000000-0000-4000-8000-00000000001${suffix}`,
    result_id: `00000000-0000-4000-8000-00000000002${suffix}`,
    attempt_id: `00000000-0000-4000-8000-00000000003${suffix}`,
    analyzer_key: analyzer, target_id: targetId, target, outcome: "completed", reason_code: null,
    findings: [{ finding_id: FINDING_ID, rule_id: rule, severity: "low",
      location: { kind: "file", path: "fixture.yml", start_line: 2, end_line: 2 } }],
    coverage, provenance: [], artifacts: [],
  };
}

const results = [
  reportResult("2", "semgrep.code", "FIRST-RULE"),
  reportResult("3", "trivy.config", "SECOND-RULE"),
];
const report = {
  run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, ...SCAN_PROFILE,
  outcome: "completed", results, omissions: [],
};
const result = {
  schema_version: 1, review_id: REVIEW_ID, workflow_version: 1,
  scan: { ...scan, profile_id: "project-analysis", profile_version: 1 },
  coverage_summary: {
    outcome: "completed", omissions: [],
    executions: results.map(({ execution_id, result_id, analyzer_key, target_id, outcome, reason_code }) => ({
      execution_id, result_id, analyzer_key, target_id, outcome, reason_code, coverage,
    })),
  },
  verdicts: [], recommendations: [], processed_groups: [], over_budget_groups: [], role_provenance: [],
};

function acceptReview(route) {
  return route.fulfill({ status: 202, json: { review_id: REVIEW_ID, status: "pending_dispatch" } });
}

function reviewStatus(route, status, fields = {}) {
  return route.fulfill({ json: {
    review_id: REVIEW_ID, run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, workflow_version: 1,
    status, result: null, error_code: null, ...fields,
  } });
}

async function openReport(page, baseURL, handlers) {
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: (route) => snapshot(route),
    [`POST ${PROJECT_URL}/runs`]: (route) => accepted(route),
    [`GET ${RUN_URL}`]: (route) => progress(route, "finished"),
    [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: report }),
    [`GET ${RUN_URL}/report/coverage`]: (route) => route.fulfill({ json: {
      run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, results: [],
    } }),
    ...handlers,
  });
  const review = page.getByRole("region", { name: "Рекомендации Review" });
  const start = review.getByRole("button", { name: "Получить рекомендации" });
  await expect(review).toContainText("Рекомендации доступны после получения отчёта Scan.");
  await expect(start).toBeHidden();
  await fillForm(page);
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(start).toBeVisible();
  return { review, start, unexpected };
}

test("retries an empty Review POST with its own key and keeps Scan visible on failed", async ({ page, baseURL }) => {
  let scanKey;
  let retryAfterAt;
  let polls = 0;
  const keys = [];
  const { review, start, unexpected } = await openReport(page, baseURL, {
    [`POST ${PROJECT_URL}/runs`]: (route, request) => {
      scanKey = request.headers()["idempotency-key"];
      return accepted(route);
    },
    [REVIEW_POST]: (route, request) => {
      expect(request.postDataBuffer()?.length ?? 0).toBe(0);
      expect(request.headers()["content-type"]).toBeUndefined();
      keys.push(request.headers()["idempotency-key"]);
      if (keys.length === 1) {
        return route.fulfill({ status: 409, json: { code: "report_not_ready" } });
      }
      if (keys.length === 2) {
        retryAfterAt = Date.now();
        return route.fulfill({ status: 503, headers: { "Retry-After": "2" },
          json: { code: "review_admission_full" } });
      }
      expect(Date.now() - retryAfterAt).toBeGreaterThanOrEqual(1900);
      return acceptReview(route);
    },
    [REVIEW_GET]: (route) => {
      polls++;
      return reviewStatus(route, "failed", { error_code: "review_model_unavailable" });
    },
  });
  expect(keys).toEqual([]);
  expect(polls).toBe(0);
  await start.click();
  await expect(review).toContainText("Review завершился с ошибкой.");
  await expect(page.getByText("Исход анализа: completed")).toBeVisible();
  await expect(page.getByRole("row", { name: /SECOND-RULE/ })).toBeVisible();
  await expect(start).toBeEnabled();
  expect(keys).toHaveLength(3);
  expect(keys[0]).toMatch(/^[a-f0-9-]{36}$/);
  expect(keys[0]).not.toBe(scanKey);
  expect(keys).toEqual([keys[0], keys[0], keys[0]]);
  expect(polls).toBe(1);
  expect(unexpected).toEqual([]);
});

test("resumes a timed out Review by ID and renders a finished result without recommendations", async ({ page, baseURL }) => {
  await page.addInitScript(() => {
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    window.demoTimeouts = [];
    AbortSignal.timeout = (milliseconds) => {
      window.demoTimeouts.push(milliseconds);
      return timeout(milliseconds > 60_000 ? 400 : milliseconds);
    };
  });
  let submissions = 0;
  let finished = false;
  const { review, start, unexpected } = await openReport(page, baseURL, {
    [REVIEW_POST]: (route) => {
      submissions++;
      return acceptReview(route);
    },
    [REVIEW_GET]: (route) => finished
      ? reviewStatus(route, "finished", { result })
      : reviewStatus(route, "running"),
  });
  await expect(page.locator("#scan-submit")).toBeEnabled();
  const scanTimeouts = await page.evaluate(() => window.demoTimeouts);
  expect(scanTimeouts).toContain(120_000);
  await start.click();
  await expect(review).toContainText("Опрос Review остановлен.");
  await expect(page.getByText("Исход анализа: completed")).toBeVisible();
  finished = true;
  await review.getByRole("button", { name: "Возобновить опрос Review" }).click();
  await expect(review).toContainText("Review завершён.");
  await expect(review.getByText("Рекомендаций нет.")).toBeVisible();
  await expect(review).toContainText("Групп за пределами бюджета: 0");
  expect(await page.evaluate((offset) => window.demoTimeouts.slice(offset), scanTimeouts.length))
    .toEqual([20_000, 300_000, 300_000]);
  expect(submissions).toBe(1);
  expect(unexpected).toEqual([]);
});

test("links the complete finding reference and keeps model markup as text", async ({ page, baseURL }) => {
  const [first, second] = results;
  const firstRef = { execution_id: first.execution_id, result_id: first.result_id, finding_id: FINDING_ID };
  const secondRef = { execution_id: second.execution_id, result_id: second.result_id, finding_id: FINDING_ID };
  const absentRef = { ...secondRef, result_id: first.result_id };
  const action = "<strong>Проверить синтетическую конфигурацию</strong>";
  const rationale = "<i>Недостаточно данных из отчёта</i>";
  const excerpt = { finding_ref: secondRef, path: "hidden-excerpt.yml", start_line: 2, end_line: 2 };
  let releaseCoverage;
  const allowCoverage = new Promise((resolve) => { releaseCoverage = resolve; });
  const { review, start, unexpected } = await openReport(page, baseURL, {
    [`GET ${RUN_URL}/report/coverage`]: async (route) => {
      await allowCoverage;
      return route.fulfill({ json: {
        run_id: RUN_ID, snapshot_id: SNAPSHOT_ID,
        results: [{ execution_id: second.execution_id, result_id: second.result_id, coverage_detail: {
          languages: { yaml: { ...fileCounts, reasons: {} } }, policy_exclusions: {},
        } }],
      } });
    },
    [REVIEW_POST]: (route) => acceptReview(route),
    [REVIEW_GET]: (route) => reviewStatus(route, "finished", { result: {
      ...result,
      recommendations: [{ group_id: "config", priority: "high", action, rationale,
        finding_refs: [secondRef, absentRef], excerpt_refs: [excerpt] }],
      verdicts: [
        { group_id: "config", verdict: "insufficient_evidence", rationale,
          finding_refs: [secondRef], excerpt_refs: [excerpt] },
        { group_id: "code", verdict: "supported", rationale: "Совпадает с отчётом.",
          finding_refs: [firstRef], excerpt_refs: [] },
        { group_id: "stale", verdict: "unsupported", rationale: "Требуется проверка.",
          finding_refs: [absentRef], excerpt_refs: [] },
      ],
      processed_groups: ["config", "code", "stale"],
      over_budget_groups: ["unprocessed"],
    } }),
  });
  try {
    await start.click();
    await expect(review).toContainText("Review завершён.");
    await expect(review.getByText(action, { exact: true })).toBeVisible();
    await expect(review.getByText(rationale, { exact: true }).first()).toBeVisible();
    await expect(review.locator("strong, i")).toHaveCount(0);
    for (const verdict of ["supported", "unsupported", "insufficient_evidence"]) {
      await expect(review.getByRole("heading", { name: verdict, exact: true })).toBeVisible();
    }
    await expect(review).toContainText("Приоритет: high");
    await expect(review).toContainText("Групп за пределами бюджета: 1");
    await expect(review.getByText("Находка недоступна")).toHaveCount(2);
    await expect(review).not.toContainText("hidden-excerpt.yml");
  } finally {
    releaseCoverage();
  }
  await expect(page.getByText("Файловая детализация")).toBeVisible();
  const destination = page.getByRole("row", { name: /SECOND-RULE/ });
  const href = `#${await destination.getAttribute("id")}`;
  const link = review.getByRole("link", { name: /SECOND-RULE/ }).first();
  await expect(link).toHaveAttribute("href", href);
  await link.click();
  await expect(page).toHaveURL(new URL(href, `${baseURL}/demo`).href);
  await expect(page.locator("tr:target")).toContainText("SECOND-RULE");
  await page.getByLabel("Идентификатор проекта").fill("another-project");
  await expect(start).toBeHidden();
  await expect(review).not.toContainText(action);
  expect(unexpected).toEqual([]);
});

test("renders a finished Review v2 with partial assessments and recommendation gaps", async ({ page, baseURL }) => {
  const reviewedResults = [
    ...results,
    reportResult("4", "semgrep.code", "THIRD-RULE"),
    reportResult("5", "trivy.config", "FOURTH-RULE"),
  ];
  const [recommended, unavailable, gap, unprocessed] = reviewedResults.map(({ execution_id, result_id }) => ({
    execution_id, result_id, finding_id: FINDING_ID,
  }));
  const excerpt = (finding_ref) => ({
    finding_ref, path: "fixture.yml", start_line: 2, end_line: 2,
  });
  const rationale = "<i>Совпадение подтверждено.</i>";
  const partialResult = {
    schema_version: 2, review_id: REVIEW_ID, scan, workflow_version: 2, outcome: "partial",
    coverage_summary: {
      outcome: "completed", omissions: [],
      executions: reviewedResults.map(({ execution_id, result_id, analyzer_key, target_id, outcome, reason_code }) => ({
        execution_id, result_id, analyzer_key, target_id, outcome, reason_code, coverage,
      })),
    },
    batches: [
      { group_id: "config-a", batch_index: 1, assessments: [
        { status: "assessed", finding_ref: recommended, verdict: "supported", rationale,
          evidence_kind: "source_excerpt", excerpt_ref: excerpt(recommended) },
        { status: "insufficient_context", finding_ref: unavailable, reason: "source_file_unavailable" },
      ] },
      { group_id: "config-b", batch_index: 1, assessments: [
        { status: "assessed", finding_ref: gap, verdict: "supported", rationale: "Требуется исправление.",
          evidence_kind: "source_excerpt", excerpt_ref: excerpt(gap) },
        { status: "not_processed", finding_ref: unprocessed, reason: "review_deadline_exhausted" },
      ] },
    ],
    recommendations: [{ group_id: "config-a", priority: "high", action: "Обновить конфигурацию.",
      rationale: "Снизить риск.", finding_refs: [recommended], excerpt_refs: [excerpt(recommended)] }],
    recommendation_gaps: [{ finding_ref: gap, reason: "review_request_budget_exhausted" }],
    over_budget_groups: ["deferred"], role_provenance: [],
  };
  const { review, start, unexpected } = await openReport(page, baseURL, {
    [`POST ${PROJECT_URL}/runs`]: (route, request) => {
      expect(request.postDataJSON()).toMatchObject({
        snapshot_id: SNAPSHOT_ID, profile_id: "project-pilot", profile_version: 1,
      });
      return accepted(route);
    },
    [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: { ...report, results: reviewedResults } }),
    [REVIEW_POST]: (route) => acceptReview(route),
    [REVIEW_GET]: (route) => reviewStatus(route, "finished", { workflow_version: 2, result: partialResult }),
  });
  await start.click();
  await expect(review.getByText("Ревью выполнено частично", { exact: true })).toBeVisible();
  await expect(review).not.toContainText("Review завершён.");
  await expect(review).toContainText("Групп за пределами бюджета: 1");
  await expect(review.getByRole("heading", { name: "Проверенные находки без рекомендации" })).toBeVisible();
  await expect(review.getByRole("heading", { name: "supported", exact: true })).toHaveCount(2);
  const verdict = review.getByRole("article").filter({ hasText: "Требуется исправление." });
  await expect(verdict.getByRole("heading", { name: "supported", exact: true })).toBeVisible();
  const recommendations = review.getByRole("article").filter({ hasText: "Приоритет:" });
  await expect(recommendations.getByRole("link", { name: /THIRD-RULE/ })).toHaveCount(0);
  await expect(review.locator("i")).toHaveCount(0);

  for (const [label, rule] of [
    ["Обновить конфигурацию.", "FIRST-RULE"],
    [rationale, "FIRST-RULE"],
    ["Недостаточно свидетельств", "SECOND-RULE"],
    ["Требуется исправление.", "THIRD-RULE"],
    ["Исчерпан лимит запросов модели.", "THIRD-RULE"],
    ["Не обработано", "FOURTH-RULE"],
  ]) {
    const entry = review.getByRole("article").filter({ has: page.getByText(label, { exact: true }) });
    const destination = page.getByRole("row", { name: new RegExp(rule) });
    await expect(entry.getByRole("link", { name: new RegExp(rule) })).toHaveAttribute(
      "href", `#${await destination.getAttribute("id")}`,
    );
  }
  await expect(review.getByRole("article").filter({ hasText: "Недостаточно свидетельств" }))
    .toContainText("Файл недоступен в снимке.");
  await expect(review.getByRole("article").filter({ hasText: "Не обработано" }))
    .toContainText("Истекло время, отведённое на ревью.");
  await review.getByRole("article").filter({ hasText: "Исчерпан лимит запросов модели." }).getByRole("link").click();
  await expect(page.locator("tr:target")).toContainText("THIRD-RULE");
  expect(unexpected).toEqual([]);
});

for (const mismatch of ["status snapshot", "result run"]) {
  test(`rejects Review with a mismatched ${mismatch}`, async ({ page, baseURL }) => {
    const { review, start, unexpected } = await openReport(page, baseURL, {
      [REVIEW_POST]: (route) => acceptReview(route),
      [REVIEW_GET]: (route) => reviewStatus(route, "finished", mismatch === "status snapshot"
        ? { snapshot_id: "c".repeat(64), result }
        : { result: { ...result, scan: { ...scan, run_id: REVIEW_ID } } }),
    });
    await start.click();
    await expect(review).toContainText("не соответствует отчёту Scan");
    await expect(review.getByText("Рекомендаций нет.")).toBeHidden();
    await expect(page.getByRole("row", { name: /SECOND-RULE/ })).toBeVisible();
    expect(unexpected).toEqual([]);
  });
}
