import { gzipSync } from "node:zlib";
import { expect } from "@playwright/test";

export const PROJECT = "demo:scan";
export const REVISION = "a".repeat(40);
export const SNAPSHOT_ID = "b".repeat(64);
export const RUN_ID = "00000000-0000-4000-8000-000000000001";
export const SCAN_PROFILE = { profile_id: "project-pilot", profile_version: 1 };
const TOKEN = "synthetic-ui-token";
export const ARCHIVE = gzipSync(Buffer.alloc(1024)); // Empty tar end blocks.
export const PROJECT_URL = `/api/v1/projects/${encodeURIComponent(PROJECT)}`;
export const RUN_URL = `/api/v1/runs/${RUN_ID}`;
const DEMO_PATHS = new Set([
  "/demo", "/demo/config", "/demo/assets/styles.css",
  ...["api", "app", "archive_tar", "archive_worker", "folder_input", "polling",
    "report", "review", "snapshot_input"].map((name) => `/demo/assets/${name}.js`),
]);

export async function openDemo(page, baseURL, handlers) {
  const origin = new URL(baseURL).origin;
  const unexpected = [];
  await page.context().route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === origin && !url.search) {
      if (DEMO_PATHS.has(url.pathname)) {
        expect(request.headers().authorization).toBeUndefined();
        return route.continue();
      }
      if (url.pathname.startsWith("/api/v1/")) {
        expect(request.headers().authorization).toBe(`Bearer ${TOKEN}`);
        expect(request.headers().cookie).toBeUndefined();
        const handler = handlers[`${request.method()} ${url.pathname}`];
        if (handler) return handler(route, request);
      }
    }
    unexpected.push(`${request.method()} ${url.origin}${url.pathname}`);
    await route.abort();
  });
  await page.goto("/demo");
  await expect(page.getByLabel("Архив исходников")).toBeEnabled();
  return unexpected;
}

export async function fillProjectFields(page, project = PROJECT) {
  await page.getByLabel("Идентификатор проекта").fill(project);
  await page.getByLabel("Идентификатор репозитория").fill("demo/repository");
  await page.getByLabel("Ревизия Git").fill(REVISION);
  await page.getByLabel("Bearer-токен").fill(TOKEN);
}

export async function fillForm(page, project = PROJECT) {
  await fillProjectFields(page, project);
  await page.getByLabel("Архив исходников").setInputFiles({
    name: "fixture.tar.gz", mimeType: "application/gzip", buffer: ARCHIVE,
  });
}

export function snapshot(route, status = 200) {
  return route.fulfill({ status, json: { snapshot_id: SNAPSHOT_ID, revision: REVISION } });
}

export function accepted(route, status = "pending_dispatch") {
  return route.fulfill({ status: 202, json: { run_id: RUN_ID, status } });
}

export function progress(route, status) {
  return route.fulfill({
    json: { run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, ...SCAN_PROFILE, status, executions: [] },
  });
}
