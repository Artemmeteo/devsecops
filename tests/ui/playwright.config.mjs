import { fileURLToPath } from "node:url";
import { defineConfig } from "@playwright/test";

const root = fileURLToPath(new URL("../../", import.meta.url));
const scanOrigin = "http://127.0.0.1:18762";
const reviewOrigin = "http://127.0.0.1:18763";

function demoServer(origin, factory) {
  const { hostname, port } = new URL(origin);
  return {
    cwd: root,
    command: `uv run --locked --no-env-file --extra project-review uvicorn --factory tests.ui.demo_app:${factory} --host ${hostname} --port ${port}`,
    url: `${origin}/demo`,
    reuseExistingServer: false,
  };
}

export default defineConfig({
  testDir: ".",
  workers: 1,
  use: {
    baseURL: scanOrigin,
    browserName: "chromium",
    serviceWorkers: "block",
  },
  projects: [
    { name: "scan", testIgnore: "review.spec.mjs" },
    { name: "review", testMatch: "review.spec.mjs", use: { baseURL: reviewOrigin } },
  ],
  webServer: [demoServer(scanOrigin, "get_app"), demoServer(reviewOrigin, "get_review_app")],
});
