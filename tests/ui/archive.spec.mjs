import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import {
  ARCHIVE, PROJECT_URL, REVISION, RUN_ID, RUN_URL, SNAPSHOT_ID,
  accepted, fillProjectFields, openDemo, progress, snapshot,
} from "./demo-fixtures.mjs";

const repo = fileURLToPath(new URL("../../", import.meta.url));

async function openArchiveDemo(page, baseURL) {
  const uploads = [];
  const unexpected = await openDemo(page, baseURL, {
    [`POST ${PROJECT_URL}/snapshots`]: async (route, request) => {
      const multipart = await new Response(request.postDataBuffer(), {
        headers: { "Content-Type": request.headers()["content-type"] },
      }).formData();
      expect([...multipart.keys()]).toEqual(["archive", "metadata"]);
      const archive = Buffer.from(await multipart.get("archive").arrayBuffer());
      const metadata = JSON.parse(await multipart.get("metadata").text());
      expect(metadata).toEqual({ repository_id: "demo/repository", revision: REVISION,
        archive_sha256: createHash("sha256").update(archive).digest("hex") });
      uploads.push(archive);
      await snapshot(route, 201);
    },
    [`POST ${PROJECT_URL}/runs`]: (route) => accepted(route),
    [`GET ${RUN_URL}`]: (route) => progress(route, "finished"),
    [`GET ${RUN_URL}/report`]: (route) => route.fulfill({ json: {
      run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, profile_id: "project-analysis", profile_version: 1,
      outcome: "completed", results: [], omissions: [],
    } }),
    [`GET ${RUN_URL}/report/coverage`]: (route) => route.fulfill({ json: {
      run_id: RUN_ID, snapshot_id: SNAPSHOT_ID, results: [],
    } }),
  });
  await fillProjectFields(page);
  return { uploads, unexpected };
}

function expectServerArchive(archive, files) {
  const result = spawnSync("uv", [
    "run", "--locked", "--no-env-file", "python", "tests/ui/helpers/check_archive.py",
  ], { input: archive, cwd: repo, encoding: "utf8", timeout: 10_000 });
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual(Object.fromEntries(
    Object.entries(files).map(([path, contents]) => [path, Buffer.from(contents).toString("base64")]),
  ));
}

async function dropTree(page, paths, name = "dropped-project") {
  return page.evaluate(({ paths, name }) => {
    // Synthetic DataTransfer cannot supply native directory handles.
    const reads = {};
    function directory(name, nodes) {
      return {
        isDirectory: true, name,
        createReader() {
          let offset = 0;
          return {
            readEntries(resolve) {
              reads[name] = (reads[name] ?? 0) + 1;
              const batch = nodes.slice(offset, offset + 100);
              offset += 100;
              queueMicrotask(() => resolve(batch));
            },
          };
        },
      };
    }
    const makeFile = (name, body) => ({
      isFile: true, name,
      file(resolve) {
        const content = typeof body === "number" ? new Uint8Array(body) : body;
        queueMicrotask(() => resolve(new File([content], name)));
      },
    });
    const leaf = Object.entries(paths).map(([leafName, body]) => makeFile(leafName, body));
    const root = directory(name, [directory("src", [directory("nested", leaf)]),
      directory(".git", [makeFile("config", "excluded")])]);
    window.archiveTestReads = reads;
    const dataTransfer = new DataTransfer();
    dataTransfer.items.add(new File(["fixture"], "fixture"));
    const original = DataTransferItem.prototype.webkitGetAsEntry;
    DataTransferItem.prototype.webkitGetAsEntry = () => root;
    try {
      document.querySelector("#folder-drop").dispatchEvent(new DragEvent("drop", {
        bubbles: true, cancelable: true, dataTransfer,
      }));
    } finally {
      DataTransferItem.prototype.webkitGetAsEntry = original;
    }
  }, { paths, name });
}

test("chooses a folder, previews exclusions and sends a compatible archive on submit", async ({ page, baseURL }) => {
  const { uploads, unexpected } = await openArchiveDemo(page, baseURL);
  const directory = await mkdtemp(join(tmpdir(), "agenticsec-archive-"));
  const folder = join(directory, "picked-project");
  const files = {
    "picked-project/inside.txt": "only outer root is stripped",
    [`src/${"界".repeat(45)}.txt`]: "длинный путь\n",
    [`${"p".repeat(120)}/nested.txt`]: "USTAR prefix",
    "src/binary.dat": Buffer.from(Array.from({ length: 513 }, (_, i) => i % 256)),
    "src/empty.txt": "",
    "uv.lock": "lock",
    "web/package-lock.json": "{}",
  };
  const excluded = {
    ".git/config": "synthetic",
    "src/.env": "synthetic",
    "src/.env.local": "synthetic",
    "tools/.venv/cache": "synthetic",
    "web/node_modules/example/index.js": "synthetic",
  };
  try {
    for (const [path, data] of Object.entries({ ...files, ...excluded })) {
      const destination = join(folder, path);
      await mkdir(dirname(destination), { recursive: true });
      await writeFile(destination, data);
    }
    const chooserPromise = page.waitForEvent("filechooser");
    await page.getByRole("button", { name: "Выбрать папку" }).click();
    await (await chooserPromise).setFiles(folder);
    await expect(page.locator("#source-summary")).toHaveText("picked-project · Файлов: 7 · Исключено: 5");
    await expect(page.locator("#source-status")).toHaveText("Архив папки готов к отправке.");
    for (const path of Object.keys(excluded)) {
      await expect(page.locator("#excluded-files").getByText(path, { exact: true })).toBeVisible();
    }
    expect(uploads).toHaveLength(0);
    await page.getByRole("button", { name: "Запустить анализ" }).click();
    await expect(page.getByText("Исход анализа: completed")).toBeVisible();
    expect(uploads).toHaveLength(1);
    expectServerArchive(uploads[0], files);
    expect(unexpected).toEqual([]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("reads every batch of a dropped nested directory and offers a picker fallback", async ({ page, baseURL }) => {
  const { uploads, unexpected } = await openArchiveDemo(page, baseURL);
  await page.evaluate(() => {
    const dataTransfer = new DataTransfer();
    dataTransfer.items.add(new File(["synthetic"], "fixture"));
    // A data store created by script has no native filesystem entry.
    document.querySelector("#folder-drop").dispatchEvent(new DragEvent("drop", { dataTransfer }));
  });
  await expect(page.locator("#archive-error")).toContainText("Нажмите «Выбрать папку»");
  await expect(page.getByRole("button", { name: "Выбрать папку" })).toBeEnabled();
  const leaf = Object.fromEntries(Array.from({ length: 121 }, (_, i) => [`file-${i}.txt`, `value ${i}`]));
  await dropTree(page, leaf);
  await expect(page.locator("#source-summary")).toHaveText("dropped-project · Файлов: 121 · Исключено: 1");
  await expect(page.locator("#source-status")).toHaveText("Архив папки готов к отправке.");
  expect(await page.evaluate(() => window.archiveTestReads.nested)).toBe(3);
  expect(uploads).toHaveLength(0);
  await page.getByRole("button", { name: "Запустить анализ" }).click();
  await expect(page.getByText("Исход анализа: completed")).toBeVisible();
  expectServerArchive(uploads[0], Object.fromEntries(
    Object.entries(leaf).map(([path, body]) => [`src/nested/${path}`, body]),
  ));
  expect(unexpected).toEqual([]);
});

test("sends the same project from a folder, a ready archive and a drop", async ({ page, baseURL }) => {
  const { uploads, unexpected } = await openArchiveDemo(page, baseURL);
  const directory = await mkdtemp(join(tmpdir(), "agenticsec-demo-project-"));
  const leaf = { Dockerfile: "FROM scratch\n", "note.txt": "synthetic-project\n" };
  const files = Object.fromEntries(
    Object.entries(leaf).map(([name, body]) => [`src/nested/${name}`, body]),
  );
  const submit = page.getByRole("button", { name: "Запустить анализ" });
  const sourceStatus = page.locator("#source-status");

  async function submitSource(expectedUploads) {
    expect(uploads).toHaveLength(expectedUploads - 1);
    await submit.click();
    await expect.poll(() => uploads.length).toBe(expectedUploads);
    await expect(page.getByText("Исход анализа: completed")).toBeVisible();
    await expect(submit).toBeEnabled();
    expectServerArchive(uploads[expectedUploads - 1], files);
  }

  try {
    for (const [path, body] of Object.entries({ ...files, ".git/config": "excluded" })) {
      const destination = join(directory, path);
      await mkdir(dirname(destination), { recursive: true });
      await writeFile(destination, body);
    }

    await page.locator("#folder").setInputFiles(directory);
    await expect(sourceStatus).toHaveText("Архив папки готов к отправке.");
    await submitSource(1);

    await page.getByLabel("Архив исходников").setInputFiles({
      name: "synthetic-project.tar.gz", mimeType: "application/gzip", buffer: uploads[0],
    });
    await expect(sourceStatus).toHaveText("Состав готового архива проверит сервер.");
    await submitSource(2);
    expect(uploads[1]).toEqual(uploads[0]);

    await dropTree(page, leaf);
    await expect(sourceStatus).toHaveText("Архив папки готов к отправке.");
    await submitSource(3);
    expect(unexpected).toEqual([]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("terminates preparation on cancel and on selecting the next input", async ({ page, baseURL }) => {
  await page.addInitScript(() => {
    const NativeWorker = window.Worker;
    window.archiveTestWorkers = [];
    window.Worker = class {
      constructor(...args) {
        this.worker = new NativeWorker(...args);
        this.worker.onmessage = (event) => { this.result = event; };
        this.worker.onerror = (error) => this.onerror(error);
        window.archiveTestWorkers.push(this);
      }
      postMessage(data) {
        this.message = data;
        this.worker.postMessage(data);
      }
      terminate() {
        this.terminated = true;
        this.worker.terminate();
      }
      deliverLate() { this.onmessage(this.result); }
    };
  });
  const { uploads, unexpected } = await openArchiveDemo(page, baseURL);
  const submit = page.getByRole("button", { name: "Запустить анализ" });
  await dropTree(page, { "cancelled.txt": "cancelled" }, "cancelled");
  await expect.poll(() => page.evaluate(() => Boolean(window.archiveTestWorkers[0]?.result))).toBe(true);
  await page.getByRole("button", { name: "Отменить подготовку" }).click();
  await expect(page.locator("#source-status")).toHaveText("Подготовка папки отменена.");
  expect(await page.evaluate(() => {
    const worker = window.archiveTestWorkers[0];
    worker.deliverLate();
    return { terminated: worker.terminated, keys: Object.keys(worker.message), limits: Object.keys(worker.message.limits) };
  })).toEqual({ terminated: true, keys: ["entries", "limits"], limits: [
    "max_archive_bytes", "max_tar_bytes", "max_snapshot_bytes", "max_file_bytes", "max_files", "max_tar_entries",
  ] });
  await expect(submit).toBeDisabled();
  await dropTree(page, { "discarded.txt": "discarded" }, "discarded");
  await expect.poll(() => page.evaluate(() => Boolean(window.archiveTestWorkers[1]?.result))).toBe(true);
  await page.getByLabel("Архив исходников").setInputFiles({
    name: "replacement.tar.gz", mimeType: "application/gzip", buffer: ARCHIVE,
  });
  expect(await page.evaluate(() => {
    const worker = window.archiveTestWorkers[1];
    worker.deliverLate();
    return worker.terminated;
  })).toBe(true);
  await expect(page.locator("#source-summary")).toContainText("replacement.tar.gz");
  expect(uploads).toHaveLength(0);
  await submit.click();
  await expect(page.getByText("Исход анализа: completed")).toBeVisible();
  expect(uploads).toEqual([ARCHIVE]);
  expect(unexpected).toEqual([]);
});

test("rejects unsafe paths, unreadable files and archives over each quota", async ({ page, baseURL }) => {
  const { uploads, unexpected } = await openArchiveDemo(page, baseURL);
  const failures = await page.evaluate(async () => {
    const { packTarGz, selectArchiveEntries } = await import("/demo/assets/archive_tar.js");
    const limits = { max_archive_bytes: 4096, max_tar_bytes: 8192, max_snapshot_bytes: 128,
      max_file_bytes: 64, max_files: 10, max_tar_entries: 10 };
    const entry = (path, body = "data") => ({ path, file: new File([body], "fixture") });
    async function workerError(entries, overrides) {
      const worker = new Worker("/demo/assets/archive_worker.js", { type: "module" });
      try {
        return await new Promise((resolve, reject) => {
          worker.onmessage = ({ data }) => resolve(data.error);
          worker.onerror = reject;
          worker.postMessage({ entries, limits: { ...limits, ...overrides } });
        });
      } finally {
        worker.terminate();
      }
    }
    async function failure(operation) {
      try { await operation(); } catch (error) { return error.message; }
      return null;
    }
    const unreadable = { size: 4, stream() {
      return new ReadableStream({ start(controller) { controller.error(new Error("private-path")); } });
    } };
    return {
      invalid: await Promise.all(["/absolute", "../parent", "x//file", "x\\file", "x:file",
        "x/./file", "x/\u200dfile", "x/\ud800", "界".repeat(1025)].map((path) =>
        failure(() => selectArchiveEntries([entry(path)])))),
      duplicate: await failure(() => selectArchiveEntries([entry("a"), entry("a")])),
      parent: await failure(() => selectArchiveEntries([entry("a"), entry("a/b")])),
      unreadable: await failure(() => packTarGz([{ path: "lost", file: unreadable }], limits)),
      quotas: await Promise.all([
        workerError([entry("a"), entry("b")], { max_files: 1 }),
        workerError([entry("a")], { max_file_bytes: 3 }),
        workerError([entry("a"), entry("b")], { max_snapshot_bytes: 7 }),
        workerError([entry("a")], { max_tar_bytes: 2047 }),
        workerError([entry("界".repeat(45))], { max_tar_entries: 1 }),
        workerError([entry("a")], { max_archive_bytes: 1 }),
      ]),
    };
  });
  expect(failures.invalid).toEqual(Array(9).fill("В папке есть недопустимый путь для архива."));
  expect(failures.duplicate).toContain("повторяющиеся пути");
  expect(failures.parent).toContain("как файл и как папка");
  expect(failures.unreadable).toBe("Не удалось прочитать файл при упаковке папки.");
  expect(failures.quotas).toEqual([
    "Превышен лимит числа файлов.", "Превышен лимит размера файла.",
    "Превышен общий лимит размера файлов.", "Превышен лимит размера TAR.",
    "Превышен лимит числа записей TAR.", "Превышен лимит размера архива .tar.gz.",
  ]);
  await dropTree(page, { "oversized.bin": 8 * 1024 * 1024 + 1 });
  await expect(page.locator("#archive-error")).toHaveText("Превышен лимит размера файла.");
  await expect(page.getByRole("button", { name: "Запустить анализ" })).toBeDisabled();
  expect(uploads).toHaveLength(0);
  expect(unexpected).toEqual([]);
});
