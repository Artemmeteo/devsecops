import { archiveIssue } from "./api.js";
import { ARCHIVE_LIMIT_KEYS, ArchiveError, selectArchiveEntries } from "./archive_tar.js";
import { collectDirectorySelection, collectDroppedDirectory } from "./folder_input.js";

const PACK_ERROR = "Не удалось упаковать папку в .tar.gz.";
const numberFormat = new Intl.NumberFormat("ru");

async function packInWorker(entries, folderLimits, signal) {
  signal.throwIfAborted();
  const worker = new Worker(new URL("./archive_worker.js", import.meta.url), { type: "module" });
  let onAbort;
  try {
    return await new Promise((resolve, reject) => {
      onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
      worker.onmessage = ({ data }) => {
        if (data.archive instanceof Blob) resolve(data.archive);
        else reject(new ArchiveError(data.error ?? PACK_ERROR));
      };
      worker.onerror = worker.onmessageerror = () => reject(new ArchiveError(PACK_ERROR));
      worker.postMessage({ entries, limits: folderLimits });
    });
  } finally {
    signal.removeEventListener("abort", onAbort);
    worker.terminate();
  }
}

export function createSnapshotInput(form, onChange) {
  const archiveInput = form.querySelector("#archive");
  const folderInput = form.querySelector("#folder");
  const folderChoose = form.querySelector("#folder-choose");
  const dropZone = form.querySelector("#folder-drop");
  const cancel = form.querySelector("#source-cancel");
  const status = form.querySelector("#source-status");
  const summary = form.querySelector("#source-summary");
  const errorMessage = form.querySelector("#archive-error");
  const excludedFiles = form.querySelector("#excluded-files");
  const excludedList = excludedFiles.querySelector("ul");
  let limits;
  let preparation;
  let archive;
  let disabled = true;

  function showError(message) {
    errorMessage.textContent = message;
  }

  function clearSelection() {
    preparation?.abort();
    preparation = undefined;
    archive = undefined;
    cancel.hidden = true;
    excludedFiles.hidden = true;
    excludedFiles.open = false;
    excludedList.replaceChildren();
    summary.textContent = "";
    status.textContent = "";
    archiveInput.removeAttribute("aria-invalid");
    showError("");
  }

  async function prepareFolder(collect) {
    if (!limits || disabled) return;
    clearSelection();
    archiveInput.value = "";
    const task = new AbortController();
    preparation = task;
    cancel.hidden = false;
    status.textContent = "Читаем список файлов папки…";
    onChange();
    try {
      const { name, entries } = await collect(task.signal);
      task.signal.throwIfAborted();
      const selected = selectArchiveEntries(entries);
      summary.textContent = `${name} · Файлов: ${selected.entries.length} · Исключено: ${selected.excluded.length}`;
      if (selected.excluded.length) {
        const list = document.createDocumentFragment();
        for (const path of selected.excluded) {
          const item = document.createElement("li");
          item.textContent = path;
          list.append(item);
        }
        excludedList.append(list);
        excludedFiles.hidden = false;
        excludedFiles.open = true;
      }
      if (!selected.entries.length) throw new ArchiveError("В папке нет файлов для упаковки.");
      if (typeof Worker !== "function" || typeof CompressionStream !== "function") {
        throw new ArchiveError("Браузер не поддерживает упаковку папок. Выберите готовый архив .tar.gz.");
      }
      status.textContent = "Упаковываем папку…";
      const folderLimits = Object.fromEntries(ARCHIVE_LIMIT_KEYS.map((key) => [key, limits[key]]));
      const blob = await packInWorker(selected.entries, folderLimits, task.signal);
      task.signal.throwIfAborted();
      archive = new File([blob], "folder.tar.gz", { type: blob.type });
      status.textContent = "Архив папки готов к отправке.";
    } catch (error) {
      if (task.signal.aborted) return;
      status.textContent = "";
      showError(error instanceof ArchiveError ? error.message : PACK_ERROR);
    } finally {
      if (preparation === task) {
        preparation = undefined;
        cancel.hidden = true;
        onChange();
      }
    }
  }

  archiveInput.addEventListener("change", () => {
    if (!limits || disabled) return;
    clearSelection();
    folderInput.value = "";
    const file = archiveInput.files[0];
    if (file) {
      summary.textContent = `${file.name} · ${numberFormat.format(file.size)} байт`;
      const issue = archiveIssue(file, limits);
      if (issue) {
        archiveInput.setAttribute("aria-invalid", "true");
        showError(issue);
      } else {
        archive = file;
        status.textContent = "Состав готового архива проверит сервер.";
      }
    }
    onChange();
  });
  folderChoose.addEventListener("click", () => {
    folderInput.value = "";
    folderInput.click();
  });
  folderInput.addEventListener("change", () => {
    void prepareFolder(() => {
      try {
        return collectDirectorySelection(folderInput);
      } finally {
        folderInput.value = "";
      }
    });
  });
  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = disabled ? "none" : "copy";
  });
  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    void prepareFolder((signal) => collectDroppedDirectory(event.dataTransfer, signal));
  });
  cancel.addEventListener("click", () => {
    clearSelection();
    status.textContent = "Подготовка папки отменена.";
    onChange();
  });

  return {
    get archive() { return archive; },
    setLimits(config) { limits = config; },
    setDisabled(value) {
      disabled = value || !limits;
      archiveInput.disabled = disabled;
      folderInput.disabled = disabled;
      folderChoose.disabled = disabled || !("webkitdirectory" in folderInput);
    },
  };
}
