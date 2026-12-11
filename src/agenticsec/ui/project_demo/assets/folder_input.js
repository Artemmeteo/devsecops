import { ArchiveError } from "./archive_tar.js";

const DROP_ERROR = "Не удалось открыть перетащенную папку. Нажмите «Выбрать папку».";

export function collectDirectorySelection(input) {
  const files = Array.from(input.files);
  if (!files.length) throw new ArchiveError("В выбранной папке нет файлов.");
  const name = files[0].webkitRelativePath.split("/", 1)[0];
  const prefix = `${name}/`;
  const entries = files.map((file) => {
    if (!name || !file.webkitRelativePath.startsWith(prefix)) {
      throw new ArchiveError("Браузер не передал относительный путь файла. Выберите папку заново.");
    }
    return { path: file.webkitRelativePath.slice(prefix.length), file };
  });
  return { name, entries };
}

async function readDirectory(directory, prefix, files, signal) {
  signal.throwIfAborted();
  const reader = directory.createReader();
  while (true) {
    const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
    signal.throwIfAborted();
    if (!batch.length) return;
    for (const entry of batch) {
      signal.throwIfAborted();
      const path = prefix + entry.name;
      if (entry.isDirectory) {
        await readDirectory(entry, `${path}/`, files, signal);
      } else if (entry.isFile) {
        let file;
        try {
          file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        } catch {
          throw new ArchiveError("Не удалось прочитать файл при подготовке папки.");
        }
        signal.throwIfAborted();
        files.push({ path, file });
      } else {
        throw new ArchiveError(DROP_ERROR);
      }
    }
  }
}

export async function collectDroppedDirectory(dataTransfer, signal) {
  try {
    // The browser grants access to the data store only during the drop event.
    const roots = Array.from(dataTransfer?.items ?? [])
      .filter((item) => item.kind === "file")
      .map((item) => item.webkitGetAsEntry?.());
    if (roots.length !== 1 || !roots[0]?.isDirectory) throw new ArchiveError(DROP_ERROR);

    const root = roots[0];
    const entries = [];
    await readDirectory(root, "", entries, signal);
    return { name: root.name, entries };
  } catch (error) {
    signal.throwIfAborted();
    throw error instanceof ArchiveError ? error : new ArchiveError(DROP_ERROR);
  }
}
