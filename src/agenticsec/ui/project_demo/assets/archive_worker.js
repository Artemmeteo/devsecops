import { ArchiveError, packTarGz } from "./archive_tar.js";

self.onmessage = async ({ data: { entries, limits } }) => {
  try {
    self.postMessage({ archive: await packTarGz(entries, limits) });
  } catch (error) {
    const message = error instanceof ArchiveError
      ? error.message : "Не удалось упаковать папку в .tar.gz.";
    self.postMessage({ error: message });
  }
};
