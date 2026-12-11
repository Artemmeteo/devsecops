const BLOCK = 512;
const encoder = new TextEncoder();
const EXCLUDED_COMPONENTS = new Set([".git", ".venv", "node_modules", ".env"]);

export const ARCHIVE_LIMIT_KEYS = [
  "max_archive_bytes", "max_tar_bytes", "max_snapshot_bytes",
  "max_file_bytes", "max_files", "max_tar_entries",
];

export class ArchiveError extends Error {}

export function validateArchivePath(path) {
  if (typeof path !== "string" || [...path].length > 1024 || /[:\\\p{C}]/u.test(path) ||
      path.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new ArchiveError("В папке есть недопустимый путь для архива.");
  }
}

function validatePaths(entries) {
  const paths = new Set();
  for (const { path } of entries) {
    validateArchivePath(path);
    if (paths.has(path)) throw new ArchiveError("В папке есть повторяющиеся пути.");
    paths.add(path);
  }
  for (const path of paths) {
    for (let slash = path.indexOf("/"); slash !== -1; slash = path.indexOf("/", slash + 1)) {
      if (paths.has(path.slice(0, slash))) {
        throw new ArchiveError("Один путь используется как файл и как папка.");
      }
    }
  }
}

export function selectArchiveEntries(entries) {
  validatePaths(entries);
  const included = [];
  const excluded = [];
  for (const entry of entries) {
    const exclude = entry.path.split("/").some((part) =>
      EXCLUDED_COMPONENTS.has(part) || part.startsWith(".env."));
    if (exclude) excluded.push(entry.path);
    else included.push(entry);
  }
  return { entries: included, excluded };
}

function ustarPath(path) {
  const bytes = encoder.encode(path);
  if (bytes.length <= 100) return { name: bytes };
  const slash = bytes.lastIndexOf(47, 155);
  if (slash < 0 || bytes.length - slash - 1 > 100) return null;
  return { name: bytes.subarray(slash + 1), prefix: bytes.subarray(0, slash) };
}

function paxPath(path) {
  const field = ` path=${path}\n`;
  const lengthWithoutDigits = encoder.encode(field).length;
  let length = lengthWithoutDigits + 1;
  while (length !== lengthWithoutDigits + String(length).length) {
    length = lengthWithoutDigits + String(length).length;
  }
  return encoder.encode(`${length}${field}`);
}

function padding(size) {
  return (BLOCK - size % BLOCK) % BLOCK;
}

function planTar(entries, limits) {
  if (!entries.length) throw new ArchiveError("В папке нет файлов для упаковки.");
  if (entries.length > limits.max_files) throw new ArchiveError("Превышен лимит числа файлов.");
  validatePaths(entries);

  let total = 0;
  let tarBytes = 2 * BLOCK;
  let tarEntries = entries.length;
  return entries.map(({ path, file }, index) => {
    if (file.size > limits.max_file_bytes) throw new ArchiveError("Превышен лимит размера файла.");
    total += file.size;
    if (total > limits.max_snapshot_bytes) throw new ArchiveError("Превышен общий лимит размера файлов.");
    tarBytes += BLOCK + file.size + padding(file.size);
    let location = ustarPath(path);
    let pax;
    let paxLocation;
    if (!location) {
      pax = paxPath(path);
      location = ustarPath(`file-${index + 1}`);
      paxLocation = ustarPath(`PaxHeaders/file-${index + 1}`);
      tarBytes += BLOCK + pax.length + padding(pax.length);
      tarEntries++;
    }
    if (tarEntries > limits.max_tar_entries) throw new ArchiveError("Превышен лимит числа записей TAR.");
    if (tarBytes > limits.max_tar_bytes) throw new ArchiveError("Превышен лимит размера TAR.");
    return { file, location, pax, paxLocation };
  });
}

function writeOctal(header, offset, width, value) {
  header.set(encoder.encode(value.toString(8).padStart(width - 1, "0")), offset);
}

function ustarHeader({ name, prefix }, size, type = "0") {
  const header = new Uint8Array(BLOCK);
  header.set(name);
  writeOctal(header, 100, 8, 0o644);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, 0);
  header.fill(32, 148, 156);
  header[156] = type.charCodeAt(0);
  header.set(encoder.encode("ustar\0" + "00"), 257);
  writeOctal(header, 329, 8, 0);
  writeOctal(header, 337, 8, 0);
  if (prefix) header.set(prefix, 345);
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  writeOctal(header, 148, 7, checksum);
  header[154] = 0;
  return header;
}

async function* tarChunks(plan) {
  for (const { file, location, pax, paxLocation } of plan) {
    if (pax) {
      yield ustarHeader(paxLocation, pax.length, "x");
      yield pax;
      if (padding(pax.length)) yield new Uint8Array(padding(pax.length));
    }
    yield ustarHeader(location, file.size);
    try {
      let bytesRead = 0;
      for await (const chunk of file.stream()) {
        bytesRead += chunk.byteLength;
        if (bytesRead > file.size) throw new ArchiveError();
        yield chunk;
      }
      if (bytesRead !== file.size) throw new ArchiveError();
    } catch {
      throw new ArchiveError("Не удалось прочитать файл при упаковке папки.");
    }
    if (padding(file.size)) yield new Uint8Array(padding(file.size));
  }
  yield new Uint8Array(2 * BLOCK);
}

export async function packTarGz(entries, limits) {
  const chunks = tarChunks(planTar(entries, limits));
  const tar = new ReadableStream({
    async pull(controller) {
      const { value, done } = await chunks.next();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    async cancel() {
      await chunks.return();
    },
  });
  const compressed = [];
  let size = 0;
  await tar.pipeThrough(new CompressionStream("gzip")).pipeTo(new WritableStream({
    write(chunk) {
      size += chunk.byteLength;
      if (size > limits.max_archive_bytes) {
        throw new ArchiveError("Превышен лимит размера архива .tar.gz.");
      }
      compressed.push(chunk);
    },
  }));
  return new Blob(compressed, { type: "application/gzip" });
}
