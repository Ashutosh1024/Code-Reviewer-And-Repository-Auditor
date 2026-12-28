const fs = require("fs");
const path = require("path");
const { isAllowedExtension } = require("../config/supportedExtensions");

const uploadDir = path.join(__dirname, "../../uploads");
const metaDir = path.join(uploadDir, ".meta");

// Strict UUID filename regex (e.g., 23df2139-29c7-4327-aa77-3bd11abfd0c6.js)
const UUID_FILENAME_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\.[a-z0-9]+)$/i;

const MAX_READ_BYTES = 5 * 1024 * 1024; // 5 MB limit (aligned with upload limit)

class FileReadError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

/**
 * Validates that a stored filename matches strict UUID.<ext> format without path traversal.
 * @param {string} filename
 * @returns {string} Validated lowercase extension
 */
function validateStoredFilename(filename) {
  if (!filename || typeof filename !== "string") {
    throw new FileReadError("Filename parameter is required.", "INVALID_FILENAME");
  }

  if (filename.includes("/") || filename.includes("\\") || filename.includes("..")) {
    throw new FileReadError("Path traversal or invalid characters detected in filename.", "INVALID_FILENAME");
  }

  const match = filename.match(UUID_FILENAME_REGEX);
  if (!match) {
    throw new FileReadError("Invalid filename format. Expected UUID-based filename.", "INVALID_FILENAME");
  }

  const ext = match[1].toLowerCase();
  if (!isAllowedExtension(ext)) {
    throw new FileReadError(`Unsupported file extension: ${ext}.`, "INVALID_FILENAME");
  }

  return ext;
}

/**
 * Persists sidecar metadata for a stored UUID upload file in uploads/.meta/.
 * Kept outside UUID pattern matching so metadata files are never directly read via :filename routes.
 *
 * @param {string} savedAs
 * @param {object} metadata
 * @returns {Promise<void>}
 */
async function saveFileMetadata(savedAs, metadata) {
  validateStoredFilename(savedAs);
  await fs.promises.mkdir(metaDir, { recursive: true });
  const metaPath = path.join(metaDir, `${path.basename(savedAs)}.json`);
  await fs.promises.writeFile(metaPath, JSON.stringify(metadata, null, 2), "utf8");
}

/**
 * Reads persisted sidecar metadata for a stored UUID filename if present.
 * Returns null gracefully for legacy uploaded files without sidecars.
 *
 * @param {string} savedAs
 * @returns {Promise<object | null>}
 */
async function readFileMetadata(savedAs) {
  validateStoredFilename(savedAs);
  const metaPath = path.join(metaDir, `${path.basename(savedAs)}.json`);
  try {
    const raw = await fs.promises.readFile(metaPath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch (err) {
    if (err.code === "ENOENT") {
      return null;
    }
    return null;
  }
}

/**
 * Deletes persisted sidecar metadata for a stored UUID filename safely.
 * Missing files or invalid filenames do not throw so batch cleanup completes cleanly.
 *
 * @param {string} savedAs
 * @returns {Promise<void>}
 */
async function deleteFileMetadata(savedAs) {
  if (!savedAs || typeof savedAs !== "string") return;
  try {
    validateStoredFilename(savedAs);
  } catch {
    return;
  }
  const metaPath = path.join(metaDir, `${path.basename(savedAs)}.json`);
  await fs.promises.unlink(metaPath).catch(() => {});
}

/**
 * Trims a trailing incomplete UTF-8 multi-byte sequence caused strictly by byte-cap truncation,
 * while leaving invalid UTF-8 lead/continuation bytes untouched so strict decoding still catches them.
 *
 * @param {Buffer} buf
 * @returns {Buffer}
 */
function trimIncompleteTrailingUtf8(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return buf;

  let contCount = 0;
  let i = buf.length - 1;
  while (i >= 0 && contCount < 3 && (buf[i] & 0xc0) === 0x80) {
    contCount++;
    i--;
  }

  if (i < 0) return buf;

  const lead = buf[i];
  const actualLen = buf.length - i;
  let expectedLen = 0;

  if ((lead & 0x80) === 0) {
    return buf;
  } else if ((lead & 0xe0) === 0xc0) {
    if (lead < 0xc2) return buf; // Overlong 2-byte prefix
    expectedLen = 2;
  } else if ((lead & 0xf0) === 0xe0) {
    expectedLen = 3;
    if (actualLen >= 2) {
      const b1 = buf[i + 1];
      if ((lead === 0xe0 && b1 < 0xa0) || (lead === 0xed && b1 > 0x9f)) return buf;
    }
  } else if ((lead & 0xf8) === 0xf0) {
    if (lead > 0xf4) return buf; // Out of Unicode range
    expectedLen = 4;
    if (actualLen >= 2) {
      const b1 = buf[i + 1];
      if ((lead === 0xf0 && b1 < 0x90) || (lead === 0xf4 && b1 > 0x8f)) return buf;
    }
  } else {
    return buf;
  }

  if (actualLen < expectedLen) {
    return buf.subarray(0, i);
  }
  return buf;
}

/**
 * Reads text content from an uploaded file up to 5 MB and hydrates saved metadata if available.
 * @param {string} filename - UUID-based filename on disk.
 */
async function readFileContent(filename) {
  const ext = validateStoredFilename(filename);
  const filePath = path.join(uploadDir, path.basename(filename));

  // Verify file existence and get file stats
  let stat;
  try {
    stat = await fs.promises.stat(filePath);
  } catch (err) {
    if (err.code === "ENOENT") {
      throw new FileReadError("File not found.", "FILE_NOT_FOUND");
    }
    throw err;
  }

  const totalSize = stat.size;
  const bytesToRead = Math.min(totalSize, MAX_READ_BYTES);
  const isTruncated = totalSize > MAX_READ_BYTES;

  // Read at most 5 MB directly from disk (looped to handle partial OS chunk reads)
  const buffer = Buffer.alloc(bytesToRead);
  const fileHandle = await fs.promises.open(filePath, "r");

  let bytesRead = 0;
  try {
    while (bytesRead < bytesToRead) {
      const { bytesRead: chunkRead } = await fileHandle.read(
        buffer,
        bytesRead,
        bytesToRead - bytesRead,
        bytesRead
      );
      if (chunkRead === 0) break;
      bytesRead += chunkRead;
    }
  } finally {
    await fileHandle.close();
  }

  const rawSlice = bytesRead < bytesToRead ? buffer.subarray(0, bytesRead) : buffer;
  const slicedBuffer = isTruncated ? trimIncompleteTrailingUtf8(rawSlice) : rawSlice;
  const effectiveBytesRead = slicedBuffer.length;

  // Binary detection: check for null bytes
  if (slicedBuffer.includes(0x00)) {
    throw new FileReadError("Binary content detected. Only text/source-code files are supported.", "BINARY_CONTENT");
  }

  // UTF-8 validation: decode strictly with fatal: true
  let textContent = "";
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    textContent = decoder.decode(slicedBuffer);
  } catch {
    throw new FileReadError("Invalid UTF-8 encoding or non-text content detected.", "INVALID_ENCODING");
  }

  const lineCount = textContent.length === 0 ? 0 : textContent.split("\n").length;
  const meta = await readFileMetadata(filename);

  return {
    filename,
    originalName: (meta && meta.originalName) || filename,
    relativePath: (meta && meta.relativePath) || null,
    repositoryId: (meta && meta.repositoryId) || null,
    batchId: (meta && meta.batchId) || null,
    extension: ext,
    size: totalSize,
    bytesRead: effectiveBytesRead,
    lineCount,
    characterCount: textContent.length,
    truncated: isTruncated,
    content: textContent,
  };
}

/**
 * Retrieves uploaded file descriptors (and persisted sidecar metadata) by batchId,
 * repositoryId, or explicitly validated fileIds, enforcing metadata ownership checks.
 *
 * @param {object} [criteria]
 * @param {string} [criteria.batchId]
 * @param {string} [criteria.repositoryId]
 * @param {string[]} [criteria.fileIds]
 * @returns {Promise<Array<object>>}
 */
async function findUploadedFiles({ batchId = null, repositoryId = null, fileIds = null } = {}) {
  const hasBatchId = typeof batchId === "string" && batchId.trim().length > 0;
  const hasRepositoryId = typeof repositoryId === "string" && repositoryId.trim().length > 0;
  const hasFileIds = Array.isArray(fileIds);

  if (hasFileIds && fileIds.length === 0) {
    throw new FileReadError("fileIds array must not be empty.", "INVALID_AUDIT_SELECTION");
  }

  if (!hasBatchId && !hasRepositoryId && !hasFileIds) {
    throw new FileReadError(
      "At least one of batchId, repositoryId, or fileIds is required to locate repository files.",
      "INVALID_AUDIT_SELECTION"
    );
  }

  const targetBatchId = hasBatchId ? batchId.trim() : null;
  const targetRepoId = hasRepositoryId ? repositoryId.trim() : null;

  const normalizeDescriptor = (savedAs, meta, statSize) => ({
    filename: savedAs,
    savedAs,
    originalName: (meta && meta.originalName) || savedAs,
    relativePath: (meta && meta.relativePath) || null,
    repositoryId: (meta && meta.repositoryId) || null,
    batchId: (meta && meta.batchId) || null,
    extension: (meta && meta.extension) || path.extname(savedAs).toLowerCase(),
    size: (meta && meta.size !== undefined ? meta.size : statSize) || 0,
    mimetype: (meta && meta.mimetype) || null,
    uploadedAt: (meta && meta.uploadedAt) || null,
  });

  if (hasFileIds) {
    const seen = new Set();
    const descriptors = [];
    let inferredRepoId = targetRepoId;

    for (const rawId of fileIds) {
      if (typeof rawId !== "string" || rawId.trim().length === 0) {
        throw new FileReadError("Every entry in fileIds must be a non-empty string.", "INVALID_FILENAME");
      }
      const savedAs = rawId.trim();
      if (seen.has(savedAs)) continue;
      seen.add(savedAs);

      validateStoredFilename(savedAs);
      const filePath = path.join(uploadDir, path.basename(savedAs));

      let stat;
      try {
        stat = await fs.promises.stat(filePath);
      } catch (err) {
        if (err.code === "ENOENT") {
          throw new FileReadError(`File not found: '${savedAs}'.`, "FILE_NOT_FOUND");
        }
        throw err;
      }

      const meta = await readFileMetadata(savedAs);
      if (!meta || (!meta.repositoryId && !meta.batchId)) {
        throw new FileReadError(
          `Uploaded file '${savedAs}' has no repository or batch ownership metadata.`,
          "INVALID_FILE_METADATA"
        );
      }

      if (targetBatchId && meta.batchId !== targetBatchId) {
        throw new FileReadError(
          `File '${savedAs}' does not belong to batch '${targetBatchId}'.`,
          "OWNERSHIP_MISMATCH"
        );
      }

      if (targetRepoId && meta.repositoryId !== targetRepoId) {
        throw new FileReadError(
          `File '${savedAs}' does not belong to repository '${targetRepoId}'.`,
          "OWNERSHIP_MISMATCH"
        );
      }

      if (!targetBatchId && !targetRepoId && meta.repositoryId) {
        if (!inferredRepoId) {
          inferredRepoId = meta.repositoryId;
        } else if (meta.repositoryId !== inferredRepoId) {
          throw new FileReadError(
            "Explicit fileIds span multiple repositories without matching repository ownership.",
            "OWNERSHIP_MISMATCH"
          );
        }
      }

      descriptors.push(normalizeDescriptor(savedAs, meta, stat.size));
    }

    return descriptors;
  }

  // Scan sidecar metadata files matching batchId and/or repositoryId
  let metaEntries;
  try {
    metaEntries = await fs.promises.readdir(metaDir);
  } catch (err) {
    if (err.code === "ENOENT") {
      return [];
    }
    throw err;
  }

  const matches = [];
  for (const entry of metaEntries) {
    if (!entry.endsWith(".json")) continue;
    const savedAs = entry.slice(0, -".json".length);

    try {
      validateStoredFilename(savedAs);
    } catch {
      continue;
    }

    const meta = await readFileMetadata(savedAs);
    if (!meta) continue;
    if (targetBatchId && meta.batchId !== targetBatchId) continue;
    if (targetRepoId && meta.repositoryId !== targetRepoId) continue;

    const filePath = path.join(uploadDir, path.basename(savedAs));
    let stat;
    try {
      stat = await fs.promises.stat(filePath);
    } catch {
      continue;
    }

    matches.push(normalizeDescriptor(savedAs, meta, stat.size));
  }

  matches.sort((a, b) => {
    const pathA = a.relativePath || a.originalName || a.savedAs;
    const pathB = b.relativePath || b.originalName || b.savedAs;
    return pathA.localeCompare(pathB) || a.savedAs.localeCompare(b.savedAs);
  });

  return matches;
}

module.exports = {
  MAX_READ_BYTES,
  trimIncompleteTrailingUtf8,
  readFileContent,
  saveFileMetadata,
  readFileMetadata,
  deleteFileMetadata,
  findUploadedFiles,
  FileReadError,
};
