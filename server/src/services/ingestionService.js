/**
 * @file ingestionService.js
 * Shared normalized repository ingestion foundation.
 *
 * Centralizes file/path validation, ignored-directory filtering, extension checks,
 * per-file and aggregate repository limits, common root-prefix normalization,
 * UUID disk storage, sidecar `.meta/*.json` persistence, and atomic batch rollback
 * for folder/multi-file uploads, ZIP archives, and GitHub imports.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const {
  MAX_REPO_FILES,
  MAX_FILE_BYTES,
  MAX_REPO_TOTAL_BYTES,
  isAllowedExtension,
  getIgnoredDirectoryMatch,
  stripCommonRootDirectory,
  sanitizeRelativePath,
  sanitizeRepositoryId,
} = require("../config/supportedExtensions");
const { saveFileMetadata, deleteFileMetadata } = require("./fileReader");

const UPLOAD_DIR = path.join(__dirname, "../../uploads");

class IngestionError extends Error {
  /**
   * @param {string} message
   * @param {string} code
   * @param {number} [statusCode=400]
   */
  constructor(message, code, statusCode = 400) {
    super(message);
    this.name = "IngestionError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Parses optional `relativePaths` field from multipart request body.
 * Accepts an array of strings, a JSON-encoded array string, or a single string.
 *
 * @param {object} body
 * @returns {string[]}
 */
function extractProvidedRelativePaths(body) {
  if (!body || body.relativePaths === undefined || body.relativePaths === null) {
    return [];
  }
  const raw = body.relativePaths;
  if (Array.isArray(raw)) {
    return raw.map((item) => (typeof item === "string" ? item : ""));
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) {
          return parsed.map((item) => (typeof item === "string" ? item : ""));
        }
      } catch {
        // Treat as literal single relative path string
      }
    }
    return [raw];
  }
  return [];
}

/**
 * Cleans up uploaded/staged files on disk and their metadata sidecars safely.
 * Missing files or invalid filenames never throw so batch rollback always completes.
 *
 * @param {Array<object>} [files]
 * @returns {Promise<void>}
 */
async function cleanupUploadedFiles(files = []) {
  for (const file of files) {
    if (!file) continue;
    const savedName =
      typeof file === "string"
        ? path.basename(file)
        : file.savedAs || file.filename || (file.path ? path.basename(file.path) : null);

    const diskPath =
      typeof file === "string"
        ? path.join(UPLOAD_DIR, path.basename(file))
        : file.path || file.stagedPath || (savedName ? path.join(UPLOAD_DIR, path.basename(savedName)) : null);

    if (diskPath) {
      await fs.promises.unlink(diskPath).catch(() => {});
    }
    if (savedName) {
      await deleteFileMetadata(savedName);
    }
  }
}

/**
 * Builds normalized candidate entries from Multer `req.files` and `req.body`,
 * enforcing strict 1-to-1 `relativePaths` alignment when `relativePaths` is provided.
 *
 * @param {Array<object>} reqFiles
 * @param {object} body
 * @returns {Promise<Array<object>>}
 */
async function buildEntriesFromMultipart(reqFiles, body) {
  if (!Array.isArray(reqFiles) || reqFiles.length === 0) {
    throw new IngestionError(
      "No files uploaded. Provide files using the 'files' field.",
      "NO_FILES_UPLOADED",
      400
    );
  }

  const providedPaths = extractProvidedRelativePaths(body);
  if (providedPaths.length > 0 && providedPaths.length !== reqFiles.length) {
    await cleanupUploadedFiles(reqFiles);
    throw new IngestionError(
      `Mismatched relativePaths count: received ${providedPaths.length} path(s) for ${reqFiles.length} file(s).`,
      "INVALID_RELATIVE_PATHS_COUNT",
      400
    );
  }

  return reqFiles.map((file, idx) => ({
    stagedPath: file.path,
    savedAs: file.filename,
    originalName: file.originalname,
    candidatePath:
      providedPaths[idx] && providedPaths[idx].trim().length > 0
        ? providedPaths[idx]
        : file.originalname,
    size: file.size,
    mimetype: file.mimetype || "application/octet-stream",
  }));
}

/**
 * Validates path containment within `UPLOAD_DIR` before using a staged disk file.
 */
function resolveSafeUploadPath(savedAs) {
  const base = path.basename(String(savedAs || ""));
  const resolved = path.resolve(UPLOAD_DIR, base);
  const uploadRoot = path.resolve(UPLOAD_DIR);
  if (resolved !== path.join(uploadRoot, base)) {
    throw new IngestionError(`Unsafe storage target '${savedAs}'.`, "INVALID_STORAGE_TARGET", 400);
  }
  return resolved;
}

/**
 * Validates, filters, normalizes, and atomically persists a repository batch into UUID storage + `.meta/`.
 * Rolls back every file and sidecar created for this batch if any validation or I/O error occurs.
 *
 * @param {object} params
 * @param {Array<object>} params.entries - Candidate files (`{ stagedPath/savedAs | buffer, originalName, candidatePath, size, mimetype }`)
 * @param {string | null} [params.repositoryId]
 * @param {string | null} [params.batchId]
 * @param {boolean} [params.stripCommonRoot=false]
 * @param {boolean} [params.skipIgnored=true]
 * @param {boolean} [params.skipUnsupported=false]
 * @returns {Promise<object>}
 */
async function ingestFiles({
  entries,
  repositoryId = null,
  batchId = null,
  stripCommonRoot = false,
  skipIgnored = true,
  skipUnsupported = false,
} = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new IngestionError(
      "No files uploaded. Provide files using the 'files' field.",
      "NO_FILES_UPLOADED",
      400
    );
  }

  const resolvedBatchId =
    typeof batchId === "string" && batchId.trim().length > 0 ? batchId.trim() : crypto.randomUUID();
  const resolvedRepositoryId = sanitizeRepositoryId(repositoryId, `repo-${resolvedBatchId}`);
  const uploadedAt = new Date().toISOString();

  // Track batch artifacts so rollback clears only files created/owned by this failing batch
  const trackedDiskPaths = new Set();
  for (const entry of entries) {
    if (entry && entry.stagedPath) {
      trackedDiskPaths.add(entry.stagedPath);
    }
  }
  const persistedMetaSavedAs = [];

  const rollbackBatch = async () => {
    for (const diskPath of trackedDiskPaths) {
      await fs.promises.unlink(diskPath).catch(() => {});
    }
    for (const savedAs of persistedMetaSavedAs) {
      await deleteFileMetadata(savedAs);
    }
  };

  try {
    const accepted = [];
    const skipped = [];

    for (const entry of entries) {
      if (!entry || typeof entry !== "object") {
        throw new IngestionError("Malformed upload entry.", "INVALID_UPLOAD_ENTRY", 400);
      }

      const fallbackBasename = path.posix.basename(
        String(entry.originalName || entry.savedAs || "file").replace(/\\/g, "/")
      );
      const sanitizedPath = sanitizeRelativePath(entry.candidatePath || entry.originalName, fallbackBasename);

      const ignoredDir = getIgnoredDirectoryMatch(sanitizedPath);
      if (ignoredDir && skipIgnored) {
        if (entry.stagedPath) {
          await fs.promises.unlink(entry.stagedPath).catch(() => {});
          trackedDiskPaths.delete(entry.stagedPath);
        }
        skipped.push({
          relativePath: sanitizedPath,
          reason: "ignored_directory",
          directory: ignoredDir,
        });
        continue;
      }

      const extFromPath = path.extname(sanitizedPath).toLowerCase();
      const extFromSaved = entry.savedAs ? path.extname(String(entry.savedAs)).toLowerCase() : "";
      const ext = extFromSaved || extFromPath;

      if (!isAllowedExtension(ext)) {
        if (skipUnsupported) {
          if (entry.stagedPath) {
            await fs.promises.unlink(entry.stagedPath).catch(() => {});
            trackedDiskPaths.delete(entry.stagedPath);
          }
          skipped.push({
            relativePath: sanitizedPath,
            reason: "unsupported_extension",
            extension: ext || "",
          });
          continue;
        }
        throw new IngestionError(
          `Unsupported file type: ${ext || "unknown"}. Only supported programming languages, configuration/documentation formats, manifests, and .txt files are allowed.`,
          "INVALID_FILE_TYPE",
          400
        );
      }

      const bufferSize = Buffer.isBuffer(entry.buffer) ? entry.buffer.length : null;
      const declaredSize = entry.size !== undefined && entry.size !== null ? Number(entry.size) : bufferSize;
      const actualSize = Number.isFinite(declaredSize) && declaredSize >= 0 ? declaredSize : 0;

      if (actualSize > MAX_FILE_BYTES) {
        throw new IngestionError(
          `File '${sanitizedPath}' exceeds limit of 5 MB.`,
          "LIMIT_FILE_SIZE",
          400
        );
      }

      accepted.push({
        entry,
        sanitizedPath,
        ext,
        size: actualSize,
      });
    }

    if (accepted.length === 0) {
      throw new IngestionError(
        "No analyzable repository files remained after filtering ignored or unsupported entries.",
        "NO_VALID_FILES",
        400
      );
    }

    if (accepted.length > MAX_REPO_FILES) {
      throw new IngestionError(
        `Too many files uploaded (${accepted.length}). Maximum is ${MAX_REPO_FILES} files.`,
        "LIMIT_FILE_COUNT",
        400
      );
    }

    const totalBytes = accepted.reduce((sum, item) => sum + item.size, 0);
    if (totalBytes > MAX_REPO_TOTAL_BYTES) {
      throw new IngestionError(
        `Total repository content size exceeds limit of 50 MB (${totalBytes} bytes).`,
        "LIMIT_REPO_TOTAL_SIZE",
        400
      );
    }

    const sanitizedPaths = accepted.map((item) => item.sanitizedPath);
    const { paths: normalizedPaths, strippedRoot } = stripCommonRoot
      ? stripCommonRootDirectory(sanitizedPaths)
      : { paths: sanitizedPaths, strippedRoot: null };

    await fs.promises.mkdir(UPLOAD_DIR, { recursive: true });

    const uploadedFiles = [];

    for (let i = 0; i < accepted.length; i++) {
      const { entry, ext, size } = accepted[i];
      const finalRelativePath = normalizedPaths[i];
      const originalName = path.posix.basename(finalRelativePath);

      let savedAs = entry.savedAs ? path.basename(String(entry.savedAs)) : null;
      let finalDiskPath = null;
      let finalSize = size;

      if (entry.stagedPath && savedAs) {
        finalDiskPath = entry.stagedPath;
        trackedDiskPaths.add(finalDiskPath);
      } else if (typeof entry.stagedTempFile === "string" && entry.stagedTempFile.length > 0) {
        const tempStat = await fs.promises.stat(entry.stagedTempFile);
        if (tempStat.size > MAX_FILE_BYTES) {
          throw new IngestionError(
            `File '${finalRelativePath}' exceeds limit of 5 MB.`,
            "LIMIT_FILE_SIZE",
            400
          );
        }
        savedAs = `${crypto.randomUUID()}${ext}`;
        finalDiskPath = resolveSafeUploadPath(savedAs);
        trackedDiskPaths.add(finalDiskPath);
        await fs.promises.copyFile(entry.stagedTempFile, finalDiskPath);
        finalSize = tempStat.size;
      } else if (Buffer.isBuffer(entry.buffer)) {
        if (entry.buffer.length > MAX_FILE_BYTES) {
          throw new IngestionError(
            `File '${finalRelativePath}' exceeds limit of 5 MB.`,
            "LIMIT_FILE_SIZE",
            400
          );
        }
        savedAs = `${crypto.randomUUID()}${ext}`;
        finalDiskPath = resolveSafeUploadPath(savedAs);
        trackedDiskPaths.add(finalDiskPath);
        await fs.promises.writeFile(finalDiskPath, entry.buffer);
        finalSize = entry.buffer.length;
      } else {
        throw new IngestionError(
          `Entry '${finalRelativePath}' has neither staged file path nor buffer content.`,
          "INVALID_UPLOAD_ENTRY",
          400
        );
      }

      const mimetype = entry.mimetype || "application/octet-stream";
      const metadata = {
        repositoryId: resolvedRepositoryId,
        batchId: resolvedBatchId,
        savedAs,
        originalName,
        relativePath: finalRelativePath,
        extension: ext,
        size: finalSize,
        mimetype,
        uploadedAt,
      };

      await saveFileMetadata(savedAs, metadata);
      persistedMetaSavedAs.push(savedAs);

      uploadedFiles.push({
        originalName,
        relativePath: finalRelativePath,
        savedAs,
        repositoryId: resolvedRepositoryId,
        batchId: resolvedBatchId,
        size: finalSize,
        mimetype,
      });
    }

    return {
      repositoryId: resolvedRepositoryId,
      batchId: resolvedBatchId,
      count: uploadedFiles.length,
      totalBytes,
      strippedRoot,
      files: uploadedFiles,
      skippedCount: skipped.length,
      skipped,
    };
  } catch (err) {
    await rollbackBatch();
    throw err;
  }
}

module.exports = {
  UPLOAD_DIR,
  IngestionError,
  extractProvidedRelativePaths,
  cleanupUploadedFiles,
  buildEntriesFromMultipart,
  ingestFiles,
};
