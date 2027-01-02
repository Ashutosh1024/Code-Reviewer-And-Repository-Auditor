/**
 * @file zipIngestionService.js
 * Safe streaming ZIP archive repository ingestion service (Task 4.2).
 *
 * Uses `yauzl` lazy streaming entry iteration with:
 * - Compressed size cap (`MAX_ZIP_BYTES = 25 MB`)
 * - Total scanned entries cap (`MAX_ZIP_ENTRIES = 500`)
 * - Accepted file count cap (`MAX_REPO_FILES = 50`)
 * - Per-file & aggregate uncompressed streaming byte caps (`5 MB` / `50 MB`)
 * - Compression ratio guard (`MAX_COMPRESSION_RATIO = 100:1`)
 * - ZIP Slip / traversal / drive / UNC / null-byte rejection
 * - Symlink, special-file, nested-archive, and ignored-directory filtering
 * - Duplicate normalized path rejection
 * - Temp staging isolation & `finally` cleanup, feeding `ingestionService.ingestFiles`
 */

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const yauzl = require("yauzl");
const {
  MAX_REPO_FILES,
  MAX_FILE_BYTES,
  MAX_REPO_TOTAL_BYTES,
  MAX_ZIP_BYTES,
  MAX_ZIP_ENTRIES,
  MAX_COMPRESSION_RATIO,
  isAllowedExtension,
  getIgnoredDirectoryMatch,
  sanitizeRelativePath,
} = require("../config/supportedExtensions");
const { IngestionError, ingestFiles } = require("./ingestionService");

const NESTED_ARCHIVE_EXTENSIONS = new Set([".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"]);
const RATIO_MIN_BYTES_THRESHOLD = 64 * 1024; // Apply 100:1 ratio check above 64 KB to avoid flagging tiny empty/license files

/**
 * Classifies Unix external file type bits (upper 16 bits of externalFileAttributes).
 * Returns "symlink", "special", or null for regular files / directories / MS-DOS entries.
 */
function detectUnsafeUnixEntryType(entry) {
  const unixMode = (entry.externalFileAttributes >>> 16) & 0o170000;
  if (unixMode === 0) {
    return null;
  }
  if (unixMode === 0o120000) {
    return "symlink";
  }
  // Regular file = 0o100000, Directory = 0o040000; anything else (FIFO, socket, char/block dev) is unsafe
  if (unixMode !== 0o100000 && unixMode !== 0o040000) {
    return "special_file";
  }
  return null;
}

/**
 * Validates compression ratio against decompression bombs.
 */
function checkCompressionRatio(uncompressedBytes, compressedBytes, entryPath) {
  if (uncompressedBytes <= RATIO_MIN_BYTES_THRESHOLD) {
    return;
  }
  if (compressedBytes === 0 || uncompressedBytes / compressedBytes > MAX_COMPRESSION_RATIO) {
    throw new IngestionError(
      `Archive entry '${entryPath}' exceeds maximum compression ratio (${MAX_COMPRESSION_RATIO}:1).`,
      "ZIP_BOMB_DETECTED",
      400
    );
  }
}

/**
 * Opens a ZIP file with strict `yauzl` options wrapped in a Promise.
 */
function openZipStream(zipPath) {
  return new Promise((resolve, reject) => {
    yauzl.open(
      zipPath,
      {
        lazyEntries: true,
        autoClose: false,
        decodeStrings: false,
        validateEntrySizes: true,
      },
      (err, zipfile) => {
        if (err) {
          return reject(
            new IngestionError(
              `Invalid or corrupted ZIP archive: ${err.message}`,
              "INVALID_ARCHIVE",
              400
            )
          );
        }
        resolve(zipfile);
      }
    );
  });
}

/**
 * Streams a single ZIP entry into an isolated temporary file on disk while enforcing
 * per-file, cumulative uncompressed, and compression-ratio byte caps on every chunk.
 */
function streamEntryToStagingFile(zipfile, entry, destPath, currentTotalBytes, entryPath) {
  return new Promise((resolve, reject) => {
    zipfile.openReadStream(entry, (err, readStream) => {
      if (err) {
        return reject(
          new IngestionError(
            `Failed to read archive entry '${entryPath}': ${err.message}`,
            "INVALID_ARCHIVE",
            400
          )
        );
      }

      const writeStream = fs.createWriteStream(destPath, { flags: "wx", mode: 0o600 });
      let streamedBytes = 0;
      let settled = false;

      const fail = (error) => {
        if (settled) return;
        settled = true;
        readStream.destroy();
        writeStream.destroy();
        reject(error);
      };

      readStream.on("data", (chunk) => {
        streamedBytes += chunk.length;
        if (streamedBytes > MAX_FILE_BYTES) {
          return fail(
            new IngestionError(
              `Archive entry '${entryPath}' exceeds limit of 5 MB.`,
              "LIMIT_FILE_SIZE",
              400
            )
          );
        }
        if (currentTotalBytes + streamedBytes > MAX_REPO_TOTAL_BYTES) {
          return fail(
            new IngestionError(
              `Total uncompressed repository size exceeds limit of 50 MB.`,
              "LIMIT_REPO_TOTAL_SIZE",
              400
            )
          );
        }
        try {
          checkCompressionRatio(streamedBytes, entry.compressedSize, entryPath);
        } catch (ratioErr) {
          return fail(ratioErr);
        }
      });

      readStream.on("error", (streamErr) => {
        fail(
          new IngestionError(
            `Malformed or truncated ZIP stream for '${entryPath}': ${streamErr.message}`,
            "INVALID_ARCHIVE",
            400
          )
        );
      });

      writeStream.on("error", (writeErr) => {
        fail(writeErr);
      });

      writeStream.on("finish", () => {
        if (settled) return;
        settled = true;
        resolve(streamedBytes);
      });

      readStream.pipe(writeStream);
    });
  });
}

/**
 * Extracts and validates a repository ZIP archive using streaming extraction and
 * forwards staged files to `ingestionService.ingestFiles()`.
 * Always cleans up its temporary staging directory and optionally the source ZIP path.
 *
 * @param {object} params
 * @param {string} params.zipPath - Path to temporary `.zip` archive on disk
 * @param {string | null} [params.repositoryId]
 * @param {string | null} [params.batchId]
 * @param {boolean} [params.stripCommonRoot=true]
 * @param {boolean} [params.deleteSourceZip=false]
 * @returns {Promise<object>}
 */
async function ingestZipArchive({
  zipPath,
  repositoryId = null,
  batchId = null,
  stripCommonRoot = true,
  deleteSourceZip = false,
} = {}) {
  if (!zipPath || typeof zipPath !== "string") {
    throw new IngestionError("ZIP archive file path is required.", "INVALID_ARCHIVE", 400);
  }

  let stat;
  try {
    stat = await fs.promises.stat(zipPath);
  } catch (err) {
    throw new IngestionError(
      `Unable to access ZIP archive: ${err.message}`,
      "INVALID_ARCHIVE",
      400
    );
  }

  if (!stat.isFile()) {
    throw new IngestionError("Uploaded archive path is not a regular file.", "INVALID_ARCHIVE", 400);
  }

  if (stat.size === 0) {
    throw new IngestionError("Uploaded ZIP archive is empty.", "INVALID_ARCHIVE", 400);
  }

  if (stat.size > MAX_ZIP_BYTES) {
    throw new IngestionError(
      "Archive size exceeds maximum compressed limit of 25 MB.",
      "LIMIT_ZIP_SIZE",
      400
    );
  }

  const stagingDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "repo-auditor-zip-"));
  let zipfile = null;

  try {
    zipfile = await openZipStream(zipPath);

    const stagedEntries = [];
    const preSkipped = [];
    const seenNormalizedPaths = new Set();
    let scannedCount = 0;
    let totalUncompressedBytes = 0;

    await new Promise((resolve, reject) => {
      let processingDone = false;

      const finishWithError = (err) => {
        if (processingDone) return;
        processingDone = true;
        reject(err);
      };

      const finishSuccess = () => {
        if (processingDone) return;
        processingDone = true;
        resolve();
      };

      zipfile.on("error", (err) => {
        finishWithError(
          err instanceof IngestionError
            ? err
            : new IngestionError(`Invalid or corrupted ZIP archive: ${err.message}`, "INVALID_ARCHIVE", 400)
        );
      });

      zipfile.on("end", () => {
        finishSuccess();
      });

      zipfile.on("entry", async (entry) => {
        if (processingDone) return;
        try {
          scannedCount++;
          if (scannedCount > MAX_ZIP_ENTRIES) {
            throw new IngestionError(
              `ZIP archive exceeds maximum allowed entries (${MAX_ZIP_ENTRIES}).`,
              "ZIP_TOO_MANY_ENTRIES",
              400
            );
          }

          const rawName = Buffer.isBuffer(entry.fileName)
            ? entry.fileName.toString("utf8")
            : String(entry.fileName || "");

          if (!rawName || rawName.trim().length === 0) {
            zipfile.readEntry();
            return;
          }

          const isDirEntry = rawName.endsWith("/") || (entry.externalFileAttributes & 0x10) === 0x10 && entry.uncompressedSize === 0 && rawName.endsWith("/");
          const pathToSanitize = isDirEntry ? rawName.replace(/\/+$/, "") : rawName;

          if (pathToSanitize.length > 0) {
            // Validate every entry path (including directories) for traversal, drive prefixes, UNC, or null bytes
            var sanitizedPath = sanitizeRelativePath(pathToSanitize, "entry");
          } else {
            zipfile.readEntry();
            return;
          }

          if (isDirEntry) {
            zipfile.readEntry();
            return;
          }

          // Reject symlinks and special Unix entries safely (skip without extracting/following)
          const unsafeUnixType = detectUnsafeUnixEntryType(entry);
          if (unsafeUnixType) {
            preSkipped.push({
              relativePath: sanitizedPath,
              reason: unsafeUnixType,
            });
            zipfile.readEntry();
            return;
          }

          // Check for exact duplicate normalized entry paths inside archive
          if (seenNormalizedPaths.has(sanitizedPath)) {
            throw new IngestionError(
              `Duplicate normalized archive path detected: '${sanitizedPath}'.`,
              "DUPLICATE_ARCHIVE_PATH",
              400
            );
          }
          seenNormalizedPaths.add(sanitizedPath);

          // Skip ignored repository directories
          const ignoredDir = getIgnoredDirectoryMatch(sanitizedPath);
          if (ignoredDir) {
            preSkipped.push({
              relativePath: sanitizedPath,
              reason: "ignored_directory",
              directory: ignoredDir,
            });
            zipfile.readEntry();
            return;
          }

          // Skip nested archives and unsupported extensions without recursive extraction
          const ext = path.extname(sanitizedPath).toLowerCase();
          if (NESTED_ARCHIVE_EXTENSIONS.has(ext)) {
            preSkipped.push({
              relativePath: sanitizedPath,
              reason: "nested_archive",
              extension: ext,
            });
            zipfile.readEntry();
            return;
          }

          if (!isAllowedExtension(ext)) {
            preSkipped.push({
              relativePath: sanitizedPath,
              reason: "unsupported_extension",
              extension: ext || "",
            });
            zipfile.readEntry();
            return;
          }

          if (entry.isEncrypted()) {
            throw new IngestionError(
              `Encrypted archive entry '${sanitizedPath}' is not supported.`,
              "ENCRYPTED_ARCHIVE_ENTRY",
              400
            );
          }

          if (stagedEntries.length + 1 > MAX_REPO_FILES) {
            throw new IngestionError(
              `Archive contains more than ${MAX_REPO_FILES} analyzable files.`,
              "LIMIT_FILE_COUNT",
              400
            );
          }

          if (entry.uncompressedSize > MAX_FILE_BYTES) {
            throw new IngestionError(
              `Archive entry '${sanitizedPath}' exceeds limit of 5 MB.`,
              "LIMIT_FILE_SIZE",
              400
            );
          }

          if (totalUncompressedBytes + entry.uncompressedSize > MAX_REPO_TOTAL_BYTES) {
            throw new IngestionError(
              "Total uncompressed repository size exceeds limit of 50 MB.",
              "LIMIT_REPO_TOTAL_SIZE",
              400
            );
          }

          checkCompressionRatio(entry.uncompressedSize, entry.compressedSize, sanitizedPath);

          // Stream entry safely to UUID staging filename (never untrusted archive path)
          const safeStagePath = path.join(stagingDir, `${crypto.randomUUID()}.staged`);
          const actualBytes = await streamEntryToStagingFile(
            zipfile,
            entry,
            safeStagePath,
            totalUncompressedBytes,
            sanitizedPath
          );
          totalUncompressedBytes += actualBytes;

          stagedEntries.push({
            stagedTempFile: safeStagePath,
            originalName: path.posix.basename(sanitizedPath),
            candidatePath: sanitizedPath,
            size: actualBytes,
            mimetype: "text/plain",
          });

          zipfile.readEntry();
        } catch (err) {
          finishWithError(err);
        }
      });

      zipfile.readEntry();
    });

    if (stagedEntries.length === 0) {
      throw new IngestionError(
        "No analyzable repository files remained inside the ZIP archive after filtering.",
        "NO_VALID_FILES",
        400
      );
    }

    const result = await ingestFiles({
      entries: stagedEntries,
      repositoryId,
      batchId,
      stripCommonRoot,
      skipIgnored: true,
      skipUnsupported: true,
    });

    const combinedSkipped = [...preSkipped, ...(result.skipped || [])];
    return {
      ...result,
      skippedCount: combinedSkipped.length,
      skipped: combinedSkipped,
      archiveStats: {
        compressedBytes: stat.size,
        scannedEntries: scannedCount,
        extractedBytes: totalUncompressedBytes,
      },
    };
  } finally {
    if (zipfile) {
      try {
        zipfile.close();
      } catch {
        // Ignore close errors
      }
    }
    await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    if (deleteSourceZip && zipPath) {
      await fs.promises.unlink(zipPath).catch(() => {});
    }
  }
}

module.exports = {
  detectUnsafeUnixEntryType,
  ingestZipArchive,
};
