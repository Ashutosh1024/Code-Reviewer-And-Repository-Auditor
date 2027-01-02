/**
 * @file supportedExtensions.js
 * Central single source of truth for allowed file extensions and safe repository path sanitization.
 *
 * Strictly aligns upload validation, file reading, language adapters (12 locked languages),
 * and specialized extractors (JSON, YAML, TOML, XML, SVG, Markdown), plus plain text (.txt).
 */

const path = require("path");
const { LANGUAGE_ADAPTERS } = require("../parsers/languageAdapters");
const { EXTRACTOR_REGISTRY } = require("../parsers/extractors/extractorRegistry");

// 1. Programming language extensions derived directly from the 12 official language adapters
const LANGUAGE_EXTENSIONS = new Set();
for (const adapter of Object.values(LANGUAGE_ADAPTERS)) {
  if (Array.isArray(adapter.extensions)) {
    for (const ext of adapter.extensions) {
      LANGUAGE_EXTENSIONS.add(ext.toLowerCase());
    }
  }
}

// 2. Specialized configuration, data, and documentation formats
const FORMAT_EXTENSIONS = new Set(Array.from(EXTRACTOR_REGISTRY.keys()).map((e) => e.toLowerCase()));

// 3. Plain text fallback (explicitly non-code, line metrics only)
const GENERIC_TEXT_EXTENSIONS = new Set([".txt"]);

// 4. Approved package/build manifest extensions (Milestone 4 — offline ecosystem awareness)
const MANIFEST_EXTENSIONS = new Set([".mod", ".gradle", ".csproj"]);

// Combined allowlist used by upload middleware and file reader
const ALLOWED_EXTENSIONS = new Set([
  ...LANGUAGE_EXTENSIONS,
  ...FORMAT_EXTENSIONS,
  ...GENERIC_TEXT_EXTENSIONS,
  ...MANIFEST_EXTENSIONS,
]);

// Standardized Phase 4 repository ingestion limits (backend authoritative)
const MAX_REPO_FILES = 50;
const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB per file
const MAX_REPO_TOTAL_BYTES = 50 * 1024 * 1024; // 50 MB aggregate repository content
const MAX_ZIP_BYTES = 25 * 1024 * 1024; // 25 MB compressed ZIP archive
const MAX_ZIP_ENTRIES = 500; // Max ZIP archive entries scanned
const MAX_COMPRESSION_RATIO = 100; // 100:1 decompression ratio guard
const MAX_GITHUB_ARCHIVE_BYTES = 25 * 1024 * 1024; // 25 MB downloaded GitHub archive
const GITHUB_REQUEST_TIMEOUT_MS = 20 * 1000; // 20 seconds GitHub fetch timeout

// Standard build/dependency/VCS directories ignored during repository ingestion
const IGNORED_DIRECTORY_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  ".next",
  "build",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
]);

/**
 * Returns the first ignored directory segment found in a repository-relative path, or null.
 * Checks parent directory segments so root filenames are never misclassified as directories.
 *
 * @param {string} relativePath
 * @returns {string | null}
 */
function getIgnoredDirectoryMatch(relativePath) {
  if (!relativePath || typeof relativePath !== "string") return null;
  const segments = relativePath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (segments.length <= 1) return null;
  for (let i = 0; i < segments.length - 1; i++) {
    if (IGNORED_DIRECTORY_NAMES.has(segments[i])) {
      return segments[i];
    }
  }
  return null;
}

/**
 * Strips a single shared top-level wrapper directory (such as a selected folder root
 * or GitHub/ZIP archive folder) only when every accepted path shares that exact root
 * segment and stripping introduces no path collisions.
 *
 * @param {string[]} relativePaths
 * @returns {{ paths: string[], strippedRoot: string | null }}
 */
function stripCommonRootDirectory(relativePaths) {
  if (!Array.isArray(relativePaths) || relativePaths.length === 0) {
    return { paths: [], strippedRoot: null };
  }

  let candidateRoot = null;
  const stripped = [];

  for (const relPath of relativePaths) {
    if (typeof relPath !== "string") {
      return { paths: [...relativePaths], strippedRoot: null };
    }
    const slashIdx = relPath.indexOf("/");
    if (slashIdx <= 0) {
      return { paths: [...relativePaths], strippedRoot: null };
    }
    const rootSegment = relPath.slice(0, slashIdx);
    const remainder = relPath.slice(slashIdx + 1);
    if (!remainder) {
      return { paths: [...relativePaths], strippedRoot: null };
    }
    if (candidateRoot === null) {
      candidateRoot = rootSegment;
    } else if (rootSegment !== candidateRoot) {
      return { paths: [...relativePaths], strippedRoot: null };
    }
    stripped.push(remainder);
  }

  // Reject stripping if any distinct original paths would collide afterward
  const uniqueOriginal = new Set(relativePaths);
  const uniqueStripped = new Set(stripped);
  if (uniqueStripped.size !== uniqueOriginal.size) {
    return { paths: [...relativePaths], strippedRoot: null };
  }

  return { paths: stripped, strippedRoot: candidateRoot };
}

/**
 * Normalizes an extension to lowercase with a leading dot.
 * @param {string} ext
 * @returns {string}
 */
function normalizeExtension(ext) {
  if (!ext || typeof ext !== "string") return "";
  const trimmed = ext.trim().toLowerCase();
  if (!trimmed) return "";
  return trimmed.startsWith(".") ? trimmed : `.${trimmed}`;
}

/**
 * Checks if a file extension is allowed for ingestion and reading.
 * @param {string} ext
 * @returns {boolean}
 */
function isAllowedExtension(ext) {
  return ALLOWED_EXTENSIONS.has(normalizeExtension(ext));
}

/**
 * Returns sorted list of all allowed extensions.
 * @returns {string[]}
 */
function getAllowedExtensionsList() {
  return Array.from(ALLOWED_EXTENSIONS).sort();
}

/**
 * Validates and normalizes a repository-relative path, preventing path traversal and unsafe access.
 * Throws an Error with `code = "INVALID_RELATIVE_PATH"` if traversal or absolute/drive paths are detected.
 *
 * @param {string} rawPath
 * @param {string} [fallbackName]
 * @returns {string} Sanitized POSIX relative path (e.g. "src/services/auth.ts")
 */
function sanitizeRelativePath(rawPath, fallbackName = "file") {
  const candidate = typeof rawPath === "string" && rawPath.trim().length > 0 ? rawPath : fallbackName;

  if (!candidate || typeof candidate !== "string") {
    const err = new Error("Relative path must be a non-empty string.");
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  if (candidate.includes("\0")) {
    const err = new Error("Null byte detected in file path.");
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  // Reject Windows drive prefixes (e.g. C:\...) or UNC paths (\\server\share)
  if (/^[a-zA-Z]:/.test(candidate.trim()) || candidate.trim().startsWith("\\\\")) {
    const err = new Error(`Absolute drive or network paths are not permitted: '${candidate}'.`);
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  // Convert Windows separators to POSIX
  let posix = candidate.trim().replace(/\\/g, "/");

  // Reject explicit leading root slashes like /etc/passwd when multi-segment or rooted outside repo
  if (posix.startsWith("/")) {
    const err = new Error(`Absolute root paths are not permitted: '${candidate}'.`);
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  // Split and inspect segments before normalization to catch any '..' traversal attempt
  const rawSegments = posix.split("/").filter((s) => s.length > 0 && s !== ".");
  if (rawSegments.some((seg) => seg === "..")) {
    const err = new Error(`Path traversal ('..') is not permitted in relative path: '${candidate}'.`);
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  const normalized = path.posix.join(...rawSegments);
  if (!normalized || normalized === "." || normalized.startsWith("..") || normalized.startsWith("/")) {
    const err = new Error(`Invalid relative path: '${candidate}'.`);
    err.code = "INVALID_RELATIVE_PATH";
    throw err;
  }

  return normalized;
}

/**
 * Sanitizes an optional client-provided repositoryId into a safe slug.
 * @param {string} rawRepoId
 * @param {string} fallbackRepoId
 * @returns {string}
 */
function sanitizeRepositoryId(rawRepoId, fallbackRepoId) {
  if (!rawRepoId || typeof rawRepoId !== "string") {
    return fallbackRepoId;
  }
  const cleaned = rawRepoId.trim().replace(/[^\w.-]/g, "_").slice(0, 80);
  return cleaned.length > 0 ? cleaned : fallbackRepoId;
}

module.exports = {
  LANGUAGE_EXTENSIONS,
  FORMAT_EXTENSIONS,
  GENERIC_TEXT_EXTENSIONS,
  MANIFEST_EXTENSIONS,
  ALLOWED_EXTENSIONS,
  MAX_REPO_FILES,
  MAX_FILE_BYTES,
  MAX_REPO_TOTAL_BYTES,
  MAX_ZIP_BYTES,
  MAX_ZIP_ENTRIES,
  MAX_COMPRESSION_RATIO,
  MAX_GITHUB_ARCHIVE_BYTES,
  GITHUB_REQUEST_TIMEOUT_MS,
  IGNORED_DIRECTORY_NAMES,
  normalizeExtension,
  isAllowedExtension,
  getAllowedExtensionsList,
  getIgnoredDirectoryMatch,
  stripCommonRootDirectory,
  sanitizeRelativePath,
  sanitizeRepositoryId,
};
