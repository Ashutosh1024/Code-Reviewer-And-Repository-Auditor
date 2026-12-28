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
  normalizeExtension,
  isAllowedExtension,
  getAllowedExtensionsList,
  sanitizeRelativePath,
  sanitizeRepositoryId,
};
