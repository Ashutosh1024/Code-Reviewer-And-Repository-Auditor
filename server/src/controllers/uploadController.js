const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { readFileContent, saveFileMetadata, deleteFileMetadata } = require("../services/fileReader");
const { analyzeCode } = require("../services/codeAnalyzer");
const { sanitizeRelativePath, sanitizeRepositoryId } = require("../config/supportedExtensions");

/**
 * Parses optional `relativePaths` field from multipart request body.
 * Accepts an array of strings, a JSON-encoded array string, or a single string.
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
 * Cleans up temporary uploaded files and any persisted metadata sidecars when request validation rejects a batch.
 */
async function cleanupUploadedFiles(files = []) {
  for (const file of files) {
    if (!file) continue;
    if (file.path) {
      await fs.promises.unlink(file.path).catch(() => {});
    }
    const savedName = file.filename || (file.path ? path.basename(file.path) : null);
    if (savedName) {
      await deleteFileMetadata(savedName);
    }
  }
}

const uploadFiles = async (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).json({
      success: false,
      error: "No files uploaded. Provide files using the 'files' field.",
    });
  }

  const batchId = crypto.randomUUID();
  const repositoryId = sanitizeRepositoryId(req.body?.repositoryId, `repo-${batchId}`);
  const providedPaths = extractProvidedRelativePaths(req.body);
  const uploadedAt = new Date().toISOString();

  const uploadedFiles = [];

  try {
    for (let i = 0; i < req.files.length; i++) {
      const file = req.files[i];
      const fallbackBasename = path.posix.basename(String(file.originalname || file.filename).replace(/\\/g, "/"));
      const candidatePath = providedPaths[i] && providedPaths[i].trim().length > 0
        ? providedPaths[i]
        : file.originalname;

      const relativePath = sanitizeRelativePath(candidatePath, fallbackBasename);
      const originalName = path.posix.basename(relativePath);
      const extension = path.extname(file.filename).toLowerCase();

      const metadata = {
        repositoryId,
        batchId,
        savedAs: file.filename,
        originalName,
        relativePath,
        extension,
        size: file.size,
        mimetype: file.mimetype,
        uploadedAt,
      };

      await saveFileMetadata(file.filename, metadata);

      uploadedFiles.push({
        originalName,
        relativePath,
        savedAs: file.filename,
        repositoryId,
        batchId,
        size: file.size,
        mimetype: file.mimetype,
      });
    }
  } catch (error) {
    await cleanupUploadedFiles(req.files);
    if (error.code === "INVALID_RELATIVE_PATH" || error.code === "INVALID_FILENAME") {
      return res.status(400).json({
        success: false,
        error: error.message,
      });
    }
    return res.status(500).json({
      success: false,
      error: error.message || "Failed to persist uploaded file metadata.",
    });
  }

  return res.status(201).json({
    success: true,
    message: `${uploadedFiles.length} file(s) uploaded successfully.`,
    count: uploadedFiles.length,
    repositoryId,
    batchId,
    files: uploadedFiles,
  });
};

const getFileContent = async (req, res) => {
  const { filename } = req.params;

  try {
    const fileData = await readFileContent(filename);
    return res.status(200).json({
      success: true,
      file: fileData,
    });
  } catch (error) {
    if (
      error.code === "INVALID_FILENAME" ||
      error.code === "INVALID_ENCODING" ||
      error.code === "BINARY_CONTENT"
    ) {
      return res.status(400).json({
        success: false,
        error: error.message,
      });
    }

    if (error.code === "FILE_NOT_FOUND") {
      return res.status(404).json({
        success: false,
        error: error.message,
      });
    }

    return res.status(500).json({
      success: false,
      error: error.message || "Failed to read file.",
    });
  }
};

const getFileAnalysis = async (req, res) => {
  const { filename } = req.params;

  try {
    const fileData = await readFileContent(filename);
    const analysis = await analyzeCode(fileData, {
      relativePath: fileData.relativePath,
      repositoryId: fileData.repositoryId,
      batchId: fileData.batchId,
    });
    return res.status(200).json({
      success: true,
      analysis,
    });
  } catch (error) {
    if (
      error.code === "INVALID_FILENAME" ||
      error.code === "INVALID_ENCODING" ||
      error.code === "BINARY_CONTENT"
    ) {
      return res.status(400).json({
        success: false,
        error: error.message,
      });
    }

    if (error.code === "FILE_NOT_FOUND") {
      return res.status(404).json({
        success: false,
        error: error.message,
      });
    }

    return res.status(500).json({
      success: false,
      error: error.message || "Failed to analyze file.",
    });
  }
};

module.exports = {
  uploadFiles,
  getFileContent,
  getFileAnalysis,
};
