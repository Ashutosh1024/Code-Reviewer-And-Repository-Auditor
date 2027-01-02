const { readFileContent } = require("../services/fileReader");
const { analyzeCode } = require("../services/codeAnalyzer");
const {
  buildEntriesFromMultipart,
  ingestFiles,
  cleanupUploadedFiles,
} = require("../services/ingestionService");
const { ingestZipArchive } = require("../services/zipIngestionService");
const { importGithubRepository } = require("../services/githubIngestionService");

function parseBooleanFlag(value) {
  return value === true || value === "true" || value === "1";
}

const uploadFiles = async (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).json({
      success: false,
      error: "No files uploaded. Provide files using the 'files' field.",
    });
  }

  try {
    const entries = await buildEntriesFromMultipart(req.files, req.body);
    const result = await ingestFiles({
      entries,
      repositoryId: req.body?.repositoryId || null,
      stripCommonRoot: parseBooleanFlag(req.body?.stripCommonRoot),
      skipIgnored: true,
      skipUnsupported: parseBooleanFlag(req.body?.skipUnsupported),
    });

    return res.status(201).json({
      success: true,
      message: `${result.count} file(s) uploaded successfully.`,
      count: result.count,
      repositoryId: result.repositoryId,
      batchId: result.batchId,
      files: result.files,
      skippedCount: result.skippedCount,
      skipped: result.skipped,
      ...(result.strippedRoot ? { strippedRoot: result.strippedRoot } : {}),
    });
  } catch (error) {
    await cleanupUploadedFiles(req.files);
    if (error.code === "INVALID_RELATIVE_PATH" || error.code === "INVALID_FILENAME" || error.name === "IngestionError") {
      return res.status(error.statusCode || 400).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }
    return res.status(500).json({
      success: false,
      error: error.message || "Failed to persist uploaded file metadata.",
    });
  }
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

const uploadZipArchive = async (req, res) => {
  if (!req.file || !req.file.path) {
    return res.status(400).json({
      success: false,
      error: "No ZIP archive uploaded. Provide the archive using the 'archive' field.",
    });
  }

  try {
    const result = await ingestZipArchive({
      zipPath: req.file.path,
      repositoryId: req.body?.repositoryId || null,
      stripCommonRoot: req.body?.stripCommonRoot === undefined ? true : parseBooleanFlag(req.body.stripCommonRoot),
      deleteSourceZip: true,
    });

    return res.status(201).json({
      success: true,
      message: `${result.count} file(s) extracted and uploaded successfully from ZIP archive.`,
      count: result.count,
      repositoryId: result.repositoryId,
      batchId: result.batchId,
      files: result.files,
      skippedCount: result.skippedCount,
      skipped: result.skipped,
      archiveStats: result.archiveStats,
      ...(result.strippedRoot ? { strippedRoot: result.strippedRoot } : {}),
    });
  } catch (error) {
    if (error.code === "INVALID_RELATIVE_PATH" || error.code === "INVALID_FILENAME" || error.name === "IngestionError") {
      return res.status(error.statusCode || 400).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }
    return res.status(500).json({
      success: false,
      error: error.message || "Failed to process ZIP archive.",
    });
  }
};

const importGithubRepoHandler = async (req, res) => {
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    return res.status(400).json({
      success: false,
      code: "INVALID_GITHUB_URL",
      error: "Request body must be a JSON object containing repositoryUrl.",
    });
  }
  const { repositoryUrl, ref, repositoryId } = req.body;

  try {
    const result = await importGithubRepository({
      repositoryUrl,
      ref: ref || null,
      repositoryId: repositoryId || null,
    });

    return res.status(201).json({
      success: true,
      message: `${result.count} file(s) imported successfully from GitHub repository ${result.github.owner}/${result.github.repo}@${result.github.ref}.`,
      count: result.count,
      repositoryId: result.repositoryId,
      batchId: result.batchId,
      files: result.files,
      skippedCount: result.skippedCount,
      skipped: result.skipped,
      archiveStats: result.archiveStats,
      github: result.github,
      ...(result.strippedRoot ? { strippedRoot: result.strippedRoot } : {}),
    });
  } catch (error) {
    if (error.code === "INVALID_RELATIVE_PATH" || error.code === "INVALID_FILENAME" || error.name === "IngestionError") {
      return res.status(error.statusCode || 400).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }
    return res.status(500).json({
      success: false,
      error: error.message || "Failed to import GitHub repository.",
    });
  }
};

module.exports = {
  uploadFiles,
  uploadZipArchive,
  importGithubRepository: importGithubRepoHandler,
  getFileContent,
  getFileAnalysis,
};
