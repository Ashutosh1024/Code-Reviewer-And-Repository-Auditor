const { runRepositoryAudit } = require("../services/auditService");

const triggerRepositoryAudit = async (req, res) => {
  const body = req.body;

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return res.status(400).json({
      success: false,
      error: "Request body must be a JSON object with batchId, repositoryId, or fileIds.",
    });
  }

  const { batchId, repositoryId, fileIds, repositoryName, baselineFingerprints } = body;

  if (batchId !== undefined && batchId !== null && typeof batchId !== "string") {
    return res.status(400).json({
      success: false,
      error: "batchId must be a string when provided.",
    });
  }

  if (repositoryId !== undefined && repositoryId !== null && typeof repositoryId !== "string") {
    return res.status(400).json({
      success: false,
      error: "repositoryId must be a string when provided.",
    });
  }

  if (repositoryName !== undefined && repositoryName !== null && typeof repositoryName !== "string") {
    return res.status(400).json({
      success: false,
      error: "repositoryName must be a string when provided.",
    });
  }

  if (fileIds !== undefined && fileIds !== null && !Array.isArray(fileIds)) {
    return res.status(400).json({
      success: false,
      error: "fileIds must be an array of uploaded filenames when provided.",
    });
  }

  if (baselineFingerprints !== undefined && baselineFingerprints !== null && !Array.isArray(baselineFingerprints)) {
    return res.status(400).json({
      success: false,
      error: "baselineFingerprints must be an array of finding fingerprint strings when provided.",
    });
  }

  try {
    const audit = await runRepositoryAudit({
      batchId: batchId || null,
      repositoryId: repositoryId || null,
      fileIds: fileIds || null,
      repositoryName: repositoryName || null,
      baselineFingerprints: baselineFingerprints || null,
    });

    return res.status(200).json({
      success: true,
      audit,
    });
  } catch (error) {
    if (
      error.code === "INVALID_AUDIT_SELECTION" ||
      error.code === "INVALID_FILENAME" ||
      error.code === "INVALID_FILE_METADATA"
    ) {
      return res.status(400).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }

    if (error.code === "OWNERSHIP_MISMATCH") {
      return res.status(403).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }

    if (error.code === "BATCH_OR_FILES_NOT_FOUND" || error.code === "FILE_NOT_FOUND") {
      return res.status(404).json({
        success: false,
        code: error.code,
        error: error.message,
      });
    }

    return res.status(error.statusCode || 500).json({
      success: false,
      error: error.message || "Repository audit failed.",
    });
  }
};

module.exports = {
  triggerRepositoryAudit,
};
