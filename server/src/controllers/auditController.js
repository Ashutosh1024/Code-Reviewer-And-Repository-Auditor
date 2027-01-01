const { runRepositoryAudit, runChangeImpactAnalysis } = require("../services/auditService");

function validateAuditScope(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return "Request body must be a JSON object with batchId, repositoryId, or fileIds.";
  }

  const { batchId, repositoryId, fileIds, repositoryName } = body;

  if (batchId !== undefined && batchId !== null && typeof batchId !== "string") {
    return "batchId must be a string when provided.";
  }
  if (repositoryId !== undefined && repositoryId !== null && typeof repositoryId !== "string") {
    return "repositoryId must be a string when provided.";
  }
  if (repositoryName !== undefined && repositoryName !== null && typeof repositoryName !== "string") {
    return "repositoryName must be a string when provided.";
  }
  if (fileIds !== undefined && fileIds !== null && !Array.isArray(fileIds)) {
    return "fileIds must be an array of uploaded filenames when provided.";
  }

  return null;
}

function sendAuditError(res, error, fallbackMessage) {
  if (
    error.code === "INVALID_AUDIT_SELECTION" ||
    error.code === "INVALID_CHANGE_SELECTION" ||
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
    error: error.message || fallbackMessage,
  });
}

const triggerRepositoryAudit = async (req, res) => {
  const body = req.body;
  const scopeError = validateAuditScope(body);
  if (scopeError) {
    return res.status(400).json({
      success: false,
      error: scopeError,
    });
  }

  const { batchId, repositoryId, fileIds, repositoryName, baselineFingerprints } = body;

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
    return sendAuditError(res, error, "Repository audit failed.");
  }
};

const triggerChangeImpactAnalysis = async (req, res) => {
  const body = req.body;
  const scopeError = validateAuditScope(body);
  if (scopeError) {
    return res.status(400).json({
      success: false,
      error: scopeError,
    });
  }

  const { batchId, repositoryId, fileIds, repositoryName, changes, maxDepth } = body;

  if (!changes || typeof changes !== "object" || Array.isArray(changes)) {
    return res.status(400).json({
      success: false,
      code: "INVALID_CHANGE_SELECTION",
      error: "changes must be a JSON object containing files, symbols, or modules arrays.",
    });
  }

  try {
    const impact = await runChangeImpactAnalysis({
      batchId: batchId || null,
      repositoryId: repositoryId || null,
      fileIds: fileIds || null,
      repositoryName: repositoryName || null,
      changes,
      maxDepth,
    });

    return res.status(200).json({
      success: true,
      impact,
    });
  } catch (error) {
    return sendAuditError(res, error, "Change impact analysis failed.");
  }
};

module.exports = {
  triggerRepositoryAudit,
  triggerChangeImpactAnalysis,
};
