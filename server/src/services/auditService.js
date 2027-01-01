/**
 * @file auditService.js
 * Repository Audit Orchestration Service.
 *
 * Connects uploaded file lookup, per-file analysis (`codeAnalyzer.analyzeCode`),
 * and repository-wide indexing/cross-file analysis (`repositoryIndexer.buildRepositoryIndex`)
 * into a single JSON-serializable repository audit report.
 */

const crypto = require("crypto");
const { readFileContent, findUploadedFiles } = require("./fileReader");
const { analyzeCode } = require("./codeAnalyzer");
const { buildRepositoryIndex } = require("./repositoryIndexer");

const AUDIT_SCHEMA_VERSION = "1.0.0";

class AuditError extends Error {
  constructor(message, code, statusCode = 400) {
    super(message);
    this.name = "AuditError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Builds a Normalized-Envelope-compatible fallback object when reading or analyzing
 * an individual uploaded file fails, so the rest of the repository batch still completes.
 */
function createFailedFileEnvelope(fileMeta, error) {
  const errCode = (error && error.code) || "FILE_AUDIT_FAILED";
  const errMessage = (error && error.message) || String(error);

  return {
    schemaVersion: "1.0.0",
    identity: {
      filename: fileMeta.savedAs,
      originalName: fileMeta.originalName || fileMeta.savedAs,
      relativePath: fileMeta.relativePath || fileMeta.originalName || fileMeta.savedAs,
      repositoryId: fileMeta.repositoryId || null,
      batchId: fileMeta.batchId || null,
      extension: fileMeta.extension || "",
      size: fileMeta.size || 0,
      bytesRead: 0,
    },
    classification: {
      language: "Plain Text",
      languageSupported: false,
      fileCategory: "unknown",
      supportStatus: "unsupported",
      processingStatus: "failed",
      processorId: "audit-file-error-fallback",
    },
    safety: {
      truncated: false,
      partial: true,
      analyzedBytes: 0,
    },
    diagnostics: {
      parseSuccess: false,
      diagnosticsCount: 1,
      items: [
        {
          severity: "error",
          code: errCode,
          message: errMessage,
          line: 1,
          column: 0,
        },
      ],
    },
    metrics: {
      totalLines: 0,
      blankLines: 0,
      commentLines: 0,
      codeLines: 0,
    },
    code: null,
    configuration: null,
    documentation: null,
    data: null,
    filename: fileMeta.savedAs,
    extension: fileMeta.extension || "",
    size: fileMeta.size || 0,
    bytesRead: 0,
    truncated: false,
    partial: true,
    language: "Plain Text",
    languageSupported: false,
    supportStatus: "unsupported",
    processorId: "audit-file-error-fallback",
    parseSuccess: false,
    parseDiagnostics: [
      {
        severity: "error",
        code: errCode,
        message: errMessage,
        line: 1,
        column: 0,
      },
    ],
    structure: { imports: [], functions: [], classes: [], exports: [] },
    symbols: [],
    calls: [],
    controlFlowGraphs: [],
    dataFlowGraphs: [],
    taintAnalysis: [],
    staticAnalysis: [],
    extractedData: null,
  };
}

/**
 * Strips raw file envelopes from inventory entries and non-serializable function hooks
 * (such as `changeImpact.analyzeImpact`) to guarantee clean JSON serialization.
 */
function toSerializableRepositoryIndex(repoIndex) {
  const cleanInventoryFiles = (repoIndex.inventory?.files || []).map((entry) => ({
    fileId: entry.fileId,
    identity: entry.identity,
    classification: entry.classification,
    metrics: entry.metrics,
    symbolCount: entry.symbolCount,
    symbolIds: entry.symbolIds,
    importCount: entry.importCount,
    diagnosticsCount: entry.diagnosticsCount,
  }));

  return {
    schemaVersion: repoIndex.schemaVersion,
    repository: repoIndex.repository,
    analysisCompleteness: repoIndex.analysisCompleteness || null,
    inventory: {
      ...repoIndex.inventory,
      files: cleanInventoryFiles,
    },
    symbols: repoIndex.symbols,
    dependencies: repoIndex.dependencies,
    ecosystem: repoIndex.ecosystem || null,
    callGraph: repoIndex.callGraph,
    controlFlow: repoIndex.controlFlow,
    dataFlow: repoIndex.dataFlow,
    taintAnalysis: repoIndex.taintAnalysis,
    staticAnalysis: repoIndex.staticAnalysis,
    architecture: repoIndex.architecture,
    diagnostics: repoIndex.diagnostics,
  };
}

async function prepareUploadedRepositoryIndex({
  batchId = null,
  repositoryId = null,
  fileIds = null,
  repositoryName = null,
  baselineFingerprints = null,
} = {}) {
  const fileDescriptors = await findUploadedFiles({ batchId, repositoryId, fileIds });
  if (!fileDescriptors || fileDescriptors.length === 0) {
    throw new AuditError(
      "No uploaded files matched the requested batchId or repositoryId.",
      "BATCH_OR_FILES_NOT_FOUND",
      404
    );
  }

  const firstRepoId = fileDescriptors.find((f) => f.repositoryId)?.repositoryId || null;
  const firstBatchId = fileDescriptors.find((f) => f.batchId)?.batchId || null;
  const resolvedRepositoryId =
    (typeof repositoryId === "string" && repositoryId.trim()) ||
    firstRepoId ||
    (batchId ? `repo-${batchId}` : `repo-${crypto.randomUUID()}`);
  const resolvedBatchId =
    (typeof batchId === "string" && batchId.trim()) ||
    (fileDescriptors.every((f) => f.batchId && f.batchId === firstBatchId) ? firstBatchId : null);
  const resolvedName =
    (typeof repositoryName === "string" && repositoryName.trim().length > 0)
      ? repositoryName.trim()
      : resolvedRepositoryId;

  const envelopes = [];
  const fileErrors = [];

  for (const fileMeta of fileDescriptors) {
    try {
      const fileData = await readFileContent(fileMeta.savedAs);
      const envelope = await analyzeCode(fileData, {
        relativePath: fileData.relativePath || fileMeta.relativePath,
        repositoryId: fileData.repositoryId || fileMeta.repositoryId || resolvedRepositoryId,
        batchId: fileData.batchId || fileMeta.batchId || resolvedBatchId,
      });
      envelopes.push(envelope);
    } catch (err) {
      const failedEnvelope = createFailedFileEnvelope(fileMeta, err);
      envelopes.push(failedEnvelope);
      fileErrors.push({
        fileId: fileMeta.savedAs,
        originalName: fileMeta.originalName,
        relativePath: fileMeta.relativePath,
        code: (err && err.code) || "FILE_AUDIT_FAILED",
        message: (err && err.message) || String(err),
      });
    }
  }

  const rawRepoIndex = buildRepositoryIndex({
    repositoryId: resolvedRepositoryId,
    name: resolvedName,
    files: envelopes,
    baselineFingerprints,
  });

  return {
    resolvedRepositoryId,
    resolvedBatchId,
    resolvedName,
    envelopes,
    fileErrors,
    rawRepoIndex,
  };
}

/**
 * Orchestrates a repository-wide static, taint, dependency, call-graph, and architecture audit
 * across previously uploaded files matching batchId, repositoryId, or validated fileIds.
 *
 * @param {object} params
 * @param {string} [params.batchId]
 * @param {string} [params.repositoryId]
 * @param {string[]} [params.fileIds]
 * @param {string} [params.repositoryName]
 * @returns {Promise<object>} JSON-serializable Repository Audit Report
 */
async function runRepositoryAudit({
  batchId = null,
  repositoryId = null,
  fileIds = null,
  repositoryName = null,
  baselineFingerprints = null,
} = {}) {
  const startedAt = Date.now();

  const {
    resolvedRepositoryId,
    resolvedBatchId,
    resolvedName,
    envelopes,
    fileErrors,
    rawRepoIndex,
  } = await prepareUploadedRepositoryIndex({
    batchId,
    repositoryId,
    fileIds,
    repositoryName,
    baselineFingerprints,
  });

  const serializableIndex = toSerializableRepositoryIndex(rawRepoIndex);
  const failedFilesCount = fileErrors.length;
  const succeededFilesCount = envelopes.length - failedFilesCount;

  let auditStatus = rawRepoIndex.repository.status;
  if (failedFilesCount > 0) {
    auditStatus = succeededFilesCount > 0 ? "partial" : "failed";
  }

  const baseCompleteness = serializableIndex.analysisCompleteness || {
    status: auditStatus,
    securitySummaryReason: "",
    limitations: [],
  };
  const finalCompletenessStatus =
    succeededFilesCount === 0
      ? "failed"
      : failedFilesCount > 0
      ? "partial"
      : baseCompleteness.status;
  const finalLimitations = [...(baseCompleteness.limitations || [])];
  if (failedFilesCount > 0) {
    finalLimitations.unshift(`${failedFilesCount} uploaded file(s) failed to read or parse cleanly.`);
  }
  const analysisCompleteness = {
    ...baseCompleteness,
    status: finalCompletenessStatus,
    ...(succeededFilesCount === 0
      ? {
          securityAnalysisPerformed: false,
          staticAnalysisPerformed: false,
          architectureAnalysisPerformed: false,
          securitySummaryReason:
            "Security taint analysis was not performed because all uploaded files failed to read or parse.",
          staticSummaryReason:
            "Bug and code quality static analysis was not performed because all uploaded files failed to read or parse.",
          architectureSummaryReason:
            "Application architecture could not be inferred because all uploaded files failed to read or parse.",
        }
      : {}),
    limitations: finalLimitations,
  };

  const fileResults = envelopes.map((env, idx) => {
    const inv = serializableIndex.inventory.files[idx];
    const staticFindingsCount = (env.staticAnalysis || []).reduce(
      (sum, fnRes) => sum + ((fnRes.findings && fnRes.findings.length) || 0),
      0
    );
    const taintFindingsCount = (env.taintAnalysis || []).reduce(
      (sum, fnRes) => sum + ((fnRes.findings && fnRes.findings.length) || 0),
      0
    );

    return {
      fileId: inv ? inv.fileId : env.identity.filename,
      savedAs: env.identity.filename,
      originalName: env.identity.originalName,
      relativePath: inv ? inv.identity.relativePath : env.identity.relativePath,
      repositoryId: env.identity.repositoryId || resolvedRepositoryId,
      batchId: env.identity.batchId || resolvedBatchId,
      language: env.classification.language,
      fileCategory: env.classification.fileCategory,
      supportStatus: env.classification.supportStatus,
      processingStatus: env.classification.processingStatus,
      partial: !!env.safety.partial,
      metrics: env.metrics,
      symbolCount: inv ? inv.symbolCount : 0,
      importCount: inv ? inv.importCount : 0,
      diagnosticsCount: env.diagnostics.diagnosticsCount,
      diagnostics: env.diagnostics.items,
      staticFindingsCount,
      taintFindingsCount,
    };
  });

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    auditId: `audit-${crypto.randomUUID()}`,
    status: auditStatus,
    analysisCompleteness,
    repository: {
      id: resolvedRepositoryId,
      name: resolvedName,
      batchId: resolvedBatchId,
      auditedAt: serializableIndex.repository.indexedAt,
      durationMs: Date.now() - startedAt,
      status: auditStatus,
      analysisCompleteness,
      totalFiles: envelopes.length,
      succeededFiles: succeededFilesCount,
      failedFiles: failedFilesCount,
    },
    files: fileResults,
    summary: {
      totalFiles: envelopes.length,
      succeededFiles: succeededFilesCount,
      failedFiles: failedFilesCount,
      categoryCounts: serializableIndex.inventory.categoryCounts,
      languageCounts: serializableIndex.inventory.languageCounts,
      metrics: serializableIndex.inventory.metrics,
      totalSymbols: serializableIndex.symbols.totalSymbols,
      applicationSymbols: serializableIndex.symbols.applicationSymbolsCount ?? 0,
      nonCodeSymbols: serializableIndex.symbols.nonCodeSymbolsCount ?? 0,
      symbolBreakdown: serializableIndex.symbols.byCategory || null,
      dependencies: serializableIndex.dependencies.resolvedGraph.stats,
      callGraph: serializableIndex.callGraph.stats,
      controlFlow: serializableIndex.controlFlow.stats,
      dataFlow: serializableIndex.dataFlow.stats,
      taintAnalysis: serializableIndex.taintAnalysis.stats,
      staticAnalysis: serializableIndex.staticAnalysis.stats,
      architecture: serializableIndex.architecture.summary,
      ecosystem: serializableIndex.ecosystem || null,
      analysisCompleteness,
    },
    ecosystem: serializableIndex.ecosystem || null,
    findings: {
      security: serializableIndex.taintAnalysis.findings,
      suppressedSecurity: serializableIndex.taintAnalysis.suppressedFindings || [],
      sources: serializableIndex.taintAnalysis.sources || [],
      sinks: serializableIndex.taintAnalysis.sinks || [],
      static: serializableIndex.staticAnalysis.findings,
      byCategoryGroups: serializableIndex.staticAnalysis.byCategoryGroups,
      bySeverityGroups: serializableIndex.staticAnalysis.bySeverityGroups,
      byFileGroups: serializableIndex.staticAnalysis.byFileGroups,
      byLanguageGroups: serializableIndex.staticAnalysis.byLanguageGroups,
    },
    diagnostics: serializableIndex.diagnostics,
    fileErrors,
    repositoryIndex: serializableIndex,
  };
}

function normalizeStringArrayField(value, fieldName) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new AuditError(
      `changes.${fieldName} must be an array of strings when provided.`,
      "INVALID_CHANGE_SELECTION",
      400
    );
  }
  const normalized = [];
  for (const item of value) {
    if (typeof item !== "string" || item.trim().length === 0) {
      throw new AuditError(
        `Every entry in changes.${fieldName} must be a non-empty string.`,
        "INVALID_CHANGE_SELECTION",
        400
      );
    }
    normalized.push(item.trim());
  }
  return normalized;
}

/**
 * Computes repository-wide change impact analysis for uploaded files using
 * the existing `repositoryIndexer.buildRepositoryIndex().changeImpact.analyzeImpact()`.
 *
 * @param {object} params
 * @returns {Promise<object>} JSON-serializable Change Impact report
 */
async function runChangeImpactAnalysis({
  batchId = null,
  repositoryId = null,
  fileIds = null,
  repositoryName = null,
  changes = null,
  maxDepth = 10,
} = {}) {
  if (!changes || typeof changes !== "object" || Array.isArray(changes)) {
    throw new AuditError(
      "changes must be a JSON object with files, symbols, or modules arrays.",
      "INVALID_CHANGE_SELECTION",
      400
    );
  }

  const changedFilesInput = normalizeStringArrayField(changes.files, "files");
  const changedSymbols = normalizeStringArrayField(changes.symbols, "symbols");
  const changedModules = normalizeStringArrayField(changes.modules, "modules");

  if (changedFilesInput.length === 0 && changedSymbols.length === 0 && changedModules.length === 0) {
    throw new AuditError(
      "At least one non-empty entry in changes.files, changes.symbols, or changes.modules is required.",
      "INVALID_CHANGE_SELECTION",
      400
    );
  }

  const parsedDepth = maxDepth === undefined || maxDepth === null ? 10 : maxDepth;
  if (!Number.isInteger(parsedDepth) || parsedDepth < 1 || parsedDepth > 50) {
    throw new AuditError(
      "maxDepth must be an integer between 1 and 50.",
      "INVALID_CHANGE_SELECTION",
      400
    );
  }

  const startedAt = Date.now();
  const {
    resolvedRepositoryId,
    resolvedBatchId,
    resolvedName,
    envelopes,
    fileErrors,
    rawRepoIndex,
  } = await prepareUploadedRepositoryIndex({
    batchId,
    repositoryId,
    fileIds,
    repositoryName,
  });

  // Resolve fileId (savedAs) inputs to repository-relative paths when matched
  const fileIdToRelPath = new Map();
  for (const invFile of rawRepoIndex.inventory?.files || []) {
    if (invFile?.fileId && invFile?.identity?.relativePath) {
      fileIdToRelPath.set(invFile.fileId, invFile.identity.relativePath);
    }
  }
  const normalizedChangedFiles = changedFilesInput.map((item) => fileIdToRelPath.get(item) || item);

  const impactResult = rawRepoIndex.changeImpact.analyzeImpact(
    {
      files: normalizedChangedFiles,
      symbols: changedSymbols,
      modules: changedModules,
    },
    { maxDepth: parsedDepth }
  );

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    impactId: `impact-${crypto.randomUUID()}`,
    repository: {
      id: resolvedRepositoryId,
      name: resolvedName,
      batchId: resolvedBatchId,
      analyzedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      totalFiles: envelopes.length,
      succeededFiles: envelopes.length - fileErrors.length,
      failedFiles: fileErrors.length,
    },
    ...impactResult,
    fileErrors,
  };
}

module.exports = {
  AUDIT_SCHEMA_VERSION,
  AuditError,
  runRepositoryAudit,
  runChangeImpactAnalysis,
};
