/**
 * @file normalizedEnvelope.js
 * Normalized Repository Representation Engine - Schema Version 1.0.0
 * 
 * Defines standard envelope creation, categorizer, validator, and coordinate normalizers.
 */

const path = require("path");
const CURRENT_SCHEMA_VERSION = "1.0.0";

/**
 * Categorizes a file by extension and detected language.
 * @param {string} ext 
 * @param {string} language 
 * @returns {"code" | "config" | "document" | "data" | "unknown"}
 */
function determineFileCategory(ext, language = "", processResult = null) {
  if (
    processResult &&
    (processResult.supportStatus === "manifest" || processResult.processorId === "manifest-extractor")
  ) {
    return "config";
  }
  const normalizedExt = (ext || "").toLowerCase();
  
  // Configuration & Package/Build Manifests
  if ([".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".config", ".mod", ".gradle", ".csproj"].includes(normalizedExt)) {
    return "config";
  }

  // Documentation
  if ([".md", ".markdown", ".mdown", ".mkdn", ".txt", ".rst", ".adoc", ".pdf"].includes(normalizedExt)) {
    return "document";
  }

  // Markup & Data
  if ([".xml", ".svg", ".html", ".htm"].includes(normalizedExt)) {
    return "data";
  }

  // Code
  if ([
    ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx",
    ".py", ".pyw",
    ".java", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp",
    ".cs", ".go", ".rs", ".php", ".kt", ".kts", ".swift",
    ".sh", ".bash", ".css", ".sql"
  ].includes(normalizedExt)) {
    return "code";
  }

  return "unknown";
}

/**
 * Normalizes a source coordinate object to standardized format.
 * 
 * Coordinate Semantics (Standardized):
 * - startLine: 1-based line number (first line = 1, inclusive)
 * - startColumn: 0-based character offset within startLine (inclusive)
 * - endLine: 1-based line number (inclusive)
 * - endColumn: 0-based character offset within endLine (exclusive boundary)
 * - byteOffsetStart: 0-based byte index into the source file (inclusive)
 * - byteOffsetEnd: 0-based byte index into the source file (exclusive boundary)
 * 
 * @param {object} loc 
 * @returns {object | null}
 */
function normalizeSourceLocation(loc) {
  if (!loc || typeof loc !== "object") return null;
  return {
    startLine: Number.isInteger(loc.startLine) ? loc.startLine : 1,
    startColumn: Number.isInteger(loc.startColumn) ? loc.startColumn : 0,
    endLine: Number.isInteger(loc.endLine) ? loc.endLine : (loc.startLine || 1),
    endColumn: Number.isInteger(loc.endColumn) ? loc.endColumn : 0,
    byteOffsetStart: Number.isInteger(loc.byteOffsetStart) ? loc.byteOffsetStart : null,
    byteOffsetEnd: Number.isInteger(loc.byteOffsetEnd) ? loc.byteOffsetEnd : null,
  };
}

/**
 * Normalizes diagnostics into standard severity, message, line, column, and location.
 * @param {Array<object>} rawDiagnostics 
 * @returns {Array<object>}
 */
function normalizeDiagnostics(rawDiagnostics = []) {
  if (!Array.isArray(rawDiagnostics)) return [];
  return rawDiagnostics.map((d) => {
    const line = d.line || (d.location ? d.location.startLine : 1);
    const column = d.column !== undefined ? d.column : (d.location ? d.location.startColumn : 0);
    return {
      severity: d.severity || "error",
      message: String(d.message || "Unknown syntax or parse diagnostic"),
      line,
      column,
      location: d.location ? normalizeSourceLocation(d.location) : {
        startLine: line,
        startColumn: column,
        endLine: line,
        endColumn: column,
        byteOffsetStart: null,
        byteOffsetEnd: null,
      },
    };
  });
}

/**
 * Creates the standardized, versioned normalized file analysis envelope.
 * 
 * @param {object} params
 * @returns {object} Normalized Repository Representation Envelope
 */
function createNormalizedEnvelope({
  fileData = {},
  processResult = {},
  metrics = {},
  relativePath = null,
}) {
  const ext = (fileData.extension || (fileData.filename ? path.extname(fileData.filename) : "") || "").toLowerCase();
  const category = determineFileCategory(ext, processResult.language, processResult);

  // Determine standard supportStatus: "full" | "partial" | "manifest" | "unsupported"
  let supportStatus = processResult.supportStatus || (processResult.languageSupported ? "full" : "unsupported");
  if (!processResult.languageSupported && supportStatus !== "manifest") {
    supportStatus = "unsupported";
  }

  // Determine standard processingStatus: "completed" | "partial" | "failed"
  let processingStatus = "completed";
  if (processResult.processingFailed) {
    processingStatus = "failed";
  } else if (fileData.truncated || processResult.secondaryPassFailed) {
    processingStatus = "partial";
  } else if (processResult.parseSuccess === false && processResult.parseDiagnostics && processResult.parseDiagnostics.length > 0) {
    // If parse had syntax errors, check if root structure was completely unparseable
    processingStatus = supportStatus === "unsupported" ? "completed" : "partial";
  }

  const diagnostics = normalizeDiagnostics(processResult.parseDiagnostics || []);
  const resolvedRelativePath = relativePath || fileData.relativePath || null;
  const resolvedRepositoryId = fileData.repositoryId || null;
  const resolvedBatchId = fileData.batchId || null;

  // Standard envelope structure
  return {
    schemaVersion: CURRENT_SCHEMA_VERSION,
    identity: {
      filename: fileData.filename || "",
      originalName: fileData.originalName || fileData.filename || "",
      relativePath: resolvedRelativePath,
      repositoryId: resolvedRepositoryId,
      batchId: resolvedBatchId,
      extension: ext,
      size: fileData.size || 0,
      bytesRead: fileData.bytesRead || 0,
    },
    classification: {
      language: processResult.language || "Plain Text",
      languageSupported: !!processResult.languageSupported,
      fileCategory: category,
      supportStatus,
      processingStatus,
      processorId: processResult.processorId || "unsupported-fallback",
    },
    safety: {
      truncated: !!fileData.truncated,
      partial: !!fileData.truncated || processingStatus === "partial" || processingStatus === "failed",
      analyzedBytes: fileData.bytesRead || 0,
    },
    diagnostics: {
      parseSuccess: processResult.parseSuccess !== false,
      diagnosticsCount: diagnostics.length,
      items: diagnostics,
    },
    metrics: {
      totalLines: metrics.totalLines || 0,
      blankLines: metrics.blankLines || 0,
      commentLines: metrics.commentLines || 0,
      codeLines: metrics.codeLines || 0,
    },
    // Category-specific payloads
    code: category === "code" ? {
      imports: (processResult.structure && processResult.structure.imports) || [],
      functions: (processResult.structure && processResult.structure.functions) || [],
      classes: (processResult.structure && processResult.structure.classes) || [],
      exports: (processResult.structure && processResult.structure.exports) || [],
      symbols: processResult.symbols || [],
      calls: processResult.calls || [],
      controlFlowGraphs: processResult.controlFlowGraphs || [],
      dataFlowGraphs: processResult.dataFlowGraphs || [],
      taintAnalysis: processResult.taintAnalysis || [],
      staticAnalysis: processResult.staticAnalysis || [],
      metadata: processResult.metadata || null,
    } : null,
    configuration: category === "config" ? {
      format: (processResult.extractedData && processResult.extractedData.format) || "config",
      symbols: processResult.symbols || [],
      data: processResult.extractedData || null,
    } : null,
    documentation: category === "document" ? {
      format: (processResult.extractedData && processResult.extractedData.format) || "markdown",
      symbols: processResult.symbols || [],
      headings: (processResult.extractedData && processResult.extractedData.headings) || [],
      sections: (processResult.extractedData && processResult.extractedData.sections) || [],
      codeBlocks: (processResult.extractedData && processResult.extractedData.codeBlocks) || [],
      links: (processResult.extractedData && processResult.extractedData.links) || [],
    } : null,
    data: category === "data" ? {
      format: (processResult.extractedData && processResult.extractedData.format) || "markup_data",
      symbols: processResult.symbols || [],
      root: (processResult.extractedData && processResult.extractedData.root) || null,
      elementsCount: (processResult.extractedData && processResult.extractedData.elementsCount) || 0,
      extractedData: processResult.extractedData || null,
    } : null,
    
    // BACKWARD COMPATIBILITY FIELDS FOR EXISTING FRONTEND & TESTS:
    filename: fileData.filename || "",
    extension: ext,
    size: fileData.size || 0,
    bytesRead: fileData.bytesRead || 0,
    truncated: !!fileData.truncated,
    partial: !!fileData.truncated || processingStatus === "partial" || processingStatus === "failed",
    language: processResult.language || "Plain Text",
    languageSupported: !!processResult.languageSupported,
    supportStatus,
    processorId: processResult.processorId || "unsupported-fallback",
    parseSuccess: processResult.parseSuccess !== false,
    parseDiagnostics: diagnostics,
    structure: processResult.structure || {
      imports: [],
      functions: [],
      classes: [],
      exports: [],
    },
    symbols: processResult.symbols || [],
    calls: processResult.calls || [],
    controlFlowGraphs: processResult.controlFlowGraphs || [],
    dataFlowGraphs: processResult.dataFlowGraphs || [],
    taintAnalysis: processResult.taintAnalysis || [],
    staticAnalysis: processResult.staticAnalysis || [],
    extractedData: processResult.extractedData || null,
  };
}

/**
 * Validates that an envelope adheres to the Normalized Schema contract.
 * @param {object} envelope 
 * @returns {{valid: boolean, errors: string[]}}
 */
function validateNormalizedEnvelope(envelope) {
  const errors = [];
  if (!envelope || typeof envelope !== "object") {
    return { valid: false, errors: ["Envelope must be a non-null object."] };
  }

  if (envelope.schemaVersion !== CURRENT_SCHEMA_VERSION) {
    errors.push(`Invalid or missing schemaVersion: expected '${CURRENT_SCHEMA_VERSION}', got '${envelope.schemaVersion}'`);
  }

  // Identity checks
  if (!envelope.identity || typeof envelope.identity !== "object") {
    errors.push("Missing envelope.identity section.");
  } else {
    if (typeof envelope.identity.filename !== "string") errors.push("identity.filename must be string");
    if (typeof envelope.identity.extension !== "string") errors.push("identity.extension must be string");
  }

  // Classification checks
  if (!envelope.classification || typeof envelope.classification !== "object") {
    errors.push("Missing envelope.classification section.");
  } else {
    if (!["full", "partial", "manifest", "unsupported"].includes(envelope.classification.supportStatus)) {
      errors.push(`Invalid classification.supportStatus: '${envelope.classification.supportStatus}'`);
    }
    if (!["completed", "partial", "failed"].includes(envelope.classification.processingStatus)) {
      errors.push(`Invalid classification.processingStatus: '${envelope.classification.processingStatus}'`);
    }
    if (!["code", "config", "document", "data", "unknown"].includes(envelope.classification.fileCategory)) {
      errors.push(`Invalid classification.fileCategory: '${envelope.classification.fileCategory}'`);
    }
  }

  // Metrics checks
  if (!envelope.metrics || typeof envelope.metrics !== "object") {
    errors.push("Missing envelope.metrics section.");
  } else {
    for (const m of ["totalLines", "blankLines", "commentLines", "codeLines"]) {
      if (!Number.isInteger(envelope.metrics[m]) || envelope.metrics[m] < 0) {
        errors.push(`metrics.${m} must be a non-negative integer.`);
      }
    }
  }

  // Diagnostics checks
  if (!envelope.diagnostics || !Array.isArray(envelope.diagnostics.items)) {
    errors.push("envelope.diagnostics.items must be an array.");
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

module.exports = {
  CURRENT_SCHEMA_VERSION,
  determineFileCategory,
  normalizeSourceLocation,
  normalizeDiagnostics,
  createNormalizedEnvelope,
  validateNormalizedEnvelope,
};
