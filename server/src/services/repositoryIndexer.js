/**
 * @file repositoryIndexer.js
 * Repository Intelligence Engine - Step 6: Foundation Indexer & Symbol Inventory
 * 
 * Aggregates normalized file-analysis envelopes into a cohesive, queryable
 * repository-level index while maintaining file identity, relative paths,
 * complete symbol inventory, and accurate source coordinate references.
 */

const { createSymbolId } = require("../parsers/baseParser");
const { resolveRepositoryDependencies } = require("./dependencyResolver");
const { buildRepositoryCallGraph } = require("./callGraphService");
const { buildRepositoryControlFlowGraphs } = require("./controlFlowService");
const { buildRepositoryDataFlow } = require("./dataFlowService");
const { buildRepositoryTaintAnalysis } = require("./taintAnalysisService");
const { buildRepositoryStaticAnalysis } = require("./staticAnalysisService");
const { buildRepositoryArchitecture } = require("./architectureService");
const { analyzeChangeImpact } = require("./changeImpactService");
const { detectRepositoryEcosystem } = require("../security/ecosystemService");
const { solveInterproceduralTaint } = require("../security/interproceduralTaintService");

const REPO_SCHEMA_VERSION = "1.0.0";

/**
 * Clones pre-extracted per-file analysis arrays with updated fileId/relativePath/symbolIds
 * so duplicate fileId renames propagate cleanly without mutating caller input objects.
 */
function remapEnvelopeFileIdentity(rawFile, originalFileId, finalFileId, finalRelativePath) {
  const needsFileIdUpdate = finalFileId !== originalFileId;
  const origRel = rawFile.identity ? rawFile.identity.relativePath : rawFile.relativePath;
  const needsRelUpdate = finalRelativePath !== origRel;

  if (!needsFileIdUpdate && !needsRelUpdate) {
    return rawFile;
  }

  const origPrefix = `${originalFileId || "file"}#`;
  const finalPrefix = `${finalFileId}#`;
  const safeOrigFile = (originalFileId || "file").replace(/[^\w.-]/g, "_");
  const safeFinalFile = (finalFileId || "file").replace(/[^\w.-]/g, "_");

  const remapSymbolId = (symId) => {
    if (typeof symId !== "string" || !needsFileIdUpdate) return symId;
    if (symId.startsWith(origPrefix)) {
      return `${finalPrefix}${symId.slice(origPrefix.length)}`;
    }
    return symId;
  };

  const remapFinding = (f) => {
    let nextId = f.id;
    if (typeof nextId === "string" && needsFileIdUpdate) {
      if (nextId.includes(safeOrigFile)) {
        nextId = nextId.replace(safeOrigFile, safeFinalFile);
      } else {
        nextId = `${nextId}__${safeFinalFile}`;
      }
    }
    return {
      ...f,
      id: nextId,
      fileId: finalFileId,
      relativePath: finalRelativePath,
    };
  };

  const remapAnalysisItems = (items) => {
    if (!Array.isArray(items)) return items;
    return items.map((item) => {
      const nextSymId = remapSymbolId(item.functionSymbolId);
      const nextSummary = item.taintSummary
        ? {
            ...item.taintSummary,
            fileId: finalFileId,
            relativePath: finalRelativePath,
            functionSymbolId: nextSymId,
          }
        : undefined;
      return {
        ...item,
        fileId: finalFileId,
        relativePath: finalRelativePath,
        functionSymbolId: nextSymId,
        ...(nextSummary ? { taintSummary: nextSummary } : {}),
        findings: Array.isArray(item.findings) ? item.findings.map(remapFinding) : item.findings,
      };
    });
  };

  return {
    ...rawFile,
    identity: rawFile.identity
      ? {
          ...rawFile.identity,
          fileId: finalFileId,
          filename: finalFileId,
          relativePath: finalRelativePath,
        }
      : {
          fileId: finalFileId,
          filename: finalFileId,
          relativePath: finalRelativePath,
        },
    controlFlowGraphs: remapAnalysisItems(rawFile.controlFlowGraphs),
    dataFlowGraphs: remapAnalysisItems(rawFile.dataFlowGraphs),
    taintAnalysis: remapAnalysisItems(rawFile.taintAnalysis),
    staticAnalysis: remapAnalysisItems(rawFile.staticAnalysis),
  };
}

/**
 * Builds a repository-level index from an array of normalized file envelopes.
 * 
 * @param {object} params
 * @param {string} [params.repositoryId] - Unique repository identifier
 * @param {string} [params.name] - Repository or project display name
 * @param {string} [params.rootPath] - Optional root path on disk
 * @param {Array<object>} params.files - Array of NormalizedEnvelope objects (or raw analysis objects)
 * @returns {object} Repository Index Structure
 */
function buildRepositoryIndex({
  repositoryId = "repo-default",
  name = "Unnamed Repository",
  rootPath = null,
  files = [],
  baselineFingerprints = null,
}) {
  const startTime = Date.now();
  const fileEntries = [];
  const fileMap = new Map(); // fileId -> fileEntry
  const pathToIdMap = new Map(); // relativePath -> fileId
  const diagnostics = [];
  
  // Aggregate Metrics & Category counts
  const categoryCounts = {
    code: 0,
    config: 0,
    document: 0,
    data: 0,
    unknown: 0,
  };

  const languageCounts = {};

  const makeEmptyMetricsBucket = () => ({
    files: 0,
    totalLines: 0,
    codeLines: 0,
    commentLines: 0,
    blankLines: 0,
    symbols: 0,
  });

  const metricsByCategory = {
    code: makeEmptyMetricsBucket(),
    config: makeEmptyMetricsBucket(),
    document: makeEmptyMetricsBucket(),
    data: makeEmptyMetricsBucket(),
    unknown: makeEmptyMetricsBucket(),
  };

  const totalMetrics = {
    totalFiles: 0,
    totalLines: 0,
    codeLines: 0,
    commentLines: 0,
    blankLines: 0,
    totalBytes: 0,
    applicationCode: {
      files: 0,
      totalLines: 0,
      codeLines: 0,
      commentLines: 0,
      blankLines: 0,
    },
    byCategory: metricsByCategory,
  };

  // Inventories
  const symbolInventory = [];
  const dependencyFoundation = [];

  // Track file processing issues
  let hasPartialFiles = false;
  let hasParseErrors = false;

  for (let idx = 0; idx < files.length; idx++) {
    const rawFile = files[idx];

    // Validate minimum file structure
    if (!rawFile || typeof rawFile !== "object") {
      diagnostics.push({
        severity: "error",
        code: "MALFORMED_FILE_ENTRY",
        message: `File entry at index ${idx} is not a valid object.`,
        fileIndex: idx,
      });
      continue;
    }

    // Resolve stable file identity
    const identity = rawFile.identity || {};
    const filename = identity.filename || rawFile.filename || `file-${idx}`;
    const originalName = identity.originalName || rawFile.originalName || filename;
    let relativePath = identity.relativePath || rawFile.relativePath || originalName;
    const extension = identity.extension || rawFile.extension || "";
    const size = Number(identity.size !== undefined ? identity.size : rawFile.size) || 0;
    const bytesRead = Number(identity.bytesRead !== undefined ? identity.bytesRead : rawFile.bytesRead) || 0;

    // Classification
    const classification = rawFile.classification || {};
    const language = classification.language || rawFile.language || "Plain Text";
    const fileCategory = classification.fileCategory || "unknown";
    const supportStatus = classification.supportStatus || rawFile.supportStatus || "unsupported";
    const processingStatus = classification.processingStatus || (rawFile.truncated ? "partial" : "completed");
    const processorId = classification.processorId || rawFile.processorId || "unsupported-fallback";

    // Detect duplicate identities or paths
    let fileId = filename;
    if (fileMap.has(fileId)) {
      diagnostics.push({
        severity: "warning",
        code: "DUPLICATE_FILE_ID",
        message: `Duplicate file identity detected for '${fileId}'. Renaming index key to maintain unique association.`,
        fileId,
        relativePath,
      });
      fileId = `${filename}__dup${idx}`;
    }

    if (pathToIdMap.has(relativePath)) {
      diagnostics.push({
        severity: "warning",
        code: "DUPLICATE_RELATIVE_PATH",
        message: `Multiple files claim relative path '${relativePath}'. Check repository structure.`,
        fileId,
        relativePath,
      });
    } else {
      pathToIdMap.set(relativePath, fileId);
    }

    // Line metrics
    const metrics = rawFile.metrics || {};
    const fileTotalLines = Number(metrics.totalLines) || 0;
    const fileCodeLines = Number(metrics.codeLines) || 0;
    const fileCommentLines = Number(metrics.commentLines) || 0;
    const fileBlankLines = Number(metrics.blankLines) || 0;

    totalMetrics.totalFiles++;
    totalMetrics.totalLines += fileTotalLines;
    totalMetrics.codeLines += fileCodeLines;
    totalMetrics.commentLines += fileCommentLines;
    totalMetrics.blankLines += fileBlankLines;
    totalMetrics.totalBytes += size;

    const bucketKey = metricsByCategory[fileCategory] ? fileCategory : "unknown";
    const bucket = metricsByCategory[bucketKey];
    bucket.files++;
    bucket.totalLines += fileTotalLines;
    bucket.codeLines += fileCodeLines;
    bucket.commentLines += fileCommentLines;
    bucket.blankLines += fileBlankLines;
    if (fileCategory === "code") {
      totalMetrics.applicationCode.files++;
      totalMetrics.applicationCode.totalLines += fileTotalLines;
      totalMetrics.applicationCode.codeLines += fileCodeLines;
      totalMetrics.applicationCode.commentLines += fileCommentLines;
      totalMetrics.applicationCode.blankLines += fileBlankLines;
    }

    // Counts
    categoryCounts[fileCategory] = (categoryCounts[fileCategory] || 0) + 1;
    languageCounts[language] = (languageCounts[language] || 0) + 1;

    if (rawFile.truncated || processingStatus === "partial") {
      hasPartialFiles = true;
    }

    const fileDiags = (rawFile.diagnostics && rawFile.diagnostics.items) || rawFile.parseDiagnostics || [];
    const hasErrors = fileDiags.some(d => d.severity === "error") || rawFile.parseSuccess === false;
    if (hasErrors) {
      hasParseErrors = true;
    }

    // --- 1. EXTRACT SYMBOLS INTO REPOSITORY SYMBOL INVENTORY ---
    const fileSymbolIds = [];

    // Collect symbols from code payload or top-level structure
    const codePayload = rawFile.code || (fileCategory === "code" ? rawFile.structure : null);
    if (codePayload) {
      // Classes / Structs / Interfaces / Traits
      if (Array.isArray(codePayload.classes)) {
        for (const cls of codePayload.classes) {
          const clsKind = cls.kind || "class";
          const symId = createSymbolId(fileId, clsKind, cls.name, cls.line);
          if (!fileSymbolIds.includes(symId)) {
            fileSymbolIds.push(symId);
            symbolInventory.push({
              id: symId,
              name: cls.name,
              kind: clsKind,
              fileId,
              relativePath,
              line: cls.line,
              isExported: !!cls.isExported,
              extends: cls.extends || null,
              location: cls.location || null,
            });
          }
        }
      }

      // Functions / Methods
      if (Array.isArray(codePayload.functions)) {
        for (const fn of codePayload.functions) {
          const kind = fn.kind || "function";
          const canonicalName = fn.qualifiedName || (fn.className ? `${fn.className}.${fn.name}` : fn.name);
          const symId = createSymbolId(fileId, kind, canonicalName, fn.line);
          if (!fileSymbolIds.includes(symId)) {
            fileSymbolIds.push(symId);
            symbolInventory.push({
              id: symId,
              name: fn.name,
              qualifiedName: canonicalName,
              kind,
              fileId,
              relativePath,
              line: fn.line,
              isAsync: !!fn.isAsync,
              isExported: !!fn.isExported,
              className: fn.className || null,
              location: fn.location || null,
            });
          }
        }
      }

      // Exports
      if (Array.isArray(codePayload.exports)) {
        for (const exp of codePayload.exports) {
          const symId = createSymbolId(fileId, "export", exp.name, exp.line);
          fileSymbolIds.push(symId);
          symbolInventory.push({
            id: symId,
            name: exp.name,
            kind: "export",
            fileId,
            relativePath,
            line: exp.line,
            isDefault: !!exp.isDefault,
            location: exp.location || null,
          });
        }
      }
    }

    // Additional generic symbols (e.g. interfaces, configs, document headings)
    if (Array.isArray(rawFile.symbols)) {
      for (const sym of rawFile.symbols) {
        // Skip already-added functions/classes to prevent duplicates
        const symKind = sym.kind || "symbol";
        const canonicalName = sym.qualifiedName || (sym.className ? `${sym.className}.${sym.name}` : sym.name);
        const symId = createSymbolId(fileId, symKind, canonicalName, sym.line);
        if (!fileSymbolIds.includes(symId)) {
          fileSymbolIds.push(symId);
          symbolInventory.push({
            id: symId,
            name: sym.name,
            qualifiedName: canonicalName,
            kind: symKind,
            fileId,
            relativePath,
            line: sym.line,
            location: sym.location || null,
            extra: sym.type || sym.level || null,
          });
        }
      }
    }

    bucket.symbols += fileSymbolIds.length;

    // --- 2. EXTRACT IMPORTS / DEPENDENCIES FOUNDATION ---
    const imports = (codePayload && codePayload.imports) || (rawFile.structure && rawFile.structure.imports) || [];
    if (Array.isArray(imports)) {
      for (const imp of imports) {
        dependencyFoundation.push({
          sourceFileId: fileId,
          sourceRelativePath: relativePath,
          sourceLanguage: language,
          targetModule: imp.source,
          isExternal: !!imp.isExternal,
          isLocalHint: !!imp.isLocalHint,
          importType: imp.importType || imp.type || "unknown",
          importedSymbols: Array.isArray(imp.importedSymbols) ? imp.importedSymbols : [],
          symbolBindings: Array.isArray(imp.symbolBindings) ? imp.symbolBindings : [],
          line: imp.line,
          location: imp.location || null,
        });
      }
    }

    // Create file entry in repository inventory
    const fileEntry = {
      fileId,
      identity: {
        filename,
        originalName,
        relativePath,
        extension,
        size,
        bytesRead,
      },
      classification: {
        language,
        fileCategory,
        supportStatus,
        processingStatus,
        processorId,
      },
      metrics: {
        totalLines: fileTotalLines,
        codeLines: fileCodeLines,
        commentLines: fileCommentLines,
        blankLines: fileBlankLines,
      },
      symbolCount: fileSymbolIds.length,
      symbolIds: fileSymbolIds,
      importCount: imports.length,
      diagnosticsCount: fileDiags.length,
      // Retain full analysis envelope reference (cloning if fileId/relativePath was remapped)
      envelope: remapEnvelopeFileIdentity(rawFile, filename, fileId, relativePath),
    };

    fileEntries.push(fileEntry);
    fileMap.set(fileId, fileEntry);
  }

  // Step 6.5: Early Language Ecosystem & Manifest Metadata Layer (feeds Steps 7–13)
  const ecosystem = detectRepositoryEcosystem({ files: fileEntries });

  // Step 7: Cross-File Dependency & Symbol Resolution
  const { resolvedGraph, resolutionDiagnostics } = resolveRepositoryDependencies({
    files: fileEntries,
    symbolInventory,
    dependencyDeclarations: dependencyFoundation,
    ecosystem,
  });

  // Step 8: Function Call Graph & Call Relationships
  const callGraph = buildRepositoryCallGraph({
    files: fileEntries,
    symbolInventory,
    resolvedGraph,
    ecosystem,
  });

  // Step 9: Control Flow Graph (CFG) Foundation
  const controlFlow = buildRepositoryControlFlowGraphs({
    files: fileEntries,
    symbolInventory,
  });

  // Step 10: Data Flow Analysis Foundation
  const dataFlow = buildRepositoryDataFlow({
    files: fileEntries,
  });

  // Step 11: Taint Analysis + Milestone 3 Inter-Procedural Solver + Milestone 6 Suppressions/Baselines
  const interproceduralResult = solveInterproceduralTaint({
    files: fileEntries,
    callGraph,
    ecosystem,
  });

  const taintAnalysis = buildRepositoryTaintAnalysis({
    files: fileEntries,
    interproceduralResult,
    baselineFingerprints,
    resolvedGraph,
    callGraph,
    ecosystem,
  });

  // Step 12: Static Analysis Foundation (synchronized with resolved/suppressed/interprocedural taint)
  const staticAnalysis = buildRepositoryStaticAnalysis({
    files: fileEntries,
    taintAnalysisReport: taintAnalysis,
    ecosystem,
  });

  // Step 13: Repository Architecture Analysis
  const architecture = buildRepositoryArchitecture({
    files: fileEntries,
    resolvedGraph,
    callGraph,
    ecosystem,
  });

  // Step 14: Change Impact Analysis
  const changeImpact = {
    schemaVersion: "1.0.0",
    analyzeImpact: (changes, options = {}) =>
      analyzeChangeImpact({
        changes,
        repositoryIndex: {
          inventory: { totalFiles: fileEntries.length, codeFiles: categoryCounts.code || 0 },
          dependencies: { resolvedGraph },
          callGraph,
          architecture,
          symbols: { items: symbolInventory },
        },
        ...options,
      }),
  };

  // Merge resolution diagnostics
  diagnostics.push(
    ...resolutionDiagnostics,
    ...(callGraph.diagnostics || []),
    ...(controlFlow.diagnostics || []),
    ...(dataFlow.diagnostics || []),
    ...(taintAnalysis.diagnostics || []),
    ...(staticAnalysis.diagnostics || []),
    ...(architecture.diagnostics || [])
  );

  // Repository-level processing status
  let overallStatus = "completed";
  if (files.length === 0) {
    overallStatus = "empty";
  } else if (hasPartialFiles) {
    overallStatus = "partial";
  } else if (hasParseErrors || resolutionDiagnostics.some(d => d.severity === "error")) {
    overallStatus = "completed_with_diagnostics";
  }

  // Analysis completeness & clear explanation (Phase 3.D)
  const codeFilesCount = categoryCounts.code || 0;
  const analyzedFnsCount = (taintAnalysis && taintAnalysis.stats && taintAnalysis.stats.totalFunctionsAnalyzed) || 0;
  const sourcesCount = (taintAnalysis && taintAnalysis.stats && taintAnalysis.stats.totalSourcesIdentified) || 0;
  const sinksCount = (taintAnalysis && taintAnalysis.stats && taintAnalysis.stats.totalSinksIdentified) || 0;
  const taintFindingsCount = (taintAnalysis && taintAnalysis.stats && taintAnalysis.stats.totalFindings) || 0;
  const staticAnalyzedFnsCount = (staticAnalysis && staticAnalysis.stats && staticAnalysis.stats.totalFunctionsAnalyzed) || 0;
  const staticFindingsCount = (staticAnalysis && staticAnalysis.stats && staticAnalysis.stats.totalFindings) || 0;
  const archModulesCount = (architecture && architecture.summary && architecture.summary.totalModules) || 0;
  const archEntryPointsCount = (architecture && architecture.summary && architecture.summary.totalEntryPoints) || 0;
  const archLayersCount = (architecture && Array.isArray(architecture.layers) && architecture.layers.length) || 0;
  const unresolvedModsCount = (resolvedGraph && resolvedGraph.stats && resolvedGraph.stats.unresolvedModulesCount) || 0;
  const unresolvedCallsCount = (callGraph && callGraph.stats && callGraph.stats.unresolvedCalls) || 0;
  const interMaxDepth = Boolean(taintAnalysis && taintAnalysis.interprocedural && taintAnalysis.interprocedural.maxDepthReached);

  const securityAnalysisPerformed = codeFilesCount > 0;
  const staticAnalysisPerformed = codeFilesCount > 0;
  const architectureAnalysisPerformed = codeFilesCount > 0;

  const limitations = [];
  if (codeFilesCount === 0) {
    limitations.push("Security taint and static bug/quality analyses were not performed because this batch contained no application source-code files (manifests, configuration, or documentation only).");
    limitations.push("Application architecture could not be meaningfully inferred because no application source-code files were analyzed.");
  } else if (analyzedFnsCount === 0) {
    limitations.push("Application source files were indexed, but no executable functions or top-level taint flows entered taint analysis.");
  } else if (sourcesCount === 0 && sinksCount === 0) {
    limitations.push("No recognized untrusted input sources or sensitive sinks matched in the analyzed source files; 0 security findings does not rule out unsupported custom APIs.");
  } else if (sourcesCount === 0 && taintFindingsCount === 0) {
    limitations.push(`Identified ${sinksCount} sensitive sink(s), but 0 recognized untrusted input sources in analyzed files.`);
  }
  if (unresolvedModsCount > 0) {
    limitations.push(`${unresolvedModsCount} internal module import(s) could not be resolved across the uploaded repository files.`);
  }
  if (unresolvedCallsCount > 0) {
    limitations.push(`${unresolvedCallsCount} function or method call(s) could not be resolved to concrete definitions, limiting cross-function flow tracing.`);
  }
  if (interMaxDepth) {
    limitations.push("Inter-procedural taint propagation reached the configured call-depth limit on deep or recursive call chains.");
  }
  if (ecosystem && !ecosystem.vulnerabilityDatabaseAvailable) {
    limitations.push("Package CVE advisory database lookup is offline/not configured; dependency versions are extracted without vulnerability matching.");
  }

  const hasStructuralLimitation =
    codeFilesCount === 0 ||
    (codeFilesCount > 0 && analyzedFnsCount === 0) ||
    (codeFilesCount > 0 && sourcesCount === 0 && sinksCount === 0) ||
    unresolvedModsCount > 0 ||
    unresolvedCallsCount > 0 ||
    interMaxDepth;

  let completenessStatus = "completed";
  if (files.length === 0) {
    completenessStatus = "failed";
  } else if (hasPartialFiles || hasParseErrors) {
    completenessStatus = "partial";
  } else if (hasStructuralLimitation) {
    completenessStatus = "completed_with_limitations";
  }

  let securitySummaryReason = "";
  if (codeFilesCount === 0) {
    securitySummaryReason = "Security taint analysis was not performed because this batch contained no application source-code files.";
  } else if (taintFindingsCount > 0) {
    securitySummaryReason = `Analyzed ${analyzedFnsCount} callable unit(s) across ${codeFilesCount} code file(s), identifying ${sourcesCount} source(s), ${sinksCount} sink(s), and ${taintFindingsCount} security finding(s).`;
  } else if (analyzedFnsCount === 0) {
    securitySummaryReason = "Code files were parsed, but no functions or security-relevant top-level operations entered taint analysis.";
  } else if (sourcesCount === 0 && sinksCount === 0) {
    securitySummaryReason = "Analyzed code files contained 0 matched input sources and 0 matched sensitive sinks.";
  } else if (sourcesCount === 0) {
    securitySummaryReason = `Identified ${sinksCount} sensitive sink(s) across ${analyzedFnsCount} callable unit(s), with 0 matched untrusted sources.`;
  } else if (sinksCount === 0) {
    securitySummaryReason = `Identified ${sourcesCount} untrusted source(s) across ${analyzedFnsCount} callable unit(s), with 0 matched sensitive sinks.`;
  } else {
    securitySummaryReason = `Analyzed ${analyzedFnsCount} callable unit(s), ${sourcesCount} source(s), and ${sinksCount} sink(s); no unsanitized source-to-sink paths were detected.`;
  }

  let staticSummaryReason = "";
  if (codeFilesCount === 0) {
    staticSummaryReason = "Bug and code quality static analysis was not performed because this batch contained no application source-code files.";
  } else if (staticAnalyzedFnsCount === 0 && staticFindingsCount === 0) {
    staticSummaryReason = "Application source files were present, but no callable units entered bug and code quality analysis.";
  } else if (staticFindingsCount > 0) {
    staticSummaryReason = `Analyzed ${staticAnalyzedFnsCount} callable unit(s) across ${codeFilesCount} code file(s), identifying ${staticFindingsCount} bug/quality finding(s).`;
  } else {
    staticSummaryReason = `Analyzed ${staticAnalyzedFnsCount} callable unit(s) across ${codeFilesCount} code file(s); no bug or code quality findings detected.`;
  }

  const architectureSummaryReason =
    codeFilesCount === 0
      ? "Application architecture could not be meaningfully inferred because no application source-code files were analyzed."
      : `Discovered ${archModulesCount} module(s), ${archEntryPointsCount} entry point(s), and ${archLayersCount} architectural layer(s) across ${codeFilesCount} code file(s).`;

  const analysisCompleteness = {
    status: completenessStatus,
    securityAnalysisPerformed,
    staticAnalysisPerformed,
    architectureAnalysisPerformed,
    securitySummaryReason,
    staticSummaryReason,
    architectureSummaryReason,
    codeFilesCount,
    analyzedFunctionsCount: analyzedFnsCount,
    sourcesCount,
    sinksCount,
    unresolvedModulesCount: unresolvedModsCount,
    unresolvedCallsCount,
    limitations,
  };

  return {
    schemaVersion: REPO_SCHEMA_VERSION,
    repository: {
      id: repositoryId,
      name,
      rootPath,
      indexedAt: new Date().toISOString(),
      durationMs: Date.now() - startTime,
      status: overallStatus,
      analysisCompleteness,
    },
    analysisCompleteness,
    inventory: {
      totalFiles: fileEntries.length,
      categoryCounts,
      languageCounts,
      metrics: totalMetrics,
      files: fileEntries,
    },
    symbols: {
      totalSymbols: symbolInventory.length,
      applicationSymbolsCount: metricsByCategory.code.symbols,
      nonCodeSymbolsCount: symbolInventory.length - metricsByCategory.code.symbols,
      byCategory: {
        code: metricsByCategory.code.symbols,
        config: metricsByCategory.config.symbols,
        document: metricsByCategory.document.symbols,
        data: metricsByCategory.data.symbols,
        unknown: metricsByCategory.unknown.symbols,
      },
      items: symbolInventory,
    },
    dependencies: {
      totalDeclarations: dependencyFoundation.length,
      items: dependencyFoundation,
      resolvedGraph,
    },
    ecosystem,
    callGraph,
    controlFlow,
    dataFlow,
    taintAnalysis,
    staticAnalysis,
    architecture,
    changeImpact,
    diagnostics: {
      totalDiagnostics: diagnostics.length,
      items: diagnostics,
    },
  };
}

module.exports = {
  REPO_SCHEMA_VERSION,
  createSymbolId,
  buildRepositoryIndex,
  analyzeChangeImpact,
};
