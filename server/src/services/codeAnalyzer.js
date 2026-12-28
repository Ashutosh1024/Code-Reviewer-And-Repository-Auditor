/**
 * @file codeAnalyzer.js
 * Central Analysis Orchestrator for the Repository Intelligence Engine.
 * 
 * Orchestrates:
 * 1. Independent line metrics calculation (SLOC, blank, comments)
 * 2. Specialized extractors for configuration & documentation (JSON, YAML, TOML, XML, Markdown)
 * 3. Multi-language structural extraction via Tree-sitter CST for programming languages
 * 4. Assembly of the versioned Normalized Repository Representation Envelope (Schema 1.0.0)
 * 5. Full preservation of backward compatibility for existing frontend & API consumers
 */

const { calculateLineMetrics } = require("./lineMetrics");
const { hasExtractor, getExtractor } = require("../parsers/extractors/extractorRegistry");
const { processSourceCode } = require("../parsers/universalProcessor");
const {
  isManifestFile,
  isDedicatedManifestOnlyFile,
  extractManifestData,
} = require("../parsers/extractors/manifestExtractor");
const { extractInlineSuppressions } = require("../security/suppressionService");
const { createNormalizedEnvelope } = require("../parsers/normalizedEnvelope");

/**
 * Main analysis orchestrator receiving file metadata & content from fileReader.
 * 
 * @param {object} fileData - File object from fileReader.js
 * @param {object} [options] - Additional options (e.g. relativePath)
 * @returns {Promise<object>} Versioned Normalized Analysis Response Envelope
 */
async function analyzeCode(fileData, options = {}) {
  if (!fileData || typeof fileData !== "object") {
    throw new TypeError("fileData object is required for analyzeCode().");
  }

  const ext = fileData.extension ? String(fileData.extension).toLowerCase() : "";
  const content = typeof fileData.content === "string" ? fileData.content : "";
  const relativePath = options.relativePath || fileData.relativePath || null;
  const originalName = fileData.originalName || fileData.filename || "";
  const repositoryId = options.repositoryId || fileData.repositoryId || null;
  const batchId = options.batchId || fileData.batchId || null;

  // 1. Independent line metrics calculation
  const metrics = calculateLineMetrics(content, ext);

  let processResult;

  try {
    const targetName = relativePath || originalName || fileData.filename || "";
    const manifestCandidate = isManifestFile(targetName, ext);

    // 2. Route dedicated manifest and build-script files (requirements.txt, go.mod, build.gradle, build.gradle.kts, Package.swift, *.csproj)
    if (manifestCandidate && isDedicatedManifestOnlyFile(targetName, ext)) {
      const manifestData = extractManifestData({ content, filename: fileData.filename, relativePath: targetName });
      const manifestLabelMap = {
        go: "Go Module Manifest",
        gradle: "Gradle Build Script",
        swiftpm: "Swift Package Manifest",
        nuget: ".NET Project File",
        pypi: "Python Requirements",
        conan: "Conan Manifest",
      };
      const manifestDiags = Array.isArray(manifestData.diagnostics) ? manifestData.diagnostics : [];
      processResult = {
        processorId: "manifest-extractor",
        language: manifestLabelMap[manifestData.ecosystem] || (manifestData.ecosystem ? `${manifestData.ecosystem}-manifest` : "Manifest"),
        languageSupported: false,
        supportStatus: "manifest",
        processingFailed: false,
        parseSuccess: manifestData.status !== "error" && manifestDiags.every((d) => d.severity !== "error"),
        parseDiagnostics: manifestDiags,
        structure: {
          imports: [],
          functions: [],
          classes: [],
          exports: [],
        },
        symbols: [],
        extractedData: {
          format: "manifest",
          manifest: manifestData,
        },
      };
    } else if (hasExtractor(ext)) {
      // 3. Route configuration and documentation files to specialized extractors
      const extractorEntry = getExtractor(ext);
      processResult = await extractorEntry.extract({
        content,
        filename: fileData.filename,
        originalName,
        relativePath,
      });
      if (manifestCandidate) {
        const manifestData = extractManifestData({ content, filename: fileData.filename, relativePath: targetName });
        if (manifestData.isManifest) {
          processResult.extractedData = {
            ...(processResult.extractedData && typeof processResult.extractedData === "object" ? processResult.extractedData : {}),
            manifest: manifestData,
          };
        }
      }
    } else {
      // 4. Multi-language structural extraction via Tree-sitter for code
      processResult = await processSourceCode({
        content,
        extension: ext,
        filename: fileData.filename,
        originalName,
        relativePath,
      });
      if (manifestCandidate) {
        const manifestData = extractManifestData({ content, filename: fileData.filename, relativePath: targetName });
        if (manifestData.isManifest) {
          processResult.extractedData = {
            ...(processResult.extractedData && typeof processResult.extractedData === "object" ? processResult.extractedData : {}),
            manifest: manifestData,
          };
        }
      }
    }

    // 5. Extract inline audit-ignore directives safely without storing raw source content
    const inlineSuppressions = extractInlineSuppressions(content);
    if (inlineSuppressions.length > 0 && processResult && !processResult.processingFailed) {
      processResult.metadata = {
        ...(processResult.metadata && typeof processResult.metadata === "object" ? processResult.metadata : {}),
        inlineSuppressions,
      };
    }
  } catch (err) {
    processResult = {
      processorId: "error-boundary-fallback",
      language: "Plain Text",
      languageSupported: false,
      supportStatus: "partial",
      processingFailed: true,
      parseSuccess: false,
      parseDiagnostics: [
        {
          severity: "error",
          message: `Analyzer processing failed: ${err && err.message ? err.message : String(err)}`,
          line: 1,
          column: 0,
        },
      ],
      structure: {
        imports: [],
        functions: [],
        classes: [],
        exports: [],
      },
      symbols: [],
      extractedData: null,
    };
  }

  // 4. Assemble standard Normalized Repository Representation Envelope (Schema v1.0.0)
  return createNormalizedEnvelope({
    fileData: {
      ...fileData,
      originalName,
      relativePath,
      repositoryId,
      batchId,
    },
    processResult,
    metrics,
    relativePath,
  });
}

module.exports = {
  analyzeCode,
  calculateLineMetrics,
};
