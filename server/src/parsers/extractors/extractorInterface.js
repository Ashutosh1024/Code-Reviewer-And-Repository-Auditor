/**
 * @file extractorInterface.js
 * Contract and helper types for Configuration & Documentation extractors.
 * 
 * All specialized extractors (JSON, YAML, TOML, XML, Markdown, etc.) implement
 * the canExtract / extract interface so they can be registered uniformly in
 * the ExtractorRegistry without modifying the central analyzer.
 */

/**
 * Interface definition for configuration and document extractors.
 * 
 * @typedef {object} ExtractorResult
 * @property {string} language - Canonical language or format display name (e.g. 'JSON', 'Markdown')
 * @property {boolean} languageSupported - True if recognized format
 * @property {"full" | "partial" | "unsupported"} supportStatus - Honest support status
 * @property {string} processorId - Unique processor ID (e.g. 'json-cst-extractor')
 * @property {boolean} parseSuccess - Whether document parsed without fatal errors
 * @property {Array<{message: string, severity: string, line: number, column?: number}>} parseDiagnostics
 * @property {object} structure - Code structure compatibility wrapper (usually empty for configs/docs)
 * @property {Array<object>} symbols - Document outline symbols (headings, root tables, sections)
 * @property {object} extractedData - Rich, format-specific structural representation
 */

/**
 * Creates a normalized empty extractedData structure.
 * @param {string} format 
 * @returns {object}
 */
function createEmptyExtractorResult(format) {
  return {
    language: format || "Plain Text",
    languageSupported: false,
    supportStatus: "unsupported",
    processorId: "unsupported-fallback",
    parseSuccess: true,
    parseDiagnostics: [],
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

module.exports = {
  createEmptyExtractorResult,
};
