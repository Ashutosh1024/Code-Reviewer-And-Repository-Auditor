/**
 * @file grammarRegistry.js
 * Maps file extensions to Tree-sitter language grammar IDs.
 */

const EXTENSION_TO_GRAMMAR = {
  // JavaScript family
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",

  // TypeScript family
  ".ts": "typescript",
  ".tsx": "tsx",

  // Python
  ".py": "python",
  ".pyw": "python",

  // Systems & Compiled Languages
  ".java": "java",
  ".go": "go",
  ".rs": "rust",
  ".c": "c",
  ".h": "c",
  ".cpp": "cpp",
  ".cc": "cpp",
  ".cxx": "cpp",
  ".hpp": "cpp",
  ".cs": "c_sharp",

  // Scripting & Web
  ".rb": "ruby",
  ".php": "php",
  ".html": "html",
  ".htm": "html",
  ".css": "css",
  ".sh": "bash",
  ".bash": "bash",

  // Config & Data
  ".json": "json",
  ".yaml": "yaml",
  ".yml": "yaml",
  ".toml": "toml"
};

/**
 * Returns canonical Tree-sitter grammar ID for a given extension, or null if unsupported.
 * @param {string} ext 
 * @returns {string | null}
 */
function getGrammarIdForExtension(ext) {
  if (!ext) return null;
  const normalized = ext.trim().toLowerCase();
  const withDot = normalized.startsWith(".") ? normalized : `.${normalized}`;
  return EXTENSION_TO_GRAMMAR[withDot] || null;
}

module.exports = {
  EXTENSION_TO_GRAMMAR,
  getGrammarIdForExtension
};
