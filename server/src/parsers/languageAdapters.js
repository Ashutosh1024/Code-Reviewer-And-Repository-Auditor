/**
 * @file languageAdapters.js
 * Multi-language structural extraction adapters for Tree-sitter CST.
 * 
 * Supports:
 * - JavaScript (.js, .jsx, .mjs, .cjs)
 * - TypeScript (.ts, .tsx)
 * - Python (.py, .pyw)
 * - Java (.java)
 * - C (.c, .h)
 * - C++ (.cpp, .cc, .cxx, .hpp)
 * - C# (.cs)
 * - Go (.go)
 * - Rust (.rs)
 * - PHP (.php)
 * - Kotlin (.kt, .kts)
 * - Swift (.swift)
 */

function stripQuotes(raw) {
  if (!raw) return "";
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")) ||
      (trimmed.startsWith("<") && trimmed.endsWith(">"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isExternalModule(source) {
  if (!source) return false;
  return !source.startsWith(".") && !source.startsWith("/");
}

/**
 * Registry of language extraction adapters.
 */
const LANGUAGE_ADAPTERS = {
  javascript: {
    languageName: "JavaScript",
    grammarId: "javascript",
    supportStatus: "full",
    extensions: [".js", ".jsx", ".mjs", ".cjs"]
  },
  typescript: {
    languageName: "TypeScript",
    grammarId: "typescript",
    supportStatus: "full",
    extensions: [".ts"]
  },
  tsx: {
    languageName: "TypeScript (TSX)",
    grammarId: "tsx",
    supportStatus: "full",
    extensions: [".tsx"]
  },
  python: {
    languageName: "Python",
    grammarId: "python",
    supportStatus: "full",
    extensions: [".py", ".pyw"]
  },
  java: {
    languageName: "Java",
    grammarId: "java",
    supportStatus: "full",
    extensions: [".java"]
  },
  c: {
    languageName: "C",
    grammarId: "c",
    supportStatus: "full",
    extensions: [".c", ".h"]
  },
  cpp: {
    languageName: "C++",
    grammarId: "cpp",
    supportStatus: "full",
    extensions: [".cpp", ".cc", ".cxx", ".hpp"]
  },
  c_sharp: {
    languageName: "C#",
    grammarId: "c_sharp",
    supportStatus: "full",
    extensions: [".cs"]
  },
  go: {
    languageName: "Go",
    grammarId: "go",
    supportStatus: "full",
    extensions: [".go"]
  },
  rust: {
    languageName: "Rust",
    grammarId: "rust",
    supportStatus: "full",
    extensions: [".rs"]
  },
  php: {
    languageName: "PHP",
    grammarId: "php",
    supportStatus: "full",
    extensions: [".php"]
  },
  kotlin: {
    languageName: "Kotlin",
    grammarId: "kotlin",
    supportStatus: "full",
    extensions: [".kt", ".kts"]
  },
  swift: {
    languageName: "Swift",
    grammarId: "swift",
    supportStatus: "full",
    extensions: [".swift"]
  }
};

/**
 * Maps extension to language adapter.
 * @param {string} ext 
 * @returns {object | null}
 */
function getAdapterForExtension(ext) {
  if (!ext) return null;
  const normalized = ext.trim().toLowerCase();
  const withDot = normalized.startsWith(".") ? normalized : `.${normalized}`;

  for (const adapter of Object.values(LANGUAGE_ADAPTERS)) {
    if (adapter.extensions.includes(withDot)) {
      return adapter;
    }
  }
  return null;
}

module.exports = {
  LANGUAGE_ADAPTERS,
  getAdapterForExtension,
  stripQuotes,
  isExternalModule
};
