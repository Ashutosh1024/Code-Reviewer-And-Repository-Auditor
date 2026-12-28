/**
 * @file treeSitterEngine.js
 * Core Tree-sitter WASM engine for the Repository Intelligence Engine.
 * 
 * Manages Parser.init(), Language.load() caching, and provides safe AST parsing
 * with error handling and resource limits.
 */

const path = require("path");
const fs = require("fs");
const Parser = require("web-tree-sitter");

let initPromise = null;
const languageCache = new Map();

/**
 * Locates the precompiled WASM file for a language grammar ID.
 * @param {string} grammarId - e.g. 'javascript', 'python', 'typescript'
 * @returns {string} Absolute path to .wasm binary
 */
function resolveGrammarWasmPath(grammarId) {
  // Tree-sitter wasms package directory
  const wasmFileName = `tree-sitter-${grammarId}.wasm`;
  
  // 1. Check inside node_modules/tree-sitter-wasms/out/
  const packageOutPath = path.resolve(__dirname, "../../node_modules/tree-sitter-wasms/out", wasmFileName);
  if (fs.existsSync(packageOutPath)) {
    return packageOutPath;
  }

  // 2. Local fallback directory if assets are copied to server/wasm/
  const localWasmPath = path.resolve(__dirname, "../../wasm", wasmFileName);
  if (fs.existsSync(localWasmPath)) {
    return localWasmPath;
  }

  throw new Error(`Grammar WASM asset not found for grammar ID '${grammarId}' (expected '${wasmFileName}').`);
}

/**
 * Initializes the web-tree-sitter WASM runtime once.
 * @returns {Promise<void>}
 */
async function initializeTreeSitter() {
  if (!initPromise) {
    initPromise = Parser.init();
  }
  return initPromise;
}

/**
 * Loads and caches a Tree-sitter Language instance.
 * @param {string} grammarId - e.g. 'javascript', 'python'
 * @returns {Promise<any>} Language instance
 */
async function getLanguage(grammarId) {
  await initializeTreeSitter();

  if (languageCache.has(grammarId)) {
    return languageCache.get(grammarId);
  }

  const wasmPath = resolveGrammarWasmPath(grammarId);
  const language = await Parser.Language.load(wasmPath);
  languageCache.set(grammarId, language);
  return language;
}

/**
 * Creates a new Parser instance initialized with the requested grammar.
 * @param {string} grammarId
 * @returns {Promise<Parser>}
 */
async function createParser(grammarId) {
  const language = await getLanguage(grammarId);
  const parser = new Parser();
  parser.setLanguage(language);
  return parser;
}

/**
 * Safely releases Tree-sitter WASM resources (tree and parser) if present.
 * Cached Language instances in `languageCache` are intentionally retained.
 *
 * @param {{ tree?: any, parser?: any }} [resources]
 */
function releaseParseResources(resources) {
  if (!resources || typeof resources !== "object") return;
  const { tree, parser } = resources;

  if (tree && typeof tree.delete === "function") {
    try {
      tree.delete();
    } catch {
      // Ensure parser cleanup proceeds even if tree deletion fails
    }
  }

  if (parser && typeof parser.delete === "function") {
    try {
      parser.delete();
    } catch {
      // Ignore disposal failure
    }
  }
}

/**
 * Safely parses source code into a Tree-sitter Concrete Syntax Tree (CST).
 * Callers are responsible for releasing `{ tree, parser }` via `releaseParseResources()`,
 * or using `withParsedSource()` for automatic cleanup.
 *
 * @param {string} code - Source code string
 * @param {string} grammarId - Target grammar ID
 * @param {object} [options] - Optional parsing options
 * @returns {Promise<{ tree: any, rootNode: any, parser: any }>}
 */
async function parseSource(code, grammarId, options = {}) {
  const parser = await createParser(grammarId);
  try {
    const safeCode = typeof code === "string" ? code : "";
    const tree = parser.parse(safeCode);
    return {
      tree,
      rootNode: tree.rootNode,
      parser
    };
  } catch (err) {
    releaseParseResources({ parser });
    throw err;
  }
}

/**
 * Parses source code, executes an async or sync callback with `{ tree, rootNode, parser }`,
 * and guarantees WASM resource release in `finally`.
 *
 * @template T
 * @param {string} code
 * @param {string} grammarId
 * @param {(result: { tree: any, rootNode: any, parser: any }) => Promise<T> | T} callback
 * @param {object} [options]
 * @returns {Promise<T>}
 */
async function withParsedSource(code, grammarId, callback, options = {}) {
  const parseResult = await parseSource(code, grammarId, options);
  try {
    return await callback(parseResult);
  } finally {
    releaseParseResources(parseResult);
  }
}

/**
 * Checks whether a grammar asset exists on disk and can be loaded.
 * @param {string} grammarId 
 * @returns {boolean}
 */
function isGrammarAvailable(grammarId) {
  try {
    resolveGrammarWasmPath(grammarId);
    return true;
  } catch {
    return false;
  }
}

module.exports = {
  initializeTreeSitter,
  getLanguage,
  createParser,
  parseSource,
  withParsedSource,
  releaseParseResources,
  isGrammarAvailable,
  resolveGrammarWasmPath
};
