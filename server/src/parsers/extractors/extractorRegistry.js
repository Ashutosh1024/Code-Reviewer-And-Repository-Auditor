/**
 * @file extractorRegistry.js
 * Registry for specialized Configuration and Documentation extractors.
 * 
 * Maps file extensions to specialized extractors (JSON, YAML, TOML, XML, Markdown)
 * while allowing easy addition of future formats (SQL, INI, Dockerfile, etc.)
 * without modifying central analyzers.
 */

const { extractJson } = require("./jsonExtractor");
const { extractYaml } = require("./yamlExtractor");
const { extractToml } = require("./tomlExtractor");
const { extractXml } = require("./xmlExtractor");
const { extractMarkdown } = require("./markdownExtractor");

/**
 * Registry mapping extension to extractor implementation.
 */
const EXTRACTOR_REGISTRY = new Map();

// Register JSON
const jsonEntry = {
  id: "json-extractor",
  language: "JSON",
  extensions: [".json"],
  extract: extractJson,
};
EXTRACTOR_REGISTRY.set(".json", jsonEntry);

// Register YAML
const yamlEntry = {
  id: "yaml-extractor",
  language: "YAML",
  extensions: [".yaml", ".yml"],
  extract: extractYaml,
};
EXTRACTOR_REGISTRY.set(".yaml", yamlEntry);
EXTRACTOR_REGISTRY.set(".yml", yamlEntry);

// Register TOML
const tomlEntry = {
  id: "toml-extractor",
  language: "TOML",
  extensions: [".toml"],
  extract: extractToml,
};
EXTRACTOR_REGISTRY.set(".toml", tomlEntry);

// Register XML
const xmlEntry = {
  id: "xml-extractor",
  language: "XML",
  extensions: [".xml", ".svg"],
  extract: extractXml,
};
EXTRACTOR_REGISTRY.set(".xml", xmlEntry);
EXTRACTOR_REGISTRY.set(".svg", xmlEntry);

// Register Markdown
const mdEntry = {
  id: "markdown-extractor",
  language: "Markdown",
  extensions: [".md", ".markdown", ".mdown", ".mkdn"],
  extract: extractMarkdown,
};
EXTRACTOR_REGISTRY.set(".md", mdEntry);
EXTRACTOR_REGISTRY.set(".markdown", mdEntry);
EXTRACTOR_REGISTRY.set(".mdown", mdEntry);
EXTRACTOR_REGISTRY.set(".mkdn", mdEntry);

/**
 * Checks if a given extension has a registered configuration or document extractor.
 * @param {string} ext 
 * @returns {boolean}
 */
function hasExtractor(ext) {
  if (!ext) return false;
  const normalized = ext.trim().toLowerCase();
  const withDot = normalized.startsWith(".") ? normalized : `.${normalized}`;
  return EXTRACTOR_REGISTRY.has(withDot);
}

/**
 * Retrieves the registered extractor for an extension.
 * @param {string} ext 
 * @returns {object | null}
 */
function getExtractor(ext) {
  if (!ext) return null;
  const normalized = ext.trim().toLowerCase();
  const withDot = normalized.startsWith(".") ? normalized : `.${normalized}`;
  return EXTRACTOR_REGISTRY.get(withDot) || null;
}

/**
 * Registers an extractor dynamically (enables future plugins for INI, SQL, Dockerfile, etc.)
 * @param {object} entry
 * @param {string} entry.id
 * @param {string} entry.language
 * @param {string[]} entry.extensions
 * @param {Function} entry.extract
 */
function registerExtractor(entry) {
  if (!entry || !Array.isArray(entry.extensions) || typeof entry.extract !== "function") {
    throw new Error("Invalid extractor registration: must provide id, language, extensions, and extract function.");
  }
  for (const ext of entry.extensions) {
    const withDot = ext.startsWith(".") ? ext.toLowerCase() : `.${ext.toLowerCase()}`;
    EXTRACTOR_REGISTRY.set(withDot, entry);
  }
}

module.exports = {
  EXTRACTOR_REGISTRY,
  hasExtractor,
  getExtractor,
  registerExtractor,
};
