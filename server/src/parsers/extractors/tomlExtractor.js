/**
 * @file tomlExtractor.js
 * Specialized Tree-sitter CST extractor for TOML files.
 * 
 * Extracts:
 * - Tables ([table_name]), nested tables ([parent.child]), array of tables ([[items]])
 * - Key-value properties and data types
 * - 1-based source coordinates and diagnostics
 */

const { createParser, releaseParseResources } = require("../treeSitterEngine");
const { nodeToSourceLocation, collectSyntaxErrors } = require("../baseParser");

function cleanString(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Parses TOML CST node.
 * @param {import("web-tree-sitter").SyntaxNode} node 
 * @returns {object}
 */
function walkTomlNode(node) {
  if (!node) return null;
  const loc = nodeToSourceLocation(node);

  switch (node.type) {
    case "document": {
      const tables = [];
      const rootProperties = [];

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "table") {
          tables.push(walkTomlNode(child));
        } else if (child.type === "table_array_element") {
          tables.push(walkTomlNode(child));
        } else if (child.type === "pair") {
          rootProperties.push(walkTomlPair(child));
        }
      }

      return {
        type: "document",
        rootProperties,
        tables,
        location: loc,
      };
    }

    case "table": {
      // Find header and pairs inside table
      let tableName = "";
      let headerLoc = null;
      const properties = [];

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "bare_key" || child.type === "dotted_key" || child.type === "string") {
          tableName = child.text;
          headerLoc = nodeToSourceLocation(child);
        } else if (child.type === "pair") {
          properties.push(walkTomlPair(child));
        }
      }

      return {
        type: "table",
        name: tableName,
        headerLocation: headerLoc,
        propertiesCount: properties.length,
        properties,
        location: loc,
      };
    }

    case "table_array_element": {
      let tableName = "";
      const properties = [];

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "bare_key" || child.type === "dotted_key" || child.type === "string") {
          tableName = child.text;
        } else if (child.type === "pair") {
          properties.push(walkTomlPair(child));
        }
      }

      return {
        type: "table_array",
        name: tableName,
        propertiesCount: properties.length,
        properties,
        location: loc,
      };
    }

    default:
      return {
        type: node.type,
        raw: node.text,
        location: loc,
      };
  }
}

/**
 * Handles TOML pair (key = value)
 * @param {import("web-tree-sitter").SyntaxNode} pairNode 
 * @returns {object}
 */
function walkTomlPair(pairNode) {
  const loc = nodeToSourceLocation(pairNode);
  let keyNode = null;
  let valNode = null;

  for (let i = 0; i < pairNode.namedChildCount; i++) {
    const c = pairNode.namedChild(i);
    if (!keyNode) {
      keyNode = c;
    } else {
      valNode = c;
      break;
    }
  }

  const key = keyNode ? keyNode.text : "";
  const valType = valNode ? valNode.type : "unknown";
  const rawVal = valNode ? valNode.text : "";

  return {
    key,
    keyLocation: keyNode ? nodeToSourceLocation(keyNode) : null,
    valueType: valType,
    rawValue: rawVal,
    location: loc,
  };
}

/**
 * Outline symbols from TOML: tables and root properties.
 * @param {object} docStruct 
 * @returns {Array<object>}
 */
function extractTomlSymbols(docStruct) {
  const symbols = [];
  if (!docStruct) return symbols;

  // Root properties
  if (Array.isArray(docStruct.rootProperties)) {
    for (const prop of docStruct.rootProperties) {
      symbols.push({
        name: prop.key,
        kind: "property",
        type: prop.valueType,
        line: prop.keyLocation ? prop.keyLocation.startLine : prop.location.startLine,
        location: prop.location,
      });
    }
  }

  // Tables
  if (Array.isArray(docStruct.tables)) {
    for (const table of docStruct.tables) {
      symbols.push({
        name: `[${table.name}]`,
        kind: table.type === "table_array" ? "table_array" : "table",
        line: table.location.startLine,
        location: table.location,
        propertiesCount: table.propertiesCount,
      });
    }
  }

  return symbols;
}

/**
 * Extracts structured data from TOML source.
 * @param {object} params
 * @param {string} params.content
 * @param {string} params.filename
 * @returns {Promise<import("./extractorInterface").ExtractorResult>}
 */
async function extractToml({ content = "", filename = "" }) {
  const trimmed = content.trim();
  if (!trimmed) {
    return {
      language: "TOML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-toml-extractor",
      parseSuccess: true,
      parseDiagnostics: [],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: {
        format: "toml",
        tablesCount: 0,
        root: null,
      },
    };
  }

  let parser = null;
  let tree = null;
  try {
    parser = await createParser("toml");
    tree = parser.parse(content);
    const rootNode = tree.rootNode;
    const diagnostics = collectSyntaxErrors(rootNode);

    const rootElement = walkTomlNode(rootNode);
    const symbols = extractTomlSymbols(rootElement);

    const tablesCount = rootElement && Array.isArray(rootElement.tables) ? rootElement.tables.length : 0;

    return {
      language: "TOML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-toml-extractor",
      parseSuccess: diagnostics.length === 0,
      parseDiagnostics: diagnostics,
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols,
      extractedData: {
        format: "toml",
        tablesCount,
        root: rootElement,
        diagnosticsCount: diagnostics.length,
      },
    };
  } catch (err) {
    return {
      language: "TOML",
      languageSupported: true,
      supportStatus: "partial",
      processingFailed: true,
      processorId: "tree-sitter-toml-extractor",
      parseSuccess: false,
      parseDiagnostics: [{ message: `TOML extraction error: ${err.message}`, severity: "error", line: 1, column: 0 }],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: null,
    };
  } finally {
    releaseParseResources({ tree, parser });
  }
}

module.exports = {
  extractToml,
};
