/**
 * @file jsonExtractor.js
 * Specialized Tree-sitter CST extractor for JSON files.
 * 
 * Extracts:
 * - Nested objects, keys, arrays, values, and data types
 * - 1-based source coordinates and byte offsets for all elements
 * - Error-tolerant parsing with diagnostics for malformed JSON
 */

const { createParser, releaseParseResources } = require("../treeSitterEngine");
const { nodeToSourceLocation, collectSyntaxErrors } = require("../baseParser");

/**
 * Strips surrounding quotes from string literal.
 * @param {string} raw 
 * @returns {string}
 */
function cleanString(raw) {
  if (typeof raw !== "string") return "";
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    return raw.slice(1, -1);
  }
  return raw;
}

/**
 * Recursively inspects a JSON CST node and produces a structured element.
 * @param {import("web-tree-sitter").SyntaxNode} node 
 * @returns {object}
 */
function walkJsonNode(node) {
  if (!node) return null;
  const loc = nodeToSourceLocation(node);

  switch (node.type) {
    case "document": {
      // Find the root object/array/value
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type !== "comment") {
          return walkJsonNode(child);
        }
      }
      return { type: "empty", value: null, location: loc };
    }

    case "object": {
      const properties = [];
      const keys = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const pairNode = node.namedChild(i);
        if (pairNode.type === "pair") {
          const keyNode = pairNode.childForFieldName("key") || pairNode.namedChild(0);
          const valNode = pairNode.childForFieldName("value") || pairNode.namedChild(1);

          const keyName = keyNode ? cleanString(keyNode.text) : "";
          const keyLoc = keyNode ? nodeToSourceLocation(keyNode) : null;
          const valStruct = valNode ? walkJsonNode(valNode) : null;

          keys.push(keyName);
          properties.push({
            key: keyName,
            keyLocation: keyLoc,
            location: nodeToSourceLocation(pairNode),
            value: valStruct,
          });
        }
      }
      return {
        type: "object",
        keys,
        propertiesCount: properties.length,
        properties,
        location: loc,
      };
    }

    case "array": {
      const items = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const itemNode = node.namedChild(i);
        if (itemNode.type !== "comment") {
          items.push(walkJsonNode(itemNode));
        }
      }
      return {
        type: "array",
        itemCount: items.length,
        items,
        location: loc,
      };
    }

    case "string": {
      return {
        type: "string",
        value: cleanString(node.text),
        raw: node.text,
        location: loc,
      };
    }

    case "number": {
      const numVal = Number(node.text);
      return {
        type: "number",
        value: isNaN(numVal) ? node.text : numVal,
        raw: node.text,
        location: loc,
      };
    }

    case "true":
    case "false": {
      return {
        type: "boolean",
        value: node.type === "true",
        raw: node.text,
        location: loc,
      };
    }

    case "null": {
      return {
        type: "null",
        value: null,
        raw: node.text,
        location: loc,
      };
    }

    case "ERROR": {
      return {
        type: "error",
        raw: node.text,
        location: loc,
      };
    }

    default: {
      return {
        type: node.type,
        raw: node.text,
        location: loc,
      };
    }
  }
}

/**
 * Extracts outline symbols (root & 1st level keys) for uniform presentation.
 * @param {object} rootElement 
 * @returns {Array<object>}
 */
function extractOutlineSymbols(rootElement) {
  const symbols = [];
  if (!rootElement) return symbols;

  if (rootElement.type === "object" && Array.isArray(rootElement.properties)) {
    for (const prop of rootElement.properties) {
      symbols.push({
        name: prop.key,
        kind: "property",
        type: prop.value ? prop.value.type : "unknown",
        line: prop.keyLocation ? prop.keyLocation.startLine : prop.location.startLine,
        location: prop.location,
      });
    }
  } else if (rootElement.type === "array") {
    symbols.push({
      name: `Array[${rootElement.itemCount}]`,
      kind: "array",
      line: rootElement.location.startLine,
      location: rootElement.location,
    });
  }
  return symbols;
}

/**
 * Extracts structured data from JSON source.
 * @param {object} params
 * @param {string} params.content
 * @param {string} params.filename
 * @returns {Promise<import("./extractorInterface").ExtractorResult>}
 */
async function extractJson({ content = "", filename = "" }) {
  const trimmed = content.trim();
  if (!trimmed) {
    return {
      language: "JSON",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-json-extractor",
      parseSuccess: true,
      parseDiagnostics: [],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: {
        format: "json",
        rootType: "empty",
        root: null,
        totalKeys: 0,
      },
    };
  }

  let parser = null;
  let tree = null;
  try {
    parser = await createParser("json");
    tree = parser.parse(content);
    const rootNode = tree.rootNode;
    const diagnostics = collectSyntaxErrors(rootNode);

    const rootElement = walkJsonNode(rootNode);
    const symbols = extractOutlineSymbols(rootElement);

    // Compute total top-level keys
    const totalKeys = rootElement && rootElement.type === "object" ? (rootElement.keys || []).length : 0;

    return {
      language: "JSON",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-json-extractor",
      parseSuccess: diagnostics.length === 0,
      parseDiagnostics: diagnostics,
      structure: {
        imports: [],
        functions: [],
        classes: [],
        exports: [],
      },
      symbols,
      extractedData: {
        format: "json",
        rootType: rootElement ? rootElement.type : "unknown",
        root: rootElement,
        totalKeys,
        diagnosticsCount: diagnostics.length,
      },
    };
  } catch (err) {
    return {
      language: "JSON",
      languageSupported: true,
      supportStatus: "partial",
      processingFailed: true,
      processorId: "tree-sitter-json-extractor",
      parseSuccess: false,
      parseDiagnostics: [{ message: `JSON extraction error: ${err.message}`, severity: "error", line: 1, column: 0 }],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: null,
    };
  } finally {
    releaseParseResources({ tree, parser });
  }
}

module.exports = {
  extractJson,
};
