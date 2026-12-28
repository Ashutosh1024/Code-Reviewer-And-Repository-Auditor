/**
 * @file yamlExtractor.js
 * Specialized Tree-sitter CST extractor for YAML files.
 * 
 * Extracts:
 * - Documents (single and multi-document streams: `---`)
 * - Mappings (block & flow mappings), key-value pairs
 * - Sequences (block & flow sequences)
 * - Scalars (strings, numbers, booleans, null)
 * - 1-based source coordinates and syntax diagnostics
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
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Recursively walks a YAML CST node.
 * @param {import("web-tree-sitter").SyntaxNode} node 
 * @returns {object}
 */
function walkYamlNode(node) {
  if (!node) return null;
  const loc = nodeToSourceLocation(node);

  switch (node.type) {
    case "stream": {
      const documents = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "document") {
          documents.push(walkYamlNode(child));
        }
      }
      return {
        type: "stream",
        documentCount: documents.length,
        documents,
        location: loc,
      };
    }

    case "document":
    case "block_node":
    case "flow_node": {
      // Find content inside document or container node
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type !== "comment") {
          return walkYamlNode(child);
        }
      }
      return { type: "empty_node", location: loc };
    }

    case "block_mapping":
    case "flow_mapping": {
      const properties = [];
      const keys = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const pairNode = node.namedChild(i);
        if (pairNode.type === "block_mapping_pair" || pairNode.type === "flow_pair") {
          const keyNode = pairNode.childForFieldName("key") || pairNode.namedChild(0);
          const valNode = pairNode.childForFieldName("value") || pairNode.namedChild(1);

          const keyName = keyNode ? cleanString(keyNode.text) : "";
          const keyLoc = keyNode ? nodeToSourceLocation(keyNode) : null;
          const valStruct = valNode ? walkYamlNode(valNode) : null;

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
        type: "mapping",
        keys,
        propertiesCount: properties.length,
        properties,
        location: loc,
      };
    }

    case "block_sequence":
    case "flow_sequence": {
      const items = [];
      for (let i = 0; i < node.namedChildCount; i++) {
        const itemNode = node.namedChild(i);
        if (itemNode.type === "block_sequence_item") {
          // Block sequence item contains child node
          const inner = itemNode.namedChild(0);
          items.push(inner ? walkYamlNode(inner) : { type: "empty_item", location: nodeToSourceLocation(itemNode) });
        } else if (itemNode.type !== "comment") {
          items.push(walkYamlNode(itemNode));
        }
      }
      return {
        type: "sequence",
        itemCount: items.length,
        items,
        location: loc,
      };
    }

    case "block_scalar":
    case "string_scalar":
    case "plain_scalar": {
      return {
        type: "scalar",
        value: cleanString(node.text),
        raw: node.text,
        location: loc,
      };
    }

    case "boolean_scalar": {
      const lower = node.text.toLowerCase();
      return {
        type: "boolean",
        value: lower === "true" || lower === "yes" || lower === "on",
        raw: node.text,
        location: loc,
      };
    }

    case "integer_scalar":
    case "float_scalar": {
      const num = Number(node.text);
      return {
        type: "number",
        value: isNaN(num) ? node.text : num,
        raw: node.text,
        location: loc,
      };
    }

    case "null_scalar": {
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
 * Extracts top-level outline symbols from parsed YAML.
 * @param {object} rootElement 
 * @returns {Array<object>}
 */
function extractYamlSymbols(rootElement) {
  const symbols = [];
  if (!rootElement) return symbols;

  let mappings = [];
  if (rootElement.type === "mapping") {
    mappings = [rootElement];
  } else if (rootElement.type === "stream" && Array.isArray(rootElement.documents)) {
    for (const doc of rootElement.documents) {
      if (doc && doc.type === "mapping") {
        mappings.push(doc);
      }
    }
  }

  for (const map of mappings) {
    if (Array.isArray(map.properties)) {
      for (const prop of map.properties) {
        symbols.push({
          name: prop.key,
          kind: "property",
          type: prop.value ? prop.value.type : "scalar",
          line: prop.keyLocation ? prop.keyLocation.startLine : prop.location.startLine,
          location: prop.location,
        });
      }
    }
  }

  return symbols;
}

/**
 * Extracts structural data from YAML source.
 * @param {object} params
 * @param {string} params.content
 * @param {string} params.filename
 * @returns {Promise<import("./extractorInterface").ExtractorResult>}
 */
async function extractYaml({ content = "", filename = "" }) {
  const trimmed = content.trim();
  if (!trimmed) {
    return {
      language: "YAML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-yaml-extractor",
      parseSuccess: true,
      parseDiagnostics: [],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: {
        format: "yaml",
        documentCount: 0,
        root: null,
      },
    };
  }

  let parser = null;
  let tree = null;
  try {
    parser = await createParser("yaml");
    tree = parser.parse(content);
    const rootNode = tree.rootNode;
    const diagnostics = collectSyntaxErrors(rootNode);

    const rootElement = walkYamlNode(rootNode);
    const symbols = extractYamlSymbols(rootElement);

    const documentCount = rootElement && rootElement.type === "stream" ? rootElement.documentCount : 1;

    return {
      language: "YAML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "tree-sitter-yaml-extractor",
      parseSuccess: diagnostics.length === 0,
      parseDiagnostics: diagnostics,
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols,
      extractedData: {
        format: "yaml",
        documentCount,
        root: rootElement,
        diagnosticsCount: diagnostics.length,
      },
    };
  } catch (err) {
    return {
      language: "YAML",
      languageSupported: true,
      supportStatus: "partial",
      processingFailed: true,
      processorId: "tree-sitter-yaml-extractor",
      parseSuccess: false,
      parseDiagnostics: [{ message: `YAML extraction error: ${err.message}`, severity: "error", line: 1, column: 0 }],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: null,
    };
  } finally {
    releaseParseResources({ tree, parser });
  }
}

module.exports = {
  extractYaml,
};
