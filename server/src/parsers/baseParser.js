/**
 * @file baseParser.js
 * Common parser utilities, AST diagnostics collection, and source location helpers.
 */

/**
 * Extracts a normalized 1-based source location from a Tree-sitter CST Node.
 * 
 * @param {any} node - Tree-sitter AST Node
 * @returns {{ startLine: number, startColumn: number, endLine: number, endColumn: number, byteOffsetStart: number, byteOffsetEnd: number }}
 */
function nodeToSourceLocation(node) {
  if (!node) {
    return {
      startLine: 1,
      startColumn: 0,
      endLine: 1,
      endColumn: 0,
      byteOffsetStart: 0,
      byteOffsetEnd: 0
    };
  }

  return {
    startLine: node.startPosition.row + 1,       // 1-based line number
    startColumn: node.startPosition.column,     // 0-based column offset
    endLine: node.endPosition.row + 1,           // 1-based line number
    endColumn: node.endPosition.column,         // 0-based column offset
    byteOffsetStart: node.startIndex,
    byteOffsetEnd: node.endIndex
  };
}

/**
 * Traverses a Tree-sitter CST to discover syntax errors and missing tokens.
 * Error-tolerant parsing allows surrounding valid code to be analyzed while
 * harvesting exact locations of syntax errors.
 * 
 * @param {any} rootNode - Tree-sitter root node
 * @param {number} [maxErrors=25] - Max error diagnostics to harvest
 * @returns {Array<{ severity: string, message: string, line: number, column: number }>}
 */
function collectSyntaxErrors(rootNode, maxErrors = 25) {
  if (!rootNode) return [];

  // Fast check: Tree-sitter rootNode.hasError() checks in O(1) if tree has syntax errors
  const hasError = typeof rootNode.hasError === "function" ? rootNode.hasError() : false;
  if (!hasError) return [];

  const diagnostics = [];
  const stack = [rootNode];

  while (stack.length > 0 && diagnostics.length < maxErrors) {
    const current = stack.pop();

    const isError = typeof current.isError === "function" ? current.isError() : current.isError;
    const isMissing = typeof current.isMissing === "function" ? current.isMissing() : current.isMissing;

    if (isError || current.type === "ERROR") {
      const loc = nodeToSourceLocation(current);
      diagnostics.push({
        severity: "error",
        message: `Syntax error at line ${loc.startLine}, col ${loc.startColumn}: unexpected token '${current.text.slice(0, 30)}'`,
        line: loc.startLine,
        column: loc.startColumn
      });
    } else if (isMissing || current.type.startsWith("MISSING")) {
      const loc = nodeToSourceLocation(current);
      diagnostics.push({
        severity: "error",
        message: `Missing expected token at line ${loc.startLine}, col ${loc.startColumn}`,
        line: loc.startLine,
        column: loc.startColumn
      });
    }

    // Push children in reverse order so traversal proceeds left-to-right
    for (let i = current.childCount - 1; i >= 0; i--) {
      stack.push(current.child(i));
    }
  }

  return diagnostics;
}

/**
 * Creates an empty normalized code structure.
 */
function createEmptyStructure() {
  return {
    imports: [],
    functions: [],
    classes: [],
    exports: []
  };
}

/**
 * Generates a stable canonical unique identifier for a symbol reference.
 * Shared across processors and repository indexer so symbol IDs always match.
 *
 * @param {string} fileId
 * @param {string} kind
 * @param {string} name
 * @param {number} line
 * @returns {string}
 */
function createSymbolId(fileId, kind, name, line) {
  const safeName = (name || "anonymous").replace(/[^\w.-]/g, "_");
  return `${fileId}#${kind}:${safeName}@L${line}`;
}

/**
 * Extracts function/method name, optional class qualifier, and parameter list node
 * from a C/C++ declarator subtree (handling pointer/reference/qualified declarators).
 *
 * @param {any} declaratorNode
 * @returns {{ name: string, className: string | null, paramsNode: any }}
 */
function extractCDeclaratorInfo(declaratorNode) {
  let current = declaratorNode;
  let paramsNode = null;
  let safetyCounter = 0;

  while (current && safetyCounter < 12) {
    safetyCounter++;
    if (current.type === "function_declarator") {
      if (!paramsNode) {
        paramsNode = current.childForFieldName("parameters") || null;
      }
      current = current.childForFieldName("declarator") || current.namedChild(0);
      continue;
    }
    if (
      current.type === "pointer_declarator" ||
      current.type === "reference_declarator" ||
      current.type === "rvalue_reference_declarator" ||
      current.type === "parenthesized_declarator"
    ) {
      current = current.childForFieldName("declarator") || current.namedChild(0);
      continue;
    }
    break;
  }

  if (!current) {
    return { name: "function", className: null, paramsNode };
  }

  if (current.type === "qualified_identifier") {
    const scopeNode = current.childForFieldName("scope") || current.namedChild(0);
    const nameNode = current.childForFieldName("name") || current.namedChild(current.namedChildCount - 1);
    return {
      name: nameNode ? nameNode.text : current.text,
      className: scopeNode ? scopeNode.text : null,
      paramsNode,
    };
  }

  return {
    name: current.text || "function",
    className: null,
    paramsNode,
  };
}

/**
 * Extracts receiver variable name and struct/type name from a Go method_declaration node,
 * supporting pointer (*User) and generic (Stack[T]) receivers.
 *
 * @param {any} methodNode
 * @returns {{ varName: string | null, typeName: string | null }}
 */
function extractGoReceiverInfo(methodNode) {
  if (!methodNode) return { varName: null, typeName: null };
  const receiverList = methodNode.childForFieldName("receiver") || methodNode.namedChild(0);
  if (!receiverList || receiverList.type !== "parameter_list") {
    return { varName: null, typeName: null };
  }

  for (let i = 0; i < receiverList.namedChildCount; i++) {
    const paramDecl = receiverList.namedChild(i);
    if (paramDecl.type === "parameter_declaration") {
      const nameNode = paramDecl.childForFieldName("name") ||
        (paramDecl.namedChildCount > 1 && paramDecl.namedChild(0)?.type === "identifier" ? paramDecl.namedChild(0) : null);
      let typeNode = paramDecl.childForFieldName("type") || paramDecl.namedChild(paramDecl.namedChildCount - 1);
      if (typeNode && typeNode.type === "pointer_type") {
        typeNode = typeNode.namedChild(0);
      }
      if (typeNode && (typeNode.type === "generic_type" || typeNode.type === "type_instantiation_expression")) {
        typeNode = typeNode.childForFieldName("type") || typeNode.namedChild(0);
      }
      if (typeNode && (typeNode.type === "type_identifier" || typeNode.type === "identifier")) {
        return { varName: nameNode ? nameNode.text : null, typeName: typeNode.text };
      }
    }
  }
  return { varName: null, typeName: null };
}

/**
 * Extracts the receiver struct/type name from a Go method_declaration node.
 *
 * @param {any} methodNode
 * @returns {string | null}
 */
function extractGoReceiverType(methodNode) {
  return extractGoReceiverInfo(methodNode).typeName;
}

module.exports = {
  nodeToSourceLocation,
  collectSyntaxErrors,
  createEmptyStructure,
  createSymbolId,
  extractCDeclaratorInfo,
  extractGoReceiverInfo,
  extractGoReceiverType,
};
