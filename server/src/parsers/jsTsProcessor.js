/**
 * @file jsTsProcessor.js
 * Dedicated JavaScript & TypeScript AST Processor using Tree-sitter WASM.
 * 
 * Supports:
 * - ES imports (including multi-line and aliases)
 * - CommonJS require()
 * - Dynamic imports import()
 * - Functions (named, async, exported)
 * - Arrow functions
 * - Classes (inheritance, methods, constructors)
 * - Exports (named, default, inline)
 * - TypeScript interfaces, type aliases, enums, and generics
 * - Accurate 1-based start/end line and column locations
 * - Error-tolerant parsing with syntax diagnostics
 */

const { parseSource } = require("./treeSitterEngine");
const { nodeToSourceLocation, collectSyntaxErrors } = require("./baseParser");

/**
 * Normalizes string literals by stripping quotes.
 * @param {string} raw 
 * @returns {string}
 */
function stripQuotes(raw) {
  if (!raw) return "";
  const trimmed = raw.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Checks if a module source is external or local.
 * @param {string} source 
 * @returns {boolean}
 */
function isExternalModule(source) {
  if (!source) return false;
  return !source.startsWith(".") && !source.startsWith("/");
}

/**
 * Selects grammar for JS/TS extensions.
 * @param {string} ext 
 * @returns {"javascript" | "typescript" | "tsx"}
 */
function selectGrammar(ext) {
  const normalized = ext ? ext.toLowerCase() : "";
  if (normalized === ".tsx") return "tsx";
  if (normalized === ".ts") return "typescript";
  if (normalized === ".jsx") return "tsx"; // tsx grammar handles both JSX and TSX cleanly
  return "javascript";
}

/**
 * Extracts imported specifier symbols from an import_statement node.
 * @param {any} importNode 
 * @returns {string[]}
 */
function extractImportSpecifiers(importNode) {
  const specifiers = [];
  for (let i = 0; i < importNode.namedChildCount; i++) {
    const child = importNode.namedChild(i);
    if (child.type === "import_clause") {
      for (let j = 0; j < child.namedChildCount; j++) {
        const clauseChild = child.namedChild(j);
        if (clauseChild.type === "identifier") {
          specifiers.push(clauseChild.text);
        } else if (clauseChild.type === "named_imports") {
          for (let k = 0; k < clauseChild.namedChildCount; k++) {
            const spec = clauseChild.namedChild(k);
            if (spec.type === "import_specifier") {
              // import { a as b } -> alias is last identifier
              const lastId = spec.namedChild(spec.namedChildCount - 1);
              if (lastId) specifiers.push(lastId.text);
            }
          }
        } else if (clauseChild.type === "namespace_import") {
          const nsId = clauseChild.namedChild(0);
          if (nsId) specifiers.push(nsId.text);
        }
      }
    }
  }
  return specifiers;
}

/**
 * Main processor function for JavaScript and TypeScript files.
 * 
 * @param {object} context
 * @param {string} context.content - Source code text
 * @param {string} context.extension - File extension (e.g. '.ts', '.jsx')
 * @returns {Promise<object>}
 */
async function processJsTs(context) {
  const { content, extension } = context;
  const grammarId = selectGrammar(extension);

  let parseDiagnostics = [];
  let rootNode = null;
  let parseSuccess = true;

  try {
    const parseResult = await parseSource(content, grammarId);
    rootNode = parseResult.rootNode;
    parseDiagnostics = collectSyntaxErrors(rootNode);
    if (parseDiagnostics.length > 0) {
      parseSuccess = false;
    }
  } catch (err) {
    return {
      processorId: "js-ts-tree-sitter-processor",
      language: extension.startsWith(".t") ? "TypeScript" : "JavaScript",
      languageSupported: true,
      parseSuccess: false,
      parseDiagnostics: [
        {
          severity: "error",
          message: `Fatal parser exception: ${err.message}`,
          line: 1,
          column: 0
        }
      ],
      structure: {
        imports: [],
        functions: [],
        classes: [],
        exports: []
      },
      symbols: []
    };
  }

  const imports = [];
  const functions = [];
  const classes = [];
  const exportsList = [];
  const symbols = [];

  /**
   * Helper to inspect call_expression for require() or import()
   */
  function inspectCallExpression(callNode) {
    if (callNode.type !== "call_expression") return;
    const fnNode = callNode.namedChild(0);
    const argsNode = callNode.namedChild(1);

    if (!fnNode || !argsNode || argsNode.type !== "arguments") return;
    const firstArg = argsNode.namedChild(0);
    if (!firstArg || (firstArg.type !== "string" && firstArg.type !== "template_string")) return;

    const sourcePath = stripQuotes(firstArg.text);
    const loc = nodeToSourceLocation(callNode);

    // CommonJS require('path')
    if (fnNode.type === "identifier" && fnNode.text === "require") {
      imports.push({
        source: sourcePath,
        importedSymbols: [],
        isExternal: isExternalModule(sourcePath),
        line: loc.startLine,
        location: loc,
        importType: "commonjs"
      });
    } else if (fnNode.type === "import") {
      // Dynamic import('path')
      imports.push({
        source: sourcePath,
        importedSymbols: [],
        isExternal: isExternalModule(sourcePath),
        line: loc.startLine,
        location: loc,
        importType: "dynamic_import"
      });
    }
  }

  /**
   * Recursive CST walker extracting declarations and structural tokens.
   */
  function walk(node, isExportedParent = false, parentClass = null) {
    if (!node) return;

    const isCurrentExported = isExportedParent || node.type === "export_statement";

    // 1. ES Imports
    if (node.type === "import_statement") {
      const loc = nodeToSourceLocation(node);
      // Find source module string
      let sourcePath = "";
      for (let i = 0; i < node.namedChildCount; i++) {
        const c = node.namedChild(i);
        if (c.type === "string") {
          sourcePath = stripQuotes(c.text);
          break;
        }
      }

      const importedSymbols = extractImportSpecifiers(node);
      imports.push({
        source: sourcePath,
        importedSymbols,
        isExternal: isExternalModule(sourcePath),
        line: loc.startLine,
        location: loc,
        importType: "es_import"
      });
      return;
    }

    // 2. Export Statement
    if (node.type === "export_statement") {
      const loc = nodeToSourceLocation(node);
      const isDefault = node.text.startsWith("export default");

      // Check for export clause: export { a, b as c }
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "export_clause") {
          for (let j = 0; j < child.namedChildCount; j++) {
            const spec = child.namedChild(j);
            if (spec.type === "export_specifier") {
              const exportedId = spec.namedChild(spec.namedChildCount - 1);
              if (exportedId) {
                exportsList.push({
                  name: exportedId.text,
                  line: loc.startLine,
                  location: nodeToSourceLocation(spec),
                  isDefault: false
                });
              }
            }
          }
        }
      }

      // Check for default export identifier: export default MyClass
      if (isDefault) {
        let defaultName = "default";
        const targetNode = node.namedChild(0);
        if (targetNode && (targetNode.type === "identifier" || targetNode.type === "type_identifier")) {
          defaultName = targetNode.text;
        }
        exportsList.push({
          name: defaultName,
          line: loc.startLine,
          location: loc,
          isDefault: true
        });
      }

      // Continue descending with isExported = true
      for (let i = 0; i < node.namedChildCount; i++) {
        walk(node.namedChild(i), true, parentClass);
      }
      return;
    }

    // 3. Classes
    if (node.type === "class_declaration" || node.type === "class") {
      const loc = nodeToSourceLocation(node);
      let className = "AnonymousClass";
      let extendsClass = null;

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "identifier" || child.type === "type_identifier") {
          className = child.text;
        } else if (child.type === "class_heritage") {
          for (let j = 0; j < child.namedChildCount; j++) {
            const heritageChild = child.namedChild(j);
            if (heritageChild.type === "extends_clause") {
              const baseNode = heritageChild.namedChild(0);
              if (baseNode) extendsClass = baseNode.text;
            }
          }
        }
      }

      classes.push({
        name: className,
        line: loc.startLine,
        endLine: loc.endLine,
        isExported: isCurrentExported,
        extends: extendsClass,
        location: loc
      });

      symbols.push({
        name: className,
        kind: "class",
        line: loc.startLine,
        location: loc,
        isExported: isCurrentExported,
        extends: extendsClass
      });

      if (isCurrentExported) {
        exportsList.push({
          name: className,
          line: loc.startLine,
          location: loc,
          isDefault: false
        });
      }

      // Traverse class body to collect methods
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "class_body") {
          for (let j = 0; j < child.namedChildCount; j++) {
            walk(child.namedChild(j), false, className);
          }
        }
      }
      return;
    }

    // 4. Methods inside a class
    if (node.type === "method_definition") {
      const loc = nodeToSourceLocation(node);
      let methodName = "anonymousMethod";
      let isAsync = node.text.startsWith("async ");

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "property_identifier" || child.type === "identifier") {
          methodName = child.text;
          break;
        }
      }

      functions.push({
        name: methodName,
        className: parentClass,
        line: loc.startLine,
        endLine: loc.endLine,
        isAsync,
        isExported: false,
        kind: "method",
        location: loc
      });

      symbols.push({
        name: `${parentClass ? parentClass + "." : ""}${methodName}`,
        kind: "method",
        className: parentClass,
        line: loc.startLine,
        location: loc,
        isAsync
      });
      return;
    }

    // 5. Function Declarations
    if (node.type === "function_declaration") {
      const loc = nodeToSourceLocation(node);
      let funcName = "anonymous";
      let isAsync = node.text.startsWith("async ");

      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child.type === "identifier") {
          funcName = child.text;
          break;
        }
      }

      functions.push({
        name: funcName,
        line: loc.startLine,
        endLine: loc.endLine,
        isAsync,
        isExported: isCurrentExported,
        kind: "function",
        location: loc
      });

      symbols.push({
        name: funcName,
        kind: "function",
        line: loc.startLine,
        location: loc,
        isAsync,
        isExported: isCurrentExported
      });

      if (isCurrentExported) {
        exportsList.push({
          name: funcName,
          line: loc.startLine,
          location: loc,
          isDefault: false
        });
      }
      return;
    }

    // 6. Variable Declarators (Arrow functions, function expressions, require(), dynamic import)
    if (node.type === "variable_declarator") {
      const loc = nodeToSourceLocation(node);
      const nameNode = node.namedChild(0);
      const valNode = node.namedChild(node.namedChildCount - 1);

      if (nameNode && valNode) {
        const varName = nameNode.text;

        // Check for arrow function or function expression
        if (valNode.type === "arrow_function" || valNode.type === "function_expression") {
          const isAsync = valNode.text.startsWith("async");
          functions.push({
            name: varName,
            line: loc.startLine,
            endLine: loc.endLine,
            isAsync,
            isExported: isCurrentExported,
            kind: "arrow",
            location: loc
          });

          symbols.push({
            name: varName,
            kind: "arrow",
            line: loc.startLine,
            location: loc,
            isAsync,
            isExported: isCurrentExported
          });

          if (isCurrentExported) {
            exportsList.push({
              name: varName,
              line: loc.startLine,
              location: loc,
              isDefault: false
            });
          }
        }

        // Check for require() or import() on right hand side
        if (valNode.type === "call_expression") {
          inspectCallExpression(valNode);
        }
      }
      return;
    }

    // 7. TypeScript Interface Declaration
    if (node.type === "interface_declaration") {
      const loc = nodeToSourceLocation(node);
      const idNode = node.namedChild(0);
      const interfaceName = idNode ? idNode.text : "AnonymousInterface";

      symbols.push({
        name: interfaceName,
        kind: "interface",
        line: loc.startLine,
        location: loc,
        isExported: isCurrentExported
      });

      if (isCurrentExported) {
        exportsList.push({
          name: interfaceName,
          line: loc.startLine,
          location: loc,
          isDefault: false
        });
      }
      return;
    }

    // 8. TypeScript Type Alias
    if (node.type === "type_alias_declaration") {
      const loc = nodeToSourceLocation(node);
      const idNode = node.namedChild(0);
      const typeName = idNode ? idNode.text : "AnonymousType";

      symbols.push({
        name: typeName,
        kind: "type",
        line: loc.startLine,
        location: loc,
        isExported: isCurrentExported
      });

      if (isCurrentExported) {
        exportsList.push({
          name: typeName,
          line: loc.startLine,
          location: loc,
          isDefault: false
        });
      }
      return;
    }

    // 9. TypeScript Enum
    if (node.type === "enum_declaration") {
      const loc = nodeToSourceLocation(node);
      const idNode = node.namedChild(0);
      const enumName = idNode ? idNode.text : "AnonymousEnum";

      symbols.push({
        name: enumName,
        kind: "enum",
        line: loc.startLine,
        location: loc,
        isExported: isCurrentExported
      });

      if (isCurrentExported) {
        exportsList.push({
          name: enumName,
          line: loc.startLine,
          location: loc,
          isDefault: false
        });
      }
      return;
    }

    // 10. Call expression at statement level (e.g. require('dotenv').config() or dynamic import)
    if (node.type === "call_expression") {
      inspectCallExpression(node);
    }

    // Recurse into children
    for (let i = 0; i < node.namedChildCount; i++) {
      walk(node.namedChild(i), isCurrentExported, parentClass);
    }
  }

  walk(rootNode);

  return {
    processorId: "js-ts-tree-sitter-processor",
    language: extension.toLowerCase().startsWith(".t") ? "TypeScript" : "JavaScript",
    languageSupported: true,
    parseSuccess,
    parseDiagnostics,
    structure: {
      imports,
      functions,
      classes,
      exports: exportsList
    },
    symbols,
    extractedData: null
  };
}

module.exports = {
  processJsTs,
  selectGrammar
};
