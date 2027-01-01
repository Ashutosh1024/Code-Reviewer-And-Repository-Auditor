/**
 * @file universalProcessor.js
 * Universal multi-language structural extraction processor using Tree-sitter.
 * 
 * Extracts:
 * - Imports, packages, using directives, includes
 * - Functions, methods, and async functions
 * - Classes, structs, interfaces, traits, and enums
 * - Exports and namespaces
 * - Accurate 1-based source coordinates
 * - Error-tolerant syntax diagnostics
 */

const { parseSource, releaseParseResources } = require("./treeSitterEngine");
const {
  nodeToSourceLocation,
  collectSyntaxErrors,
  createSymbolId,
  extractCDeclaratorInfo,
  extractGoReceiverType,
} = require("./baseParser");
const { getAdapterForExtension, stripQuotes, isExternalModule } = require("./languageAdapters");

/**
 * Extracts exported symbols and alias bindings from a CommonJS destructuring or binding LHS pattern.
 * e.g. `const { a, b: aliasB } = require('./mod')`
 */
function extractRequireBindingSymbols(lhsNode) {
  const symbols = [];
  if (!lhsNode || lhsNode.type !== "object_pattern") return symbols;

  for (let i = 0; i < lhsNode.namedChildCount; i++) {
    const child = lhsNode.namedChild(i);
    if (child.type === "shorthand_property_identifier_pattern") {
      symbols.push(child.text);
    } else if (child.type === "pair_pattern") {
      const keyNode = child.childForFieldName("key") || child.namedChild(0);
      if (keyNode) symbols.push(keyNode.text);
    }
  }
  return symbols;
}

/**
 * Extracts structured { importedName, localName, isNamespace } bindings from JS/TS require() LHS.
 */
function extractRequireSymbolBindings(lhsNode) {
  const bindings = [];
  if (!lhsNode) return bindings;

  if (lhsNode.type === "identifier") {
    bindings.push({ importedName: "*", localName: lhsNode.text, isNamespace: true });
    return bindings;
  }

  if (lhsNode.type === "object_pattern") {
    for (let i = 0; i < lhsNode.namedChildCount; i++) {
      const child = lhsNode.namedChild(i);
      if (child.type === "shorthand_property_identifier_pattern") {
        bindings.push({ importedName: child.text, localName: child.text });
      } else if (child.type === "pair_pattern") {
        const keyNode = child.childForFieldName("key") || child.namedChild(0);
        const valNode = child.childForFieldName("value") || child.namedChild(1);
        if (keyNode) {
          bindings.push({
            importedName: keyNode.text,
            localName: valNode ? valNode.text : keyNode.text,
          });
        }
      }
    }
  }
  return bindings;
}

/**
 * Extracts a string literal value ONLY from static non-interpolated string or template nodes.
 * Returns null for identifiers, member calls, binary concatenations, or interpolated templates.
 */
function extractStaticStringLiteral(argNode) {
  if (!argNode) return null;
  if (argNode.type === "string") {
    return stripQuotes(argNode.text);
  }
  if (argNode.type === "template_string") {
    for (let i = 0; i < argNode.namedChildCount; i++) {
      if (argNode.namedChild(i).type === "template_substitution") {
        return null;
      }
    }
    return stripQuotes(argNode.text);
  }
  return null;
}

/**
 * Unwraps await and parenthesized wrappers around an expression node.
 */
function unwrapAwaitAndParens(node) {
  let cur = node;
  while (cur && (cur.type === "await_expression" || cur.type === "parenthesized_expression")) {
    cur = cur.childForFieldName("argument") || cur.namedChild(0) || null;
  }
  return cur;
}

/**
 * Parses a Rust `use_declaration` tree into grouped { source, importedSymbols, symbolBindings } specs.
 */
function extractRustUseSpecs(treeNode, prefix = "") {
  const specs = [];
  if (!treeNode) return specs;

  const combine = (base, part) => (base ? `${base}::${part}` : part);
  const type = treeNode.type;

  if (type === "use_as_clause") {
    const pathNode = treeNode.childForFieldName("path") || treeNode.namedChild(0);
    const aliasNode = treeNode.childForFieldName("alias") || treeNode.namedChild(1);
    const fullPath = combine(prefix, pathNode ? pathNode.text : "");
    const parts = fullPath.split("::");
    const lastSeg = parts[parts.length - 1] || fullPath;
    const localName = aliasNode ? aliasNode.text : lastSeg;
    specs.push({
      source: fullPath,
      importedSymbols: [lastSeg],
      symbolBindings: [{ importedName: lastSeg, localName }],
    });
    return specs;
  }

  if (type === "scoped_use_list") {
    const pathNode = treeNode.childForFieldName("path") || treeNode.namedChild(0);
    const listNode = treeNode.childForFieldName("list") || treeNode.namedChild(treeNode.namedChildCount - 1);
    const modPrefix = combine(prefix, pathNode ? pathNode.text : "");
    const importedSymbols = [];
    const symbolBindings = [];

    if (listNode) {
      for (let i = 0; i < listNode.namedChildCount; i++) {
        const item = listNode.namedChild(i);
        if (item.type === "identifier" || item.type === "self") {
          const itemName = item.text === "self" ? modPrefix.split("::").pop() : item.text;
          importedSymbols.push(itemName);
          symbolBindings.push({ importedName: itemName, localName: itemName });
        } else {
          specs.push(...extractRustUseSpecs(item, modPrefix));
        }
      }
    }

    if (importedSymbols.length > 0) {
      specs.push({ source: modPrefix, importedSymbols, symbolBindings });
    }
    return specs;
  }

  if (type === "use_list") {
    for (let i = 0; i < treeNode.namedChildCount; i++) {
      specs.push(...extractRustUseSpecs(treeNode.namedChild(i), prefix));
    }
    return specs;
  }

  if (type === "use_wildcard") {
    const baseNode = treeNode.namedChild(0);
    const modPath = combine(prefix, baseNode ? baseNode.text : "");
    specs.push({
      source: modPath,
      importedSymbols: [],
      symbolBindings: [{ importedName: "*", localName: "*", isNamespace: true }],
    });
    return specs;
  }

  const fullPath = combine(prefix, treeNode.text);
  const parts = fullPath.split("::");
  const lastSeg = parts[parts.length - 1] || fullPath;
  specs.push({
    source: fullPath,
    importedSymbols: [lastSeg],
    symbolBindings: [{ importedName: lastSeg, localName: lastSeg }],
  });
  return specs;
}

/**
 * Extracts quoted or __DIR__-prefixed include path from a PHP require/include expression.
 */
function extractPhpRequirePath(node, stripQuotesFn) {
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i);
    if (child.type === "string" || child.type === "encapsed_string") {
      return stripQuotesFn(child.text);
    }
    if (child.type === "binary_expression") {
      const left = child.childForFieldName("left") || child.namedChild(0);
      const right = child.childForFieldName("right") || child.namedChild(1);
      if (left && left.text === "__DIR__" && right && (right.type === "string" || right.type === "encapsed_string")) {
        return `./${stripQuotesFn(right.text).replace(/^\/+/, "")}`;
      }
    }
  }
  return "";
}

/**
 * Extracts the clean symbol name for a JS/TS `export default` statement.
 */
function extractJsDefaultExportName(exportNode) {
  const target = exportNode.childForFieldName("declaration") || exportNode.namedChild(0);
  if (!target) return "default";

  if (target.type === "identifier" || target.type === "type_identifier") {
    return target.text;
  }
  if (
    target.type === "class_declaration" ||
    target.type === "function_declaration" ||
    target.type === "generator_function_declaration" ||
    target.type === "interface_declaration" ||
    target.type === "abstract_class_declaration"
  ) {
    const nameNode = target.childForFieldName("name");
    return nameNode ? nameNode.text : "default";
  }
  return "default";
}

/**
 * Normalizes a parameter type string for lightweight overload disambiguation.
 */
function normalizeOverloadTypeText(typeNode) {
  if (!typeNode) return null;
  let t = String(typeNode.text || "").trim();
  t = t.replace(/\b(?:const|final|volatile|static|unsigned|signed|struct|class)\b/g, " ").replace(/[&*\s]+/g, " ").trim();
  const ltIdx = t.indexOf("<");
  if (ltIdx > 0) t = t.slice(0, ltIdx).trim();
  if (!t) return null;
  const parts = t.split(/[.::]+/).filter(Boolean);
  return parts[parts.length - 1] || t;
}

/**
 * Extracts compact parameter signature metadata (arity bounds + parameter types)
 * for overload-capable languages (Java, C#, C, C++).
 */
function extractOverloadSignature(paramsNode, lang) {
  if (!paramsNode) return null;
  if (lang !== "java" && lang !== "c_sharp" && lang !== "c" && lang !== "cpp") return null;

  const paramTypes = [];
  let minParamCount = 0;
  let paramCount = 0;
  let isVariadic = false;

  for (let i = 0; i < paramsNode.namedChildCount; i++) {
    const p = paramsNode.namedChild(i);
    if (!p) continue;
    const pType = p.type;
    if (pType === "variadic_parameter" || pType === "variadic_parameter_declaration" || p.text === "...") {
      isVariadic = true;
      continue;
    }
    if ((lang === "c" || lang === "cpp") && pType === "parameter_declaration" && p.text.trim() === "void") {
      continue;
    }
    if (pType === "spread_parameter") {
      isVariadic = true;
      paramCount++;
      paramTypes.push(normalizeOverloadTypeText(p.namedChild(0)));
      continue;
    }
    if (lang === "c_sharp" && p.text.trim().startsWith("params ")) {
      isVariadic = true;
    }
    paramCount++;
    const hasDefault =
      pType === "optional_parameter_declaration" ||
      Boolean(p.childForFieldName("default_value")) ||
      Array.from({ length: p.namedChildCount }, (_, idx) => p.namedChild(idx).type).includes("equals_value_clause");
    if (!hasDefault && !isVariadic) {
      minParamCount++;
    }
    let typeNode = p.childForFieldName("type");
    if (!typeNode && lang === "c_sharp") {
      for (let j = 0; j < p.namedChildCount; j++) {
        const ch = p.namedChild(j);
        if (ch.type !== "identifier" && ch.type !== "modifier" && ch.type !== "attribute_list" && ch.type !== "equals_value_clause") {
          typeNode = ch;
          break;
        }
      }
    }
    paramTypes.push(normalizeOverloadTypeText(typeNode));
  }

  return {
    paramCount,
    minParamCount,
    isVariadic,
    paramTypes,
  };
}

/**
 * Finds the first direct named child matching one of the candidate node types.
 */
function findChildByTypes(node, types) {
  if (!node) return null;
  for (let i = 0; i < node.namedChildCount; i++) {
    const c = node.namedChild(i);
    if (types.includes(c.type)) return c;
  }
  return null;
}

/**
 * Extracts the executable body node for a function/method/arrow across all 12 languages.
 */
function extractFunctionBodyNode(node, lang) {
  if (!node) return null;
  const fieldBody = node.childForFieldName("body");
  if (fieldBody) return fieldBody;

  if (lang === "kotlin" || lang === "swift") {
    const fnBody = findChildByTypes(node, ["function_body", "statements", "block"]);
    if (fnBody) return fnBody;
  }

  if (node.type === "arrow_function" || node.type === "function_expression") {
    return node.namedChild(node.namedChildCount - 1) || null;
  }

  return findChildByTypes(node, ["statement_block", "block", "compound_statement", "function_body"]);
}

function stripTypeArgsAndQualifier(raw) {
  if (!raw || typeof raw !== "string") return null;
  let cleaned = raw.trim();
  const ltIdx = cleaned.indexOf("<");
  if (ltIdx > 0) cleaned = cleaned.slice(0, ltIdx).trim();
  const parenIdx = cleaned.indexOf("(");
  if (parenIdx > 0) cleaned = cleaned.slice(0, parenIdx).trim();
  if (!cleaned) return null;
  const parts = cleaned.split(/[.\\::]+/).filter(Boolean);
  return parts[parts.length - 1] || cleaned;
}

/**
 * Extracts immediate base class name for classical OO inheritance across supported languages.
 * Go and Rust do not use classical inheritance and always return null here.
 */
function extractBaseClassName(node, lang) {
  if (!node) return null;

  if (lang === "javascript" || lang === "typescript" || lang === "tsx") {
    for (let i = 0; i < node.namedChildCount; i++) {
      const c = node.namedChild(i);
      if (c.type === "class_heritage") {
        for (let j = 0; j < c.namedChildCount; j++) {
          const ch = c.namedChild(j);
          if (ch.type === "extends_clause") {
            const target = ch.namedChild(0);
            if (target) return stripTypeArgsAndQualifier(target.text);
          } else if (
            ch.type === "identifier" ||
            ch.type === "type_identifier" ||
            ch.type === "member_expression" ||
            ch.type === "generic_type"
          ) {
            return stripTypeArgsAndQualifier(ch.text);
          }
        }
      }
    }
    return null;
  }

  if (lang === "python") {
    const argsNode = findChildByTypes(node, ["argument_list"]);
    if (!argsNode) return null;
    for (let i = 0; i < argsNode.namedChildCount; i++) {
      const ch = argsNode.namedChild(i);
      if (ch.type !== "keyword_argument") {
        return stripTypeArgsAndQualifier(ch.text);
      }
    }
    return null;
  }

  if (lang === "java") {
    const superNode = findChildByTypes(node, ["superclass"]);
    if (superNode) {
      const t = superNode.namedChild(0) || superNode;
      return stripTypeArgsAndQualifier(t.text);
    }
    return null;
  }

  if (lang === "c_sharp") {
    const baseList = findChildByTypes(node, ["base_list"]);
    if (baseList && baseList.namedChildCount > 0) {
      return stripTypeArgsAndQualifier(baseList.namedChild(0).text);
    }
    return null;
  }

  if (lang === "kotlin") {
    const specs = [];
    for (let i = 0; i < node.namedChildCount; i++) {
      const ch = node.namedChild(i);
      if (ch.type === "delegation_specifier") specs.push(ch);
    }
    for (const sp of specs) {
      const ctorInv = findChildByTypes(sp, ["constructor_invocation"]);
      if (ctorInv && ctorInv.namedChild(0)) {
        return stripTypeArgsAndQualifier(ctorInv.namedChild(0).text);
      }
    }
    if (specs.length > 0 && specs[0].namedChild(0)) {
      return stripTypeArgsAndQualifier(specs[0].namedChild(0).text);
    }
    return null;
  }

  if (lang === "php") {
    const baseClause = findChildByTypes(node, ["base_clause"]);
    if (baseClause && baseClause.namedChildCount > 0) {
      return stripTypeArgsAndQualifier(baseClause.namedChild(0).text);
    }
    return null;
  }

  if (lang === "swift") {
    for (let i = 0; i < node.namedChildCount; i++) {
      const ch = node.namedChild(i);
      if (ch.type === "inheritance_specifier" && ch.namedChildCount > 0) {
        return stripTypeArgsAndQualifier(ch.namedChild(0).text);
      }
    }
    return null;
  }

  if (lang === "cpp" || lang === "c") {
    const baseClause = findChildByTypes(node, ["base_class_clause"]);
    if (baseClause) {
      for (let i = 0; i < baseClause.namedChildCount; i++) {
        const ch = baseClause.namedChild(i);
        if (ch.type !== "access_specifier" && ch.type !== "virtual") {
          return stripTypeArgsAndQualifier(ch.text);
        }
      }
    }
    return null;
  }

  return null;
}

/**
 * Extracts class/struct/interface/impl scope name if `node` introduces one.
 */
function extractClassScopeInfo(node, lang) {
  if (!node) return null;
  const type = node.type;

  if (lang === "rust" && type === "impl_item") {
    const typeNode = node.childForFieldName("type") || findChildByTypes(node, ["type_identifier", "generic_type", "scoped_type_identifier"]);
    let scopeName = typeNode ? typeNode.text : "Impl";
    if (typeNode && typeNode.type === "generic_type") {
      const inner = typeNode.childForFieldName("type") || typeNode.namedChild(0);
      if (inner) scopeName = inner.text;
    }
    return { className: scopeName, kind: "impl", extendsName: null, registerClass: false };
  }

  if (
    type === "class_declaration" ||
    type === "class" ||
    type === "abstract_class_declaration" ||
    type === "class_definition" ||
    type === "class_specifier" ||
    type === "struct_specifier" ||
    type === "struct_declaration" ||
    type === "interface_declaration" ||
    type === "protocol_declaration" ||
    type === "object_declaration" ||
    type === "trait_declaration"
  ) {
    let nameNode = node.childForFieldName("name");
    if (!nameNode) {
      nameNode = findChildByTypes(node, ["type_identifier", "identifier", "simple_identifier", "name"]);
    }
    const className = nameNode ? nameNode.text : "AnonymousClass";
    const kind = type.includes("interface") || type.includes("protocol")
      ? "interface"
      : (type.includes("struct") ? "struct" : "class");
    const extendsName =
      kind === "class" || kind === "struct" ? extractBaseClassName(node, lang) : null;
    return { className, kind, extendsName, registerClass: true };
  }

  return null;
}

/**
 * Normalizes inline callback / anonymous function naming cleanly.
 */
function inferCallbackName(fnNode) {
  const nameNode = fnNode.childForFieldName("name");
  if (nameNode) return nameNode.text;

  const parent = fnNode.parent;
  if (parent && parent.type === "export_statement") {
    return "default";
  }

  const line = fnNode.startPosition.row + 1;
  const col = fnNode.startPosition.column;
  return `callback_L${line}_C${col}`;
}

/**
 * Extracts normalized function/method/callback descriptor across all 12 languages.
 * Returns null if the CST node is not a callable declaration.
 */
function extractCallableDescriptor(node, lang, parentScope = null, isExportedContext = false) {
  if (!node) return null;
  const type = node.type;
  const loc = nodeToSourceLocation(node);

  // 1. JavaScript / TypeScript / TSX
  if (lang === "javascript" || lang === "typescript" || lang === "tsx") {
    if (type === "method_definition") {
      const nameNode = node.childForFieldName("name") || node.namedChild(0);
      const name = nameNode ? nameNode.text : "method";
      let isAsync = node.text.startsWith("async");
      for (let i = 0; i < node.childCount; i++) {
        if (node.child(i).type === "async") {
          isAsync = true;
          break;
        }
      }
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind: "method",
        isAsync,
        isExported: false,
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }

    if (type === "function_declaration" || type === "generator_function_declaration") {
      const nameNode = node.childForFieldName("name") || node.namedChild(0);
      const isDefaultExportFn =
        node.parent &&
        node.parent.type === "export_statement" &&
        node.parent.text.startsWith("export default");
      const name = nameNode ? nameNode.text : (isDefaultExportFn ? "default" : "anonymous");
      const isAsync = node.text.startsWith("async");
      return {
        name,
        qualifiedName: name,
        className: null,
        kind: "function",
        isAsync,
        isExported: isExportedContext,
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }

    if (type === "variable_declarator") {
      const nameNode = node.childForFieldName("name") || node.namedChild(0);
      const valNode = node.childForFieldName("value") || node.namedChild(node.namedChildCount - 1);
      if (
        nameNode &&
        valNode &&
        (valNode.type === "arrow_function" ||
          valNode.type === "function_expression" ||
          valNode.type === "generator_function")
      ) {
        const name = nameNode.text;
        const isAsync = valNode.text.startsWith("async");
        return {
          name,
          qualifiedName: name,
          className: null,
          kind: "arrow",
          isAsync,
          isExported: isExportedContext,
          line: loc.startLine,
          endLine: loc.endLine,
          location: loc,
          functionNode: valNode,
          bodyNode: extractFunctionBodyNode(valNode, lang),
        };
      }
      return null;
    }

    // CJS assignments (`exports.handler = (req, res) => ...` / `module.exports.handler = ...`)
    if (type === "assignment_expression" && node.parent && node.parent.type === "expression_statement") {
      const leftNode = node.childForFieldName("left") || node.namedChild(0);
      const valNode = node.childForFieldName("right") || node.namedChild(1);
      if (
        leftNode &&
        leftNode.type === "member_expression" &&
        valNode &&
        (valNode.type === "arrow_function" ||
          valNode.type === "function_expression" ||
          valNode.type === "generator_function")
      ) {
        const objNode = leftNode.childForFieldName("object") || leftNode.namedChild(0);
        const propNode = leftNode.childForFieldName("property") || leftNode.namedChild(1);
        const objText = objNode ? objNode.text : "";
        if ((objText === "exports" || objText === "module.exports") && propNode && propNode.text) {
          const name = propNode.text;
          const isAsync = valNode.text.startsWith("async");
          return {
            name,
            qualifiedName: name,
            className: null,
            kind: valNode.type === "arrow_function" ? "arrow" : "function",
            isAsync,
            isExported: true,
            line: loc.startLine,
            endLine: loc.endLine,
            location: loc,
            functionNode: valNode,
            bodyNode: extractFunctionBodyNode(valNode, lang),
          };
        }
      }
    }

    // Inline callbacks / standalone arrow & function expressions (skip if already handled by variable_declarator or exports assignment)
    if (
      (type === "arrow_function" || type === "function_expression" || type === "generator_function") &&
      (!node.parent ||
        (node.parent.type !== "variable_declarator" &&
          !(
            node.parent.type === "assignment_expression" &&
            node.parent.parent &&
            node.parent.parent.type === "expression_statement" &&
            node.parent.childForFieldName("left")?.type === "member_expression" &&
            (node.parent.childForFieldName("left")?.childForFieldName("object")?.text === "exports" ||
              node.parent.childForFieldName("left")?.childForFieldName("object")?.text === "module.exports")
          )))
    ) {
      const name = inferCallbackName(node);
      const isAsync = node.text.startsWith("async");
      return {
        name,
        qualifiedName: name,
        className: parentScope,
        kind: type === "arrow_function" ? "arrow" : "function",
        isAsync,
        isExported: isExportedContext && node.parent?.type === "export_statement",
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }

    return null;
  }

  // 2. Python
  if (lang === "python") {
    if (type === "function_definition") {
      const nameNode = node.childForFieldName("name") || node.namedChild(0);
      const name = nameNode ? nameNode.text : "anonymous";
      const kind = parentScope ? "method" : "function";
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind,
        isAsync: node.text.startsWith("async "),
        isExported: false,
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 3. Java & Kotlin
  if (lang === "java" || lang === "kotlin") {
    if (type === "method_declaration" || type === "constructor_declaration" || type === "function_declaration") {
      const nameNode =
        node.childForFieldName("name") ||
        findChildByTypes(node, ["identifier", "simple_identifier"]);
      const name = nameNode ? nameNode.text : "method";
      const kind = parentScope ? "method" : "function";
      const overloadSig = lang === "java"
        ? extractOverloadSignature(node.childForFieldName("parameters"), lang)
        : null;
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind,
        isAsync: false,
        isExported: node.text.includes("public") || lang === "kotlin",
        ...(overloadSig ? { overloadSignature: overloadSig } : {}),
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 4. C & C++
  if (lang === "c" || lang === "cpp") {
    if (type === "function_definition") {
      const declarator = node.childForFieldName("declarator");
      const info = extractCDeclaratorInfo(declarator);
      const effectiveClass = info.className || parentScope;
      const kind = effectiveClass ? "method" : "function";
      const overloadSig = extractOverloadSignature(info.paramsNode, lang);
      return {
        name: info.name,
        qualifiedName: effectiveClass ? `${effectiveClass}.${info.name}` : info.name,
        className: effectiveClass,
        kind,
        isAsync: false,
        isExported: false,
        ...(overloadSig ? { overloadSignature: overloadSig } : {}),
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 5. C#
  if (lang === "c_sharp") {
    if (type === "method_declaration" || type === "constructor_declaration") {
      const nameNode = node.childForFieldName("name") || findChildByTypes(node, ["identifier"]);
      const name = nameNode ? nameNode.text : "method";
      const overloadSig = extractOverloadSignature(node.childForFieldName("parameters"), lang);
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind: "method",
        isAsync: node.text.includes("async"),
        isExported: node.text.includes("public"),
        ...(overloadSig ? { overloadSignature: overloadSig } : {}),
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 6. Go
  if (lang === "go") {
    if (type === "function_declaration" || type === "method_declaration") {
      const nameNode = node.childForFieldName("name") || findChildByTypes(node, ["identifier", "field_identifier"]);
      const name = nameNode ? nameNode.text : "func";
      const receiverType = type === "method_declaration" ? extractGoReceiverType(node) : null;
      const kind = type === "method_declaration" ? "method" : "function";
      return {
        name,
        qualifiedName: receiverType ? `${receiverType}.${name}` : name,
        className: receiverType,
        kind,
        isAsync: false,
        isExported: /^[A-Z]/.test(name),
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 7. Rust
  if (lang === "rust") {
    if (type === "function_item") {
      const nameNode = node.childForFieldName("name") || findChildByTypes(node, ["identifier"]);
      const name = nameNode ? nameNode.text : "fn";
      const kind = parentScope ? "method" : "function";
      const retNode = node.childForFieldName("return_type");
      let returnType = null;
      if (retNode) {
        const cleaned = stripTypeArgsAndQualifier(retNode.text.replace(/^->\s*/, ""));
        if (cleaned === "Self" && parentScope) {
          returnType = parentScope;
        } else if (cleaned && /^[A-Z]/.test(cleaned)) {
          returnType = cleaned;
        }
      }
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind,
        isAsync: node.text.includes("async fn"),
        isExported: node.text.startsWith("pub "),
        ...(returnType ? { returnType } : {}),
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  // 8. PHP & Swift
  if (lang === "php" || lang === "swift") {
    if (type === "function_definition" || type === "function_declaration" || type === "method_declaration") {
      const nameNode =
        node.childForFieldName("name") ||
        findChildByTypes(node, ["name", "simple_identifier", "identifier"]);
      const name = nameNode ? nameNode.text : "func";
      const kind = parentScope ? "method" : "function";
      return {
        name,
        qualifiedName: parentScope ? `${parentScope}.${name}` : name,
        className: parentScope,
        kind,
        isAsync: false,
        isExported: lang === "php" ? node.text.includes("public") : false,
        line: loc.startLine,
        endLine: loc.endLine,
        location: loc,
        functionNode: node,
        bodyNode: extractFunctionBodyNode(node, lang),
      };
    }
    return null;
  }

  return null;
}

/**
 * Universal Processor function for all supported repository languages.
 * 
 * @param {object} context
 * @param {string} context.content - File text content
 * @param {string} context.extension - File extension (e.g. '.go', '.rs', '.py')
 * @returns {Promise<object>} Normalized analysis structure
 */
async function processSourceCode(context) {
  const { content, extension, filename, originalName, relativePath } = context;
  const resolvedRelPath = relativePath || originalName || filename || "";
  const adapter = getAdapterForExtension(extension);

  if (!adapter) {
    return {
      processorId: "fallback-unsupported-processor",
      language: "Plain Text",
      languageSupported: false,
      supportStatus: "unsupported",
      parseSuccess: true,
      parseDiagnostics: [
        {
          severity: "info",
          message: `No dedicated parser registered for '${extension}'. Basic line metrics provided.`
        }
      ],
      structure: {
        imports: [],
        functions: [],
        classes: [],
        exports: []
      },
      symbols: [],
      extractedData: null
    };
  }

  let parseResult = null;
  let rootNode = null;
  let parseDiagnostics = [];
  let parseSuccess = true;
  let processingFailed = false;
  let secondaryPassFailed = false;

  const imports = [];
  const functions = [];
  const classes = [];
  const exportsList = [];
  const symbols = [];
  const calls = [];
  let callGraphHints = null;
  let detectedFrameworks = null;
  const controlFlowGraphs = [];
  const dataFlowGraphs = [];
  const taintAnalysis = [];
  const staticAnalysis = [];

  try {
    try {
      parseResult = await parseSource(content, adapter.grammarId);
      rootNode = parseResult.rootNode;
      parseDiagnostics = collectSyntaxErrors(rootNode);
      if (parseDiagnostics.length > 0) {
        parseSuccess = false;
      }
    } catch (err) {
      return {
        processorId: `tree-sitter-${adapter.grammarId}-processor`,
        language: adapter.languageName,
        languageSupported: true,
        supportStatus: "partial",
        processingFailed: true,
        parseSuccess: false,
        parseDiagnostics: [
          {
            severity: "error",
            message: `Parser exception in ${adapter.languageName}: ${err.message}`,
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
        symbols: [],
        calls: [],
        controlFlowGraphs: [],
        dataFlowGraphs: [],
        taintAnalysis: [],
        staticAnalysis: [],
        extractedData: null
      };
    }

  const lang = adapter.grammarId;

  /**
   * Records a normalized callable descriptor into both `functions` and `symbols`
   * using canonical identity (`name` + `qualifiedName` + `className` + `kind`).
   */
  function recordCallable(desc, suppressExportPush) {
    functions.push({
      name: desc.name,
      qualifiedName: desc.qualifiedName,
      className: desc.className,
      line: desc.line,
      endLine: desc.endLine,
      isAsync: desc.isAsync,
      isExported: desc.isExported,
      kind: desc.kind,
      ...(desc.overloadSignature ? { overloadSignature: desc.overloadSignature } : {}),
      ...(desc.returnType ? { returnType: desc.returnType } : {}),
      location: desc.location,
    });
    symbols.push({
      name: desc.name,
      qualifiedName: desc.qualifiedName,
      kind: desc.kind,
      className: desc.className,
      line: desc.line,
      location: desc.location,
      isAsync: desc.isAsync,
      isExported: desc.isExported,
    });
    if (
      desc.isExported &&
      !suppressExportPush &&
      (lang === "javascript" || lang === "typescript" || lang === "tsx") &&
      desc.name &&
      !desc.name.startsWith("callback_L")
    ) {
      exportsList.push({
        name: desc.name,
        line: desc.line,
        location: desc.location,
        isDefault: false,
      });
    }
  }

  /**
   * Traverses CST and applies language-specific structural extraction patterns.
   */
  function walk(node, isExportedContext = false, parentScope = null, suppressExportPush = false) {
    if (!node) return;

    const loc = nodeToSourceLocation(node);
    const type = node.type;

    // ==========================================
    // 1. JAVASCRIPT / TYPESCRIPT / TSX
    // ==========================================
    if (lang === "javascript" || lang === "typescript" || lang === "tsx") {
      if (type === "import_statement") {
        let sourcePath = "";
        const importedSymbols = [];
        const symbolBindings = [];
        for (let i = 0; i < node.namedChildCount; i++) {
          const c = node.namedChild(i);
          if (c.type === "string") {
            sourcePath = stripQuotes(c.text);
          } else if (c.type === "import_clause") {
            for (let j = 0; j < c.namedChildCount; j++) {
              const clauseChild = c.namedChild(j);
              if (clauseChild.type === "identifier") {
                importedSymbols.push(clauseChild.text);
                symbolBindings.push({
                  importedName: "default",
                  localName: clauseChild.text,
                  isDefault: true,
                });
              } else if (clauseChild.type === "named_imports") {
                for (let k = 0; k < clauseChild.namedChildCount; k++) {
                  const spec = clauseChild.namedChild(k);
                  if (spec.type === "import_specifier") {
                    const nameNode = spec.childForFieldName("name") || spec.namedChild(0);
                    const aliasNode = spec.childForFieldName("alias") || (spec.namedChildCount > 1 ? spec.namedChild(spec.namedChildCount - 1) : null);
                    if (nameNode) {
                      const importedName = nameNode.text;
                      const localName = aliasNode ? aliasNode.text : importedName;
                      importedSymbols.push(importedName);
                      symbolBindings.push({
                        importedName,
                        localName,
                        isDefault: importedName === "default",
                      });
                    }
                  }
                }
              } else if (clauseChild.type === "namespace_import") {
                const nsId = clauseChild.namedChild(clauseChild.namedChildCount - 1);
                if (nsId) {
                  importedSymbols.push(nsId.text);
                  symbolBindings.push({
                    importedName: "*",
                    localName: nsId.text,
                    isNamespace: true,
                  });
                }
              }
            }
          }
        }
        imports.push({
          source: sourcePath,
          importedSymbols,
          symbolBindings,
          isExternal: isExternalModule(sourcePath),
          line: loc.startLine,
          location: loc,
          importType: "es_import",
        });
        return;
      }

      if (type === "export_statement") {
        const sourceNode = node.childForFieldName("source");
        if (sourceNode) {
          const reexportSource = stripQuotes(sourceNode.text);
          const reexportSymbols = [];
          const reexportBindings = [];
          let hasExplicitClause = false;

          for (let i = 0; i < node.namedChildCount; i++) {
            const child = node.namedChild(i);
            if (child.type === "export_clause") {
              hasExplicitClause = true;
              for (let j = 0; j < child.namedChildCount; j++) {
                const spec = child.namedChild(j);
                if (spec.type === "export_specifier") {
                  const origNode = spec.childForFieldName("name") || spec.namedChild(0);
                  const aliasNode = spec.childForFieldName("alias") ||
                    (spec.namedChildCount > 1 ? spec.namedChild(spec.namedChildCount - 1) : origNode);
                  if (origNode && aliasNode) {
                    reexportSymbols.push(origNode.text);
                    reexportBindings.push({
                      importedName: origNode.text,
                      localName: aliasNode.text,
                      isDefault: origNode.text === "default",
                    });
                    exportsList.push({
                      name: aliasNode.text,
                      localName: origNode.text,
                      reexportFrom: reexportSource,
                      isReExport: true,
                      line: loc.startLine,
                      location: nodeToSourceLocation(spec),
                      isDefault: aliasNode.text === "default",
                    });
                  }
                }
              }
            } else if (child.type === "namespace_export") {
              hasExplicitClause = true;
              const nsId = child.namedChild(child.namedChildCount - 1);
              const nsName = nsId ? nsId.text : "*";
              reexportBindings.push({
                importedName: "*",
                localName: nsName,
                isNamespace: true,
              });
              exportsList.push({
                name: nsName,
                reexportFrom: reexportSource,
                isReExport: true,
                isNamespace: true,
                line: loc.startLine,
                location: loc,
                isDefault: false,
              });
            }
          }

          if (!hasExplicitClause) {
            reexportBindings.push({ importedName: "*", localName: "*", isNamespace: true });
            exportsList.push({
              name: "*",
              reexportFrom: reexportSource,
              isReExport: true,
              isWildcard: true,
              line: loc.startLine,
              location: loc,
              isDefault: false,
            });
          }

          imports.push({
            source: reexportSource,
            importedSymbols: reexportSymbols,
            symbolBindings: reexportBindings,
            isExternal: isExternalModule(reexportSource),
            line: loc.startLine,
            location: loc,
            importType: "es_reexport",
          });
          return;
        }

        const isDefault = node.text.startsWith("export default");
        for (let i = 0; i < node.namedChildCount; i++) {
          const child = node.namedChild(i);
          if (child.type === "export_clause") {
            for (let j = 0; j < child.namedChildCount; j++) {
              const spec = child.namedChild(j);
              if (spec.type === "export_specifier") {
                const localNode = spec.childForFieldName("name") || spec.namedChild(0);
                const exportedNode = spec.childForFieldName("alias") || spec.namedChild(spec.namedChildCount - 1);
                if (exportedNode) {
                  exportsList.push({
                    name: exportedNode.text,
                    localName: localNode ? localNode.text : exportedNode.text,
                    line: loc.startLine,
                    location: nodeToSourceLocation(spec),
                    isDefault: exportedNode.text === "default",
                  });
                }
              }
            }
          }
        }
        if (isDefault) {
          const defaultName = extractJsDefaultExportName(node);
          exportsList.push({
            name: defaultName,
            line: loc.startLine,
            location: loc,
            isDefault: true,
          });
        }
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), true, parentScope, isDefault);
        }
        return;
      }

      if (type === "class_declaration" || type === "class" || type === "abstract_class_declaration") {
        const nameNode = node.childForFieldName("name") || findChildByTypes(node, ["type_identifier", "identifier"]) || node.namedChild(0);
        const className = nameNode ? nameNode.text : "AnonymousClass";
        const extendsName = extractBaseClassName(node, lang);
        classes.push({
          name: className,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: isExportedContext,
          extends: extendsName,
          location: loc,
        });
        symbols.push({
          name: className,
          qualifiedName: className,
          kind: "class",
          line: loc.startLine,
          location: loc,
          extends: extendsName,
          isExported: isExportedContext,
        });
        if (isExportedContext && !suppressExportPush) {
          exportsList.push({ name: className, line: loc.startLine, location: loc, isDefault: false });
        }
        for (let i = 0; i < node.namedChildCount; i++) {
          if (node.namedChild(i).type === "class_body") {
            for (let j = 0; j < node.namedChild(i).namedChildCount; j++) {
              walk(node.namedChild(i).namedChild(j), false, className, false);
            }
          }
        }
        return;
      }

      if (type === "variable_declarator") {
        const desc = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
        if (desc) {
          recordCallable(desc, suppressExportPush);
          if (desc.bodyNode) {
            walk(desc.bodyNode, false, parentScope, false);
          }
          return;
        }

        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const valNode = node.childForFieldName("value") || node.namedChild(node.namedChildCount - 1);
        const exprNode = unwrapAwaitAndParens(valNode);
        if (nameNode && exprNode && exprNode.type === "call_expression") {
          const fn = exprNode.childForFieldName("function") || exprNode.namedChild(0);
          const args = exprNode.childForFieldName("arguments") || exprNode.namedChild(1);
          if (fn && args && args.namedChild(0)) {
            const src = extractStaticStringLiteral(args.namedChild(0));
            if (src) {
              if (fn.text === "require") {
                const boundSymbols = nameNode.type === "object_pattern"
                  ? extractRequireBindingSymbols(nameNode)
                  : (nameNode.type === "identifier" ? [nameNode.text] : []);
                const symbolBindings = extractRequireSymbolBindings(nameNode);
                imports.push({
                  source: src,
                  importedSymbols: boundSymbols,
                  symbolBindings,
                  isExternal: isExternalModule(src),
                  line: loc.startLine,
                  location: loc,
                  importType: "commonjs",
                });
                return;
              }
              if (fn.type === "import") {
                imports.push({
                  source: src,
                  importedSymbols: [],
                  symbolBindings: nameNode.type === "identifier"
                    ? [{ importedName: "*", localName: nameNode.text, isNamespace: true }]
                    : extractRequireSymbolBindings(nameNode),
                  isExternal: isExternalModule(src),
                  line: loc.startLine,
                  location: loc,
                  importType: "dynamic_import",
                });
                return;
              }
            }
          }
        }

        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, parentScope, false);
        }
        return;
      }

      if (type === "call_expression") {
        const fn = node.childForFieldName("function") || node.namedChild(0);
        const args = node.childForFieldName("arguments") || node.namedChild(1);
        if (fn && fn.type === "import" && args && args.namedChild(0)) {
          const src = extractStaticStringLiteral(args.namedChild(0));
          if (src) {
            imports.push({
              source: src,
              importedSymbols: [],
              symbolBindings: [],
              isExternal: isExternalModule(src),
              line: loc.startLine,
              location: loc,
              importType: "dynamic_import",
            });
          }
          for (let i = 0; i < node.namedChildCount; i++) {
            walk(node.namedChild(i), false, parentScope, false);
          }
          return;
        }
      }

      if (type === "assignment_expression") {
        const left = node.childForFieldName("left") || node.namedChild(0);
        const right = node.childForFieldName("right") || node.namedChild(1);
        if (left && right && left.type === "member_expression") {
          const obj = left.childForFieldName("object") || left.namedChild(0);
          const prop = left.childForFieldName("property") || left.namedChild(1);
          if (obj && prop && obj.text === "module" && prop.text === "exports") {
            if (right.type === "object") {
              for (let i = 0; i < right.namedChildCount; i++) {
                const entry = right.namedChild(i);
                if (entry.type === "shorthand_property_identifier") {
                  exportsList.push({
                    name: entry.text,
                    localName: entry.text,
                    line: nodeToSourceLocation(entry).startLine,
                    location: nodeToSourceLocation(entry),
                    isDefault: false,
                  });
                } else if (entry.type === "pair") {
                  const k = entry.childForFieldName("key") || entry.namedChild(0);
                  const v = entry.childForFieldName("value") || entry.namedChild(1);
                  if (k) {
                    const pairLocalName =
                      v && v.type === "identifier"
                        ? v.text
                        : v && (v.type === "arrow_function" || v.type === "function_expression" || v.type === "generator_function")
                          ? inferCallbackName(v)
                          : k.text;
                    exportsList.push({
                      name: k.text,
                      localName: pairLocalName,
                      line: nodeToSourceLocation(entry).startLine,
                      location: nodeToSourceLocation(entry),
                      isDefault: false,
                    });
                  }
                }
              }
            } else if (right.type === "identifier") {
              exportsList.push({
                name: right.text,
                localName: right.text,
                line: loc.startLine,
                location: loc,
                isDefault: true,
              });
            } else if (right.type === "call_expression") {
              const fnNode = right.childForFieldName("function") || right.namedChild(0);
              const argsNode = right.childForFieldName("arguments") || right.namedChild(1);
              if (fnNode && fnNode.text === "require" && argsNode && argsNode.namedChildCount > 0) {
                const reqSrc = extractStaticStringLiteral(argsNode.namedChild(0));
                if (reqSrc) {
                  exportsList.push({
                    name: "*",
                    localName: "*",
                    line: loc.startLine,
                    location: loc,
                    isDefault: true,
                    isWildcard: true,
                    reexportFrom: reqSrc,
                  });
                  imports.push({
                    source: reqSrc,
                    importedSymbols: ["*"],
                    symbolBindings: [{ importedName: "*", localName: "*", isNamespace: true }],
                    isExternal: isExternalModule(reqSrc),
                    line: loc.startLine,
                    location: loc,
                    importType: "commonjs",
                  });
                }
              }
            }
          } else if (obj && prop && (obj.text === "exports" || obj.text === "module.exports")) {
            const expLocal =
              right.type === "identifier"
                ? right.text
                : (right.type === "arrow_function" || right.type === "function_expression" || right.type === "generator_function")
                  ? prop.text
                  : prop.text;
            exportsList.push({
              name: prop.text,
              localName: expLocal,
              line: loc.startLine,
              location: loc,
              isDefault: false,
            });
          }
        }
      }

      if (type === "interface_declaration" || type === "type_alias_declaration" || type === "enum_declaration") {
        const idNode = node.childForFieldName("name") || node.namedChild(0);
        const name = idNode ? idNode.text : "Type";
        symbols.push({
          name,
          qualifiedName: name,
          kind: type.replace("_declaration", "").replace("_alias", ""),
          line: loc.startLine,
          location: loc,
          isExported: isExportedContext,
        });
        if (isExportedContext && !suppressExportPush) {
          exportsList.push({ name, line: loc.startLine, location: loc, isDefault: false });
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, suppressExportPush);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 2. PYTHON
    // ==========================================
    if (lang === "python") {
      if (type === "import_statement") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const c = node.namedChild(i);
          if (c.type === "dotted_name" || c.type === "aliased_import") {
            const nameNode = c.type === "aliased_import" ? (c.childForFieldName("name") || c.namedChild(0)) : c;
            const aliasNode = c.type === "aliased_import" ? (c.childForFieldName("alias") || c.namedChild(1)) : null;
            const modName = nameNode ? nameNode.text : c.text;
            const localAlias = aliasNode ? aliasNode.text : modName.split(".").pop();
            imports.push({
              source: modName,
              importedSymbols: [modName],
              symbolBindings: [{ importedName: "*", localName: localAlias, isNamespace: true }],
              isExternal: false,
              isLocalHint: true,
              line: loc.startLine,
              location: loc,
              importType: "python_import",
            });
          }
        }
        return;
      }

      if (type === "import_from_statement") {
        const modNode = node.childForFieldName("module_name") || node.namedChild(0);
        const modName = modNode ? modNode.text : "";
        const symbolsList = [];
        const symbolBindings = [];
        for (let i = 0; i < node.namedChildCount; i++) {
          const item = node.namedChild(i);
          if (modNode && (item.id === modNode.id || (item.startIndex === modNode.startIndex && item.endIndex === modNode.endIndex))) {
            continue;
          }
          if (item.type === "relative_import") continue;
          if (item.type === "wildcard_import") {
            symbolBindings.push({ importedName: "*", localName: "*", isNamespace: true });
          } else if (item.type === "aliased_import") {
            const origNode = item.childForFieldName("name") || item.namedChild(0);
            const aliasNode = item.childForFieldName("alias") || item.namedChild(1);
            if (origNode) {
              symbolsList.push(origNode.text);
              symbolBindings.push({
                importedName: origNode.text,
                localName: aliasNode ? aliasNode.text : origNode.text,
              });
            }
          } else {
            symbolsList.push(item.text);
            symbolBindings.push({ importedName: item.text, localName: item.text });
          }
        }
        imports.push({
          source: modName,
          importedSymbols: symbolsList,
          symbolBindings,
          isExternal: false,
          isLocalHint: true,
          line: loc.startLine,
          location: loc,
          importType: "python_from",
        });
        return;
      }

      if (type === "class_definition") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const className = nameNode ? nameNode.text : "AnonymousClass";
        let superclassName = null;
        for (let i = 0; i < node.namedChildCount; i++) {
          const c = node.namedChild(i);
          if (c.type === "argument_list" && c.namedChild(0)) {
            superclassName = c.namedChild(0).text;
          }
        }
        classes.push({
          name: className,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: false,
          extends: superclassName,
          location: loc,
        });
        symbols.push({
          name: className,
          qualifiedName: className,
          kind: "class",
          line: loc.startLine,
          location: loc,
          extends: superclassName,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          if (node.namedChild(i).type === "block") {
            for (let j = 0; j < node.namedChild(i).namedChildCount; j++) {
              walk(node.namedChild(i).namedChild(j), false, className, false);
            }
          }
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 3. JAVA & KOTLIN
    // ==========================================
    if (lang === "java" || lang === "kotlin") {
      if (type === "package_declaration" || type === "package_header") {
        const pkgName = node.namedChild(0)?.text || "";
        symbols.push({
          name: pkgName,
          qualifiedName: pkgName,
          kind: "package",
          line: loc.startLine,
          location: loc,
        });
        return;
      }

      if (type === "import_declaration" || type === "import_header") {
        const pathNode = node.namedChild(0);
        const basePath = pathNode ? pathNode.text : "";
        const hasWildcard = !!findChildByTypes(node, ["asterisk", "wildcard_import"]);
        const aliasNode = findChildByTypes(node, ["import_alias"]);
        const aliasId = aliasNode ? (aliasNode.namedChild(0)?.text || null) : null;
        const importPath = hasWildcard && !basePath.endsWith(".*") ? `${basePath}.*` : basePath;
        const segments = basePath.split(".");
        const symName = hasWildcard ? "*" : (segments[segments.length - 1] || basePath);
        const localName = aliasId || symName;

        imports.push({
          source: importPath,
          importedSymbols: hasWildcard ? [] : [symName],
          symbolBindings: [
            hasWildcard
              ? { importedName: "*", localName: "*", isNamespace: true }
              : { importedName: symName, localName },
          ],
          isExternal: false,
          isLocalHint: true,
          line: loc.startLine,
          location: loc,
          importType: `${lang}_import`,
        });
        return;
      }

      if (type === "import_list") {
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, parentScope, false);
        }
        return;
      }

      const classScope = extractClassScopeInfo(node, lang);
      if (classScope && classScope.registerClass) {
        classes.push({
          name: classScope.className,
          kind: classScope.kind,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: node.text.includes("public") || lang === "kotlin",
          extends: classScope.extendsName,
          location: loc,
        });
        symbols.push({
          name: classScope.className,
          qualifiedName: classScope.className,
          kind: classScope.kind,
          line: loc.startLine,
          extends: classScope.extendsName,
          location: loc,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, classScope.className, false);
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 4. C & C++
    // ==========================================
    if (lang === "c" || lang === "cpp") {
      if (type === "preproc_include") {
        const pathNode = node.childForFieldName("path") || node.namedChild(0);
        const isSystemHeader = pathNode && pathNode.type === "system_lib_string";
        const incPath = pathNode ? stripQuotes(pathNode.text) : "";
        imports.push({
          source: incPath,
          importedSymbols: [incPath],
          symbolBindings: [{ importedName: "*", localName: incPath, isNamespace: true }],
          isExternal: !!isSystemHeader,
          isLocalHint: !isSystemHeader,
          line: loc.startLine,
          location: loc,
          importType: "c_include",
        });
        return;
      }

      const classScope = extractClassScopeInfo(node, lang);
      if (classScope && classScope.registerClass) {
        classes.push({
          name: classScope.className,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: false,
          extends: classScope.extendsName,
          location: loc,
        });
        symbols.push({
          name: classScope.className,
          qualifiedName: classScope.className,
          kind: classScope.kind,
          line: loc.startLine,
          extends: classScope.extendsName,
          location: loc,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, classScope.className, false);
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 5. C#
    // ==========================================
    if (lang === "c_sharp") {
      if (type === "using_directive") {
        const aliasWrapper = findChildByTypes(node, ["name_equals"]);
        const targetNode = node.namedChild(node.namedChildCount - 1);
        const usingPath = targetNode ? targetNode.text : "";
        const aliasName = aliasWrapper ? (aliasWrapper.namedChild(0)?.text || null) : null;
        const segments = usingPath.split(".");
        const lastSeg = segments[segments.length - 1] || usingPath;
        imports.push({
          source: usingPath,
          importedSymbols: aliasName ? [lastSeg] : [usingPath],
          symbolBindings: aliasName
            ? [{ importedName: lastSeg, localName: aliasName }]
            : [{ importedName: "*", localName: lastSeg, isNamespace: true }],
          isExternal: false,
          isLocalHint: true,
          line: loc.startLine,
          location: loc,
          importType: "csharp_using",
        });
        return;
      }

      if (type === "namespace_declaration") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const nsName = nameNode ? nameNode.text : "";
        symbols.push({
          name: nsName,
          qualifiedName: nsName,
          kind: "namespace",
          line: loc.startLine,
          location: loc,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, nsName, false);
        }
        return;
      }

      const classScope = extractClassScopeInfo(node, lang);
      if (classScope && classScope.registerClass) {
        classes.push({
          name: classScope.className,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: node.text.includes("public"),
          extends: classScope.extendsName,
          location: loc,
        });
        symbols.push({
          name: classScope.className,
          qualifiedName: classScope.className,
          kind: classScope.kind,
          line: loc.startLine,
          extends: classScope.extendsName,
          location: loc,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, classScope.className, false);
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 6. GO
    // ==========================================
    if (lang === "go") {
      if (type === "package_clause") {
        const pkgName = node.namedChild(0)?.text || "";
        symbols.push({
          name: pkgName,
          qualifiedName: pkgName,
          kind: "package",
          line: loc.startLine,
          location: loc,
        });
        return;
      }

      if (type === "import_declaration") {
        function collectGoImports(n) {
          for (let i = 0; i < n.namedChildCount; i++) {
            const child = n.namedChild(i);
            if (child.type === "import_spec") {
              const p = child.childForFieldName("path") || child.namedChild(0);
              const aliasNode = child.childForFieldName("name");
              const src = p ? stripQuotes(p.text) : "";
              const pkgBase = src.split("/").pop() || src;
              const localAlias = aliasNode ? aliasNode.text : pkgBase;
              imports.push({
                source: src,
                importedSymbols: [localAlias],
                symbolBindings: [{ importedName: "*", localName: localAlias, isNamespace: true }],
                isExternal: false,
                isLocalHint: true,
                line: nodeToSourceLocation(child).startLine,
                location: nodeToSourceLocation(child),
                importType: "go_import",
              });
            } else if (child.type === "import_spec_list") {
              collectGoImports(child);
            }
          }
        }
        collectGoImports(node);
        return;
      }

      if (type === "type_declaration") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const spec = node.namedChild(i);
          if (spec.type === "type_spec") {
            const nameNode = spec.childForFieldName("name") || spec.namedChild(0);
            const typeName = nameNode ? nameNode.text : "Type";
            const typeDef = spec.childForFieldName("type") || spec.namedChild(1);
            const isStructOrIface = typeDef?.type === "struct_type" || typeDef?.type === "interface_type";
            if (isStructOrIface) {
              classes.push({
                name: typeName,
                line: loc.startLine,
                endLine: loc.endLine,
                isExported: /^[A-Z]/.test(typeName),
                extends: null,
                location: loc,
              });
            }
            symbols.push({
              name: typeName,
              qualifiedName: typeName,
              kind: typeDef?.type === "interface_type" ? "interface" : "struct",
              line: loc.startLine,
              location: loc,
              isExported: /^[A-Z]/.test(typeName),
            });
          }
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 7. RUST
    // ==========================================
    if (lang === "rust") {
      if (type === "use_declaration") {
        const tree = node.childForFieldName("argument") || node.namedChild(0);
        const specs = extractRustUseSpecs(tree);
        for (const sp of specs) {
          imports.push({
            source: sp.source,
            importedSymbols: sp.importedSymbols,
            symbolBindings: sp.symbolBindings,
            isExternal: !sp.source.startsWith("crate::") && !sp.source.startsWith("super::") && !sp.source.startsWith("self::"),
            isLocalHint: sp.source.startsWith("crate::") || sp.source.startsWith("super::") || sp.source.startsWith("self::"),
            line: loc.startLine,
            location: loc,
            importType: "rust_use",
          });
        }
        return;
      }

      if (type === "mod_item") {
        const modNameNode = node.childForFieldName("name") || findChildByTypes(node, ["identifier"]);
        const bodyNode = node.childForFieldName("body") || findChildByTypes(node, ["declaration_list"]);
        if (modNameNode && !bodyNode) {
          const modName = modNameNode.text;
          imports.push({
            source: `mod::${modName}`,
            importedSymbols: [modName],
            symbolBindings: [{ importedName: "*", localName: modName, isNamespace: true }],
            isExternal: false,
            isLocalHint: true,
            line: loc.startLine,
            location: loc,
            importType: "rust_mod",
          });
          return;
        }
      }

      if (type === "struct_item" || type === "trait_item" || type === "enum_item") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const itemName = nameNode ? nameNode.text : "Item";
        const isExported = node.text.startsWith("pub ");
        const itemKind = type.replace("_item", "");
        classes.push({
          name: itemName,
          kind: itemKind,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported,
          extends: null,
          location: loc,
        });
        symbols.push({
          name: itemName,
          qualifiedName: itemName,
          kind: type.replace("_item", ""),
          line: loc.startLine,
          location: loc,
          isExported,
        });
        return;
      }

      if (type === "impl_item") {
        const classScope = extractClassScopeInfo(node, lang);
        const scopeName = classScope ? classScope.className : parentScope;
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, scopeName, false);
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // ==========================================
    // 8. PHP & SWIFT
    // ==========================================
    if (lang === "php" || lang === "swift") {
      if (lang === "php" && type === "namespace_definition") {
        const nsNode = node.childForFieldName("name") || node.namedChild(0);
        const nsName = nsNode ? nsNode.text : "";
        if (nsName) {
          symbols.push({
            name: nsName,
            qualifiedName: nsName,
            kind: "namespace",
            line: loc.startLine,
            location: loc,
          });
        }
      }

      if (lang === "php" && type === "namespace_use_declaration") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const clause = node.namedChild(i);
          if (clause.type === "namespace_use_clause") {
            const qNode = findChildByTypes(clause, ["qualified_name", "name"]) || clause.namedChild(0);
            const aliasClause = findChildByTypes(clause, ["namespace_aliasing_clause"]);
            const aliasNode = aliasClause ? (findChildByTypes(aliasClause, ["name"]) || aliasClause.namedChild(0)) : null;
            const fullNs = qNode ? qNode.text : "";
            const parts = fullNs.split("\\").filter(Boolean);
            const symName = parts[parts.length - 1] || fullNs;
            const localName = aliasNode ? aliasNode.text : symName;
            if (fullNs) {
              imports.push({
                source: fullNs,
                importedSymbols: [symName],
                symbolBindings: [{ importedName: symName, localName }],
                isExternal: false,
                isLocalHint: true,
                line: nodeToSourceLocation(clause).startLine,
                location: nodeToSourceLocation(clause),
                importType: "php_use",
              });
            }
          }
        }
        return;
      }

      if (lang === "swift" && type === "import_declaration") {
        const p = node.namedChild(0);
        const src = p ? p.text : "";
        imports.push({
          source: src,
          importedSymbols: [src],
          symbolBindings: [{ importedName: "*", localName: src, isNamespace: true }],
          isExternal: false,
          isLocalHint: true,
          line: loc.startLine,
          location: loc,
          importType: "swift_import",
        });
        return;
      }

      if (
        lang === "php" &&
        (type === "require_expression" ||
          type === "require_once_expression" ||
          type === "include_expression" ||
          type === "include_once_expression")
      ) {
        const src = extractPhpRequirePath(node, stripQuotes);
        if (src) {
          imports.push({
            source: src,
            importedSymbols: [src],
            symbolBindings: [{ importedName: "*", localName: src, isNamespace: true }],
            isExternal: false,
            isLocalHint: true,
            line: loc.startLine,
            location: loc,
            importType: "php_require",
          });
        }
        return;
      }

      const classScope = extractClassScopeInfo(node, lang);
      if (classScope && classScope.registerClass) {
        classes.push({
          name: classScope.className,
          line: loc.startLine,
          endLine: loc.endLine,
          isExported: false,
          extends: classScope.extendsName,
          location: loc,
        });
        symbols.push({
          name: classScope.className,
          qualifiedName: classScope.className,
          kind: classScope.kind,
          line: loc.startLine,
          extends: classScope.extendsName,
          location: loc,
        });
        for (let i = 0; i < node.namedChildCount; i++) {
          walk(node.namedChild(i), false, classScope.className, false);
        }
        return;
      }

      const callable = extractCallableDescriptor(node, lang, parentScope, isExportedContext);
      if (callable) {
        recordCallable(callable, true);
        if (callable.bodyNode) {
          walk(callable.bodyNode, false, callable.className || parentScope, false);
        }
        return;
      }
    }

    // Default: recurse into children
    for (let i = 0; i < node.namedChildCount; i++) {
      walk(node.namedChild(i), isExportedContext, parentScope, suppressExportPush);
    }
  }

  try {
    walk(rootNode);
  } catch (walkErr) {
    processingFailed = true;
    parseSuccess = false;
    parseDiagnostics.push({
      severity: "error",
      message: `Structural extraction failed in ${adapter.languageName}: ${walkErr.message}`,
      line: 1,
      column: 0
    });
  }

  const { extractCallSitesFromCst, extractCallGraphHintsFromCst } = require("../services/callGraphService");
  const { buildFunctionCfg } = require("../services/controlFlowService");
  const { buildFunctionDataFlowGraph } = require("../services/dataFlowService");
  const { analyzeFunctionTaint, nodeSpanKey } = require("../services/taintAnalysisService");
  const { analyzeFunctionStatic } = require("../services/staticAnalysisService");
  const { getDefaultRegistry } = require("../security/registry");

  const securityRegistry = getDefaultRegistry();

  const FRAMEWORK_LANGUAGE_MAP = {
    express: new Set(["javascript", "typescript", "tsx"]),
    "react-next": new Set(["javascript", "typescript", "tsx"]),
    "python-web": new Set(["python"]),
    spring: new Set(["java", "kotlin"]),
    aspnet: new Set(["c_sharp", "csharp"]),
    "go-web": new Set(["go"]),
    "rust-web": new Set(["rust"]),
    laravel: new Set(["php"]),
  };

  function isFrameworkAllowedForLanguage(fwId, languageName) {
    if (!languageName) return true;
    const allowed = FRAMEWORK_LANGUAGE_MAP[fwId];
    if (!allowed) return true;
    return allowed.has(String(languageName).toLowerCase());
  }

  function detectFileFrameworks(fileImportsList, rootAst, languageName = "") {
    const fwIds = new Set();
    const packs = securityRegistry.getFrameworkPacks();
    const importStrings = [];
    for (const imp of fileImportsList || []) {
      if (imp.source) importStrings.push(String(imp.source).toLowerCase());
      if (imp.module) importStrings.push(String(imp.module).toLowerCase());
      if (imp.packageName) importStrings.push(String(imp.packageName).toLowerCase());
    }
    const headerText = rootAst && rootAst.text ? rootAst.text.slice(0, 4000) : "";

    for (const fw of packs) {
      if (!isFrameworkAllowedForLanguage(fw.id, languageName)) continue;
      const candidates = [...(fw.imports || []), ...(fw.packages || [])];
      let matched = false;
      for (const pat of candidates) {
        const pLower = String(pat).toLowerCase();
        if (importStrings.some((s) => s === pLower || s.startsWith(`${pLower}/`) || s.startsWith(`${pLower}.`) || s.includes(`/${pLower}`))) {
          matched = true;
          break;
        }
      }
      if (!matched && fw.id === "express" && /\b(?:app|router|fastify|server)\.(get|post|put|patch|delete|all|use)\s*\(/.test(headerText)) {
        matched = true;
      }
      if (!matched && fw.id === "react-next" && /\bNextRequest\b/.test(headerText)) {
        matched = true;
      }
      if (!matched && fw.id === "python-web" && /@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\b/.test(headerText)) {
        matched = true;
      }
      if (!matched && fw.id === "spring" && /@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|RequestParam|PathVariable|RequestBody)\b/.test(headerText)) {
        matched = true;
      }
      if (!matched && fw.id === "aspnet" && /\[(?:HttpGet|HttpPost|FromQuery|FromBody|FromRoute|ApiController)\b/.test(headerText)) {
        matched = true;
      }
      if (matched) fwIds.add(fw.id);
    }
    return fwIds.size > 0 ? fwIds : null;
  }

  function findFunctionParamsNode(functionNode) {
    if (!functionNode) return null;
    const byField =
      functionNode.childForFieldName("parameters") ||
      functionNode.childForFieldName("parameter");
    if (byField) return byField;
    for (let i = 0; i < functionNode.namedChildCount; i++) {
      const ch = functionNode.namedChild(i);
      if (
        ch &&
        (ch.type === "function_value_parameters" ||
          ch.type === "formal_parameters" ||
          ch.type === "parameters" ||
          ch.type === "parameter_list")
      ) {
        return ch;
      }
    }
    return null;
  }

  function detectEntrypointSpec(desc, functionNode, grammarId, frameworksSet) {
    const entryRules = securityRegistry.getRules(grammarId, "entrypoint", frameworksSet);
    if (!entryRules || entryRules.length === 0 || !functionNode) return null;

    for (const rule of entryRules) {
      const m = rule.match || {};
      // 1. Callback route handler: app.get('/path', (req, res) => { ... })
      if (m.routeReceivers.length > 0 && m.routeMethods.length > 0) {
        const p = functionNode.parent;
        if (p && (p.type === "arguments" || p.type === "argument_list") && p.parent && p.parent.type === "call_expression") {
          const fnNode = p.parent.childForFieldName("function") || p.parent.namedChild(0);
          if (fnNode && fnNode.type === "member_expression") {
            const obj = fnNode.childForFieldName("object") || fnNode.namedChild(0);
            const prop = fnNode.childForFieldName("property") || fnNode.namedChild(1);
            const objName = obj ? obj.text.toLowerCase() : "";
            const propName = prop ? prop.text.toLowerCase() : "";
            const recvOk = m.routeReceivers.some((r) => objName === r.toLowerCase() || objName.endsWith(`.${r.toLowerCase()}`));
            const methOk = m.routeMethods.some((rm) => propName === rm.toLowerCase());
            if (recvOk && methOk) {
              return {
                ruleId: rule.id,
                framework: rule.framework,
                category: rule.category,
                sourceType: rule.sourceType,
                taintedParamIndices: m.taintedParamIndices,
                responseParamIndex: m.responseParamIndex,
              };
            }
          }
        }
      }

      // 2. Decorated route handler (Python Flask/FastAPI/Django)
      if (m.decorators.length > 0 && functionNode.parent && functionNode.parent.type === "decorated_definition") {
        const parentDec = functionNode.parent;
        for (let i = 0; i < parentDec.namedChildCount; i++) {
          const ch = parentDec.namedChild(i);
          if (ch.type === "decorator") {
            const decText = ch.text || "";
            if (m.decorators.some((d) => new RegExp(`(?:^|\\.)\\s*${d}\\s*(?:\\(|$)`).test(decText.replace(/^@/, "")))) {
              const taintedIndices = new Set(m.taintedParamIndices || []);
              // Also seed any parameter explicitly typed with Request/WebSocket or Query/Path/Body default
              const paramsNode = findFunctionParamsNode(functionNode);
              if (paramsNode) {
                let pIdx = 0;
                for (let k = 0; k < paramsNode.namedChildCount; k++) {
                  const p = paramsNode.namedChild(k);
                  if (!p || p.type === "comment") continue;
                  const pTxt = p.text || "";
                  if (/\b(?:Request|WebSocket|Query|Path|Body|Header|Cookie|Form)\b/.test(pTxt)) {
                    taintedIndices.add(pIdx);
                  }
                  // If param 0 is clearly a dependency-injected DB session, skip seeding it when another HTTP param matches
                  if (pIdx === 0 && /:\s*Session\b|Depends\s*\(/.test(pTxt) && taintedIndices.size > 1) {
                    taintedIndices.delete(0);
                  }
                  pIdx++;
                }
              }
              return {
                ruleId: rule.id,
                framework: rule.framework,
                category: rule.category,
                sourceType: rule.sourceType,
                taintedParamIndices: Array.from(taintedIndices),
                responseParamIndex: m.responseParamIndex,
              };
            }
          }
        }
      }

      // 3. Annotated parameters (@RequestParam, @PathVariable, [FromQuery], etc.)
      if (m.paramAnnotations.length > 0) {
        const paramsNode = findFunctionParamsNode(functionNode);
        if (paramsNode) {
          const taintedIndices = [];
          let paramIdx = 0;
          let pendingModifierText = "";
          for (let i = 0; i < paramsNode.namedChildCount; i++) {
            const p = paramsNode.namedChild(i);
            if (!p || p.type === "comment") continue;
            if (p.type === "parameter_modifiers" || p.type === "modifiers" || p.type === "annotation") {
              pendingModifierText = pendingModifierText ? `${pendingModifierText} ${p.text || ""}` : (p.text || "");
              continue;
            }
            if (p.type === "formal_parameter" || p.type === "parameter" || p.type === "function_value_parameter" || p.type === "spread_parameter") {
              const pText = `${pendingModifierText} ${p.text || ""}`.trim();
              pendingModifierText = "";
              if (m.paramAnnotations.some((ann) => new RegExp(`(?:@|\\[)\\s*${ann}\\b`).test(pText))) {
                taintedIndices.push(paramIdx);
              }
              paramIdx++;
            } else {
              pendingModifierText = "";
            }
          }
          if (taintedIndices.length > 0) {
            return {
              ruleId: rule.id,
              framework: rule.framework,
              category: rule.category,
              sourceType: rule.sourceType,
              taintedParamIndices: taintedIndices,
              responseParamIndex: m.responseParamIndex,
            };
          }
        }
      }

      // 4. Typed HTTP request parameter types (`NextRequest`, `Request`, etc. without guessing untyped params)
      if (m.paramTypeNames.length > 0) {
        const paramsNode = findFunctionParamsNode(functionNode);
        if (paramsNode) {
          const taintedIndices = [];
          let paramIdx = 0;
          for (let i = 0; i < paramsNode.namedChildCount; i++) {
            const p = paramsNode.namedChild(i);
            if (!p || p.type === "comment") continue;
            if (
              p.type === "required_parameter" ||
              p.type === "optional_parameter" ||
              p.type === "formal_parameter" ||
              p.type === "parameter" ||
              p.type === "function_value_parameter" ||
              p.type === "parameter_declaration"
            ) {
              let typeNode = p.childForFieldName("type");
              if (!typeNode) {
                for (let k = 0; k < p.namedChildCount; k++) {
                  const ch = p.namedChild(k);
                  if (ch && (ch.type === "type_annotation" || ch.type === "type_identifier" || ch.type === "user_type" || ch.type === "generic_type")) {
                    typeNode = ch;
                    break;
                  }
                }
              }
              if (typeNode) {
                const rawType = typeNode.text.replace(/^:\s*/, "").trim();
                const baseType = rawType.split(/[<\[\]\s|&]+/).find(Boolean) || "";
                const shortType = baseType.split(".").pop();
                if (m.paramTypeNames.includes(baseType) || m.paramTypeNames.includes(shortType)) {
                  taintedIndices.push(paramIdx);
                }
              }
              paramIdx++;
            }
          }
          if (taintedIndices.length > 0) {
            return {
              ruleId: rule.id,
              framework: rule.framework,
              category: rule.category,
              sourceType: rule.sourceType,
              taintedParamIndices: taintedIndices,
              responseParamIndex: m.responseParamIndex,
            };
          }
        }
      }
    }
    return null;
  }

  detectedFrameworks = detectFileFrameworks(imports, rootNode, lang);
  const exportedNameSet = new Set(exportsList.map((e) => e.name).filter(Boolean));
  const capturedSnapshotsBySpan = new Map();

  try {
    const cstCalls = extractCallSitesFromCst(rootNode, adapter.grammarId);
    calls.push(...cstCalls);
    callGraphHints = extractCallGraphHintsFromCst(rootNode, adapter.grammarId);
  } catch (callErr) {
    secondaryPassFailed = true;
    parseSuccess = false;
    parseDiagnostics.push({
      severity: "error",
      message: `Call site extraction failed in ${adapter.languageName}: ${callErr.message}`,
      line: 1,
      column: 0
    });
  }

  // Extract CFGs, DFGs, Taint Analysis, and Static Analysis for each function/method in this file
  function extractCfgs(node, parentScope = null) {
    if (!node) return;

    let currentScope = parentScope;
    const classScope = extractClassScopeInfo(node, lang);
    if (classScope) {
      currentScope = classScope.className;
    }

    const desc = extractCallableDescriptor(node, lang, currentScope, false);
    if (desc && desc.bodyNode) {
      const fnSymbolId = createSymbolId(filename || "file", desc.kind, desc.qualifiedName, desc.line);
      const cfg = buildFunctionCfg({
        functionSymbolId: fnSymbolId,
        functionName: desc.qualifiedName,
        fileId: filename || "",
        relativePath: resolvedRelPath,
        bodyNode: desc.bodyNode,
        grammarId: adapter.grammarId,
      });
      controlFlowGraphs.push(cfg);

      const dfg = buildFunctionDataFlowGraph({
        functionSymbolId: fnSymbolId,
        functionName: desc.qualifiedName,
        fileId: filename || "",
        relativePath: resolvedRelPath,
        functionNode: desc.functionNode,
        cfg,
        grammarId: adapter.grammarId,
      });
      dataFlowGraphs.push(dfg);

      const spanKey = nodeSpanKey(desc.functionNode);
      const capturedTaint = capturedSnapshotsBySpan.get(spanKey) || null;
      const entrypointSpec = detectEntrypointSpec(desc, desc.functionNode, adapter.grammarId, detectedFrameworks);
      const isExportedFn = Boolean(
        desc.isExported ||
        exportedNameSet.has(desc.name) ||
        exportedNameSet.has(desc.qualifiedName)
      );

      const taint = analyzeFunctionTaint({
        functionSymbolId: fnSymbolId,
        functionName: desc.qualifiedName,
        fileId: filename || "",
        relativePath: resolvedRelPath,
        functionNode: desc.functionNode,
        cfg,
        dfg,
        grammarId: adapter.grammarId,
        fileImports: imports,
        activeFrameworks: detectedFrameworks,
        capturedTaint,
        entrypointSpec,
        isExported: isExportedFn,
      });
      if (taint && taint.capturedSnapshots instanceof Map) {
        for (const [k, snap] of taint.capturedSnapshots.entries()) {
          capturedSnapshotsBySpan.set(k, snap);
        }
        delete taint.capturedSnapshots;
      }
      taintAnalysis.push(taint);

      const staticRes = analyzeFunctionStatic({
        functionSymbolId: fnSymbolId,
        functionName: desc.qualifiedName,
        fileId: filename || "",
        relativePath: resolvedRelPath,
        functionNode: desc.functionNode,
        cfg,
        dfg,
        taintResult: taint,
        grammarId: adapter.grammarId,
        language: adapter.languageName,
      });
      staticAnalysis.push(staticRes);
    }

    const childScope = desc ? (desc.className || currentScope) : currentScope;
    for (let i = 0; i < node.namedChildCount; i++) {
      extractCfgs(node.namedChild(i), childScope);
    }
  }

  try {
    // Analyze top-level module statements first so closures inside top-level scripts can capture module bindings
    const moduleTaint = analyzeFunctionTaint({
      functionSymbolId: createSymbolId(filename || "file", "module", "(module-top-level)", 1),
      functionName: "(module-top-level)",
      fileId: filename || "",
      relativePath: resolvedRelPath,
      functionNode: rootNode,
      cfg: null,
      dfg: null,
      grammarId: adapter.grammarId,
      fileImports: imports,
      activeFrameworks: detectedFrameworks,
      isTopLevelModule: true,
    });
    if (moduleTaint && moduleTaint.capturedSnapshots instanceof Map) {
      for (const [k, snap] of moduleTaint.capturedSnapshots.entries()) {
        capturedSnapshotsBySpan.set(k, snap);
      }
      delete moduleTaint.capturedSnapshots;
    }

    extractCfgs(rootNode);

    if (
      moduleTaint &&
      (moduleTaint.findings.length > 0 ||
        moduleTaint.sources.length > 0 ||
        moduleTaint.sinks.length > 0 ||
        (moduleTaint.taintSummary &&
          moduleTaint.taintSummary.outboundCalls &&
          moduleTaint.taintSummary.outboundCalls.length > 0))
    ) {
      taintAnalysis.push(moduleTaint);
    }
  } catch (cfgErr) {
    secondaryPassFailed = true;
    parseSuccess = false;
    parseDiagnostics.push({
      severity: "error",
      message: `Flow/static analysis pass failed in ${adapter.languageName}: ${cfgErr.message}`,
      line: 1,
      column: 0
    });
  }
  } finally {
    releaseParseResources(parseResult);
  }

  return {
    processorId: `tree-sitter-${adapter.grammarId}-processor`,
    language: adapter.languageName,
    languageSupported: true,
    supportStatus: adapter.supportStatus,
    processingFailed,
    secondaryPassFailed,
    parseSuccess,
    parseDiagnostics,
    structure: {
      imports,
      functions,
      classes,
      exports: exportsList
    },
    symbols,
    calls,
    controlFlowGraphs,
    dataFlowGraphs,
    taintAnalysis,
    staticAnalysis,
    metadata: (callGraphHints || detectedFrameworks)
      ? {
          ...(callGraphHints ? { callGraphHints } : {}),
          ...(detectedFrameworks ? { detectedFrameworks: Array.from(detectedFrameworks) } : {}),
        }
      : null,
    extractedData: null
  };
}

module.exports = {
  processSourceCode
};
