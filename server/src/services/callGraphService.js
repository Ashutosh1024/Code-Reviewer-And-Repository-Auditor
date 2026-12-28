/**
 * @file callGraphService.js
 * Repository Intelligence Engine - Step 8: Function Call Graph & Call Relationships
 * 
 * Provides:
 * 1. Extraction and resolution of function call expressions across files and within the same file.
 * 2. Links callers to callees using symbol inventory and resolved dependency graph.
 * 3. Classifies calls as:
 *    - "resolved": unambiguous local or cross-file function/method symbol match
 *    - "external": call to third-party library or built-in global
 *    - "ambiguous": multiple candidate declarations with identical name
 *    - "unresolved": callee declaration cannot be found or receiver is dynamically untyped
 * 4. Cycle and recursion detection in the function call graph.
 * 5. Call graph statistics (total calls, resolved, external, unresolved, ambiguous, recursive cycles).
 */

const {
  extractCDeclaratorInfo,
  extractGoReceiverType,
} = require("../parsers/baseParser");
const {
  normalizeLanguageKey,
  isLanguageBuiltinCallee,
  isLanguageBuiltinReceiver,
  isStdlibModule,
} = require("./ecosystemCatalogs");

const JS_TS_GRAMMARS = new Set(["javascript", "typescript", "tsx"]);

const JS_TS_BUILTIN_GLOBALS = new Set([
  "String",
  "Number",
  "Boolean",
  "Array",
  "Object",
  "Symbol",
  "BigInt",
  "Date",
  "RegExp",
  "Error",
  "TypeError",
  "RangeError",
  "SyntaxError",
  "Map",
  "Set",
  "WeakMap",
  "WeakSet",
  "Promise",
  "parseInt",
  "parseFloat",
  "isNaN",
  "isFinite",
  "decodeURI",
  "decodeURIComponent",
  "encodeURI",
  "encodeURIComponent",
]);

const JS_BUILTIN_CONSTRUCTOR_RETURN_TYPES = {
  String: "String",
  Number: "Number",
  Boolean: "Boolean",
  Array: "Array",
  Date: "String", // Date() without `new` returns string
  RegExp: "RegExp",
  Error: "Error",
  TypeError: "Error",
  RangeError: "Error",
  SyntaxError: "Error",
  parseInt: "Number",
  parseFloat: "Number",
  isNaN: "Boolean",
  isFinite: "Boolean",
  decodeURI: "String",
  decodeURIComponent: "String",
  encodeURI: "String",
  encodeURIComponent: "String",
};

const JS_STATIC_FACTORY_RETURN_TYPES = {
  "Array.from": { type: "Array", rootSymbol: "Array" },
  "Array.of": { type: "Array", rootSymbol: "Array" },
  "Object.keys": { type: "Array", rootSymbol: "Object" },
  "Object.values": { type: "Array", rootSymbol: "Object" },
  "Object.entries": { type: "Array", rootSymbol: "Object" },
  "Object.getOwnPropertyNames": { type: "Array", rootSymbol: "Object" },
  "String.fromCharCode": { type: "String", rootSymbol: "String" },
  "String.fromCodePoint": { type: "String", rootSymbol: "String" },
  "String.raw": { type: "String", rootSymbol: "String" },
  "Promise.resolve": { type: "Promise", rootSymbol: "Promise" },
  "Promise.reject": { type: "Promise", rootSymbol: "Promise" },
  "Promise.all": { type: "Promise", rootSymbol: "Promise" },
  "Promise.allSettled": { type: "Promise", rootSymbol: "Promise" },
  "Promise.race": { type: "Promise", rootSymbol: "Promise" },
  "Promise.any": { type: "Promise", rootSymbol: "Promise" },
  "JSON.stringify": { type: "String", rootSymbol: "JSON" },
  "Date.now": { type: "Number", rootSymbol: "Date" },
  "Date.parse": { type: "Number", rootSymbol: "Date" },
};

function makeBuiltinProto(methods, returnTypesObj = {}) {
  return {
    methods: new Set(methods),
    returnTypes: new Map(Object.entries(returnTypesObj)),
  };
}

const JS_STRING_RET_METHODS = [
  "trim", "trimStart", "trimEnd", "trimLeft", "trimRight",
  "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase",
  "slice", "substring", "substr", "replace", "replaceAll", "concat",
  "padStart", "padEnd", "repeat", "normalize", "charAt", "at", "toString", "valueOf",
];

const JS_STRING_RETURN_MAP = Object.fromEntries(JS_STRING_RET_METHODS.map((m) => [m, "String"]));

const JS_ARRAY_RET_METHODS = [
  "map", "filter", "slice", "concat", "flat", "flatMap",
  "reverse", "sort", "toSorted", "toReversed", "toSpliced", "with", "splice",
];

const JS_ARRAY_RETURN_MAP = Object.fromEntries(JS_ARRAY_RET_METHODS.map((m) => [m, "Array"]));

const JS_BUILTIN_PROTOTYPES = new Map([
  ["String", makeBuiltinProto(
    [
      ...JS_STRING_RET_METHODS,
      "split", "includes", "startsWith", "endsWith",
      "indexOf", "lastIndexOf", "charCodeAt", "codePointAt",
      "match", "matchAll", "search", "localeCompare",
    ],
    {
      ...JS_STRING_RETURN_MAP,
      split: "Array",
      includes: "Boolean",
      startsWith: "Boolean",
      endsWith: "Boolean",
      indexOf: "Number",
      lastIndexOf: "Number",
      charCodeAt: "Number",
      codePointAt: "Number",
      search: "Number",
    }
  )],
  ["Number", makeBuiltinProto(
    ["toFixed", "toExponential", "toPrecision", "toString", "toLocaleString", "valueOf"],
    {
      toFixed: "String",
      toExponential: "String",
      toPrecision: "String",
      toString: "String",
      toLocaleString: "String",
      valueOf: "Number",
    }
  )],
  ["Boolean", makeBuiltinProto(
    ["toString", "valueOf"],
    { toString: "String", valueOf: "Boolean" }
  )],
  ["Array", makeBuiltinProto(
    [
      ...JS_ARRAY_RET_METHODS,
      "reduce", "reduceRight", "forEach", "find", "findLast",
      "findIndex", "findLastIndex", "some", "every", "includes",
      "indexOf", "lastIndexOf", "join", "pop", "shift", "push", "unshift",
      "fill", "copyWithin", "at", "entries", "keys", "values", "toString", "toLocaleString",
    ],
    {
      ...JS_ARRAY_RETURN_MAP,
      join: "String",
      toString: "String",
      toLocaleString: "String",
      some: "Boolean",
      every: "Boolean",
      includes: "Boolean",
      findIndex: "Number",
      findLastIndex: "Number",
      indexOf: "Number",
      lastIndexOf: "Number",
      push: "Number",
      unshift: "Number",
    }
  )],
  ["Date", makeBuiltinProto(
    [
      "toISOString", "toDateString", "toTimeString", "toUTCString", "toJSON",
      "toString", "toLocaleDateString", "toLocaleTimeString", "toLocaleString",
      "getTime", "valueOf", "getFullYear", "getMonth", "getDate", "getDay",
      "getHours", "getMinutes", "getSeconds", "getMilliseconds",
      "setFullYear", "setMonth", "setDate", "setHours", "setMinutes", "setSeconds", "setMilliseconds", "setTime",
    ],
    {
      toISOString: "String",
      toDateString: "String",
      toTimeString: "String",
      toUTCString: "String",
      toJSON: "String",
      toString: "String",
      toLocaleDateString: "String",
      toLocaleTimeString: "String",
      toLocaleString: "String",
      getTime: "Number",
      valueOf: "Number",
      getFullYear: "Number",
      getMonth: "Number",
      getDate: "Number",
      getDay: "Number",
      getHours: "Number",
      getMinutes: "Number",
      getSeconds: "Number",
      getMilliseconds: "Number",
    }
  )],
  ["Map", makeBuiltinProto(
    ["get", "set", "has", "delete", "clear", "forEach", "entries", "keys", "values"],
    { set: "Map", has: "Boolean", delete: "Boolean" }
  )],
  ["Set", makeBuiltinProto(
    ["add", "has", "delete", "clear", "forEach", "entries", "keys", "values"],
    { add: "Set", has: "Boolean", delete: "Boolean" }
  )],
  ["RegExp", makeBuiltinProto(
    ["test", "exec", "toString"],
    { test: "Boolean", toString: "String" }
  )],
  ["Promise", makeBuiltinProto(
    ["then", "catch", "finally"],
    { then: "Promise", catch: "Promise", finally: "Promise" }
  )],
  ["Error", makeBuiltinProto(["toString"], { toString: "String" })],
  ["Object", makeBuiltinProto(["hasOwnProperty", "toString", "valueOf"], { toString: "String", hasOwnProperty: "Boolean" })],
]);

const JS_NESTED_FN_NODE_TYPES = new Set([
  "function_declaration",
  "function_expression",
  "generator_function_declaration",
  "generator_function",
  "arrow_function",
  "method_definition",
]);

const JS_BLOCK_SCOPE_NODE_TYPES = new Set([
  "program",
  "statement_block",
  "for_statement",
  "for_in_statement",
  "catch_clause",
  "switch_body",
]);

/**
 * Known JS/TS global built-in receiver objects (used only for JS/TS shadowing tracking).
 * Cross-language built-in & stdlib lookup is strictly language-scoped via ecosystemCatalogs.js.
 */
const KNOWN_EXTERNAL_RECEIVERS = new Set([
  "console",
  "process",
  "Math",
  "JSON",
  "Promise",
  "Object",
  "Array",
  "Number",
  "String",
  "Date",
]);

const JS_SHADOWABLE_BUILTINS = new Set([
  ...JS_TS_BUILTIN_GLOBALS,
  ...JS_BUILTIN_PROTOTYPES.keys(),
  ...KNOWN_EXTERNAL_RECEIVERS,
]);

/**
 * Extracts all bound identifier names from JS/TS variable, parameter, and destructuring patterns.
 */
function extractBoundPatternNames(patternNode, outSet = new Set()) {
  if (!patternNode) return outSet;
  const type = patternNode.type;
  if (type === "identifier" || type === "shorthand_property_identifier_pattern") {
    if (patternNode.text) outSet.add(patternNode.text);
    return outSet;
  }
  if (type === "assignment_pattern") {
    const left = patternNode.childForFieldName("left") || patternNode.namedChild(0);
    return extractBoundPatternNames(left, outSet);
  }
  if (type === "rest_pattern") {
    const inner = patternNode.namedChild(0);
    return extractBoundPatternNames(inner, outSet);
  }
  if (type === "required_parameter" || type === "optional_parameter") {
    const pat = patternNode.childForFieldName("pattern") || patternNode.namedChild(0);
    return extractBoundPatternNames(pat, outSet);
  }
  if (type === "pair_pattern") {
    const val = patternNode.childForFieldName("value") || patternNode.namedChild(1);
    return extractBoundPatternNames(val, outSet);
  }
  if (type === "object_pattern" || type === "array_pattern") {
    for (let i = 0; i < patternNode.namedChildCount; i++) {
      extractBoundPatternNames(patternNode.namedChild(i), outSet);
    }
  }
  return outSet;
}

function collectDeclarationNames(declNode, outSet, includeVar = false) {
  if (!declNode) return;
  let target = declNode;
  if (target.type === "export_statement") {
    for (let i = 0; i < target.namedChildCount; i++) {
      collectDeclarationNames(target.namedChild(i), outSet, includeVar);
    }
    return;
  }
  const type = target.type;
  if (type === "lexical_declaration" || (includeVar && type === "variable_declaration")) {
    for (let i = 0; i < target.namedChildCount; i++) {
      const decl = target.namedChild(i);
      if (decl.type === "variable_declarator") {
        const nameNode = decl.childForFieldName("name") || decl.namedChild(0);
        extractBoundPatternNames(nameNode, outSet);
      }
    }
  } else if (
    type === "function_declaration" ||
    type === "generator_function_declaration" ||
    type === "class_declaration" ||
    type === "enum_declaration"
  ) {
    const nameNode = target.childForFieldName("name") || target.namedChild(0);
    if (nameNode && (nameNode.type === "identifier" || nameNode.type === "type_identifier")) {
      outSet.add(nameNode.text);
    }
  } else if (type === "import_statement") {
    for (let i = 0; i < target.namedChildCount; i++) {
      const child = target.namedChild(i);
      if (child.type === "import_clause") {
        collectImportClauseNames(child, outSet);
      }
    }
  }
}

function collectImportClauseNames(clauseNode, outSet) {
  if (!clauseNode) return;
  for (let i = 0; i < clauseNode.namedChildCount; i++) {
    const c = clauseNode.namedChild(i);
    if (c.type === "identifier") {
      outSet.add(c.text);
    } else if (c.type === "namespace_import") {
      const id = c.namedChild(0);
      if (id && id.type === "identifier") outSet.add(id.text);
    } else if (c.type === "named_imports") {
      for (let j = 0; j < c.namedChildCount; j++) {
        const spec = c.namedChild(j);
        if (spec.type === "import_specifier") {
          const alias = spec.childForFieldName("alias");
          const name = spec.childForFieldName("name") || spec.namedChild(0);
          const chosen = alias || name;
          if (chosen && chosen.type === "identifier") outSet.add(chosen.text);
        }
      }
    }
  }
}

function isForInVarStatement(forInNode) {
  if (!forInNode || forInNode.type !== "for_in_statement") return false;
  const kindNode = forInNode.childForFieldName("kind");
  if (kindNode && kindNode.text === "var") return true;
  for (let i = 0; i < forInNode.childCount; i++) {
    const ch = forInNode.child(i);
    if (!ch.isNamed && ch.type === "var") return true;
    if (ch.type === "in" || ch.type === "of") break;
  }
  return false;
}

function collectHoistedVarBindings(rootNode, outSet) {
  if (!rootNode) return;
  const visit = (n) => {
    if (!n) return;
    if (n !== rootNode && JS_NESTED_FN_NODE_TYPES.has(n.type)) return;
    if (n.type === "variable_declaration") {
      collectDeclarationNames(n, outSet, true);
    } else if (n.type === "for_in_statement" && isForInVarStatement(n)) {
      const leftNode = n.childForFieldName("left") || n.namedChild(0);
      extractBoundPatternNames(leftNode, outSet);
    }
    for (let i = 0; i < n.namedChildCount; i++) {
      visit(n.namedChild(i));
    }
  };
  visit(rootNode);
}

function nodeSpanKey(node) {
  return node ? `${node.type}:${node.startIndex}:${node.endIndex}` : "";
}

function createJsScopeTracker() {
  const frames = [];

  function pushNodeScope(node) {
    if (!node) return 0;
    let pushed = 0;
    const type = node.type;

    if (JS_NESTED_FN_NODE_TYPES.has(type)) {
      const fnFrame = new Set();
      const fnVarParamFrame = new Set();
      const paramsNode =
        node.childForFieldName("parameters") ||
        node.childForFieldName("parameter");
      if (paramsNode) {
        if (paramsNode.type === "formal_parameters") {
          for (let i = 0; i < paramsNode.namedChildCount; i++) {
            extractBoundPatternNames(paramsNode.namedChild(i), fnVarParamFrame);
          }
        } else {
          extractBoundPatternNames(paramsNode, fnVarParamFrame);
        }
      }
      if (type === "function_expression" || type === "generator_function") {
        const selfName = node.childForFieldName("name");
        if (selfName && selfName.type === "identifier") {
          fnFrame.add(selfName.text);
        }
      }
      const bodyNode = node.childForFieldName("body") || node;
      collectHoistedVarBindings(bodyNode, fnVarParamFrame);
      for (const n of fnVarParamFrame) fnFrame.add(n);
      frames.push({ all: fnFrame, varParam: fnVarParamFrame });
      pushed++;
    } else if (JS_BLOCK_SCOPE_NODE_TYPES.has(type)) {
      const blockFrame = new Set();
      const blockVarParamFrame = new Set();
      if (type === "program") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const stmt = node.namedChild(i);
          collectDeclarationNames(stmt, blockFrame, true);
          collectDeclarationNames(stmt, blockVarParamFrame, false);
          // For top-level lexical declarations, exclude arrow/function expressions which are symbols
        }
        // Track top-level non-function variable declarators separately if needed; var bindings already collected below
        collectHoistedVarBindings(node, blockVarParamFrame);
        for (const n of blockVarParamFrame) blockFrame.add(n);
      } else if (type === "statement_block") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const stmt = node.namedChild(i);
          collectDeclarationNames(stmt, blockFrame, false);
          if (stmt.type === "lexical_declaration") {
            collectDeclarationNames(stmt, blockVarParamFrame, false);
          }
        }
      } else if (type === "switch_body") {
        for (let i = 0; i < node.namedChildCount; i++) {
          const c = node.namedChild(i);
          if (c.type === "switch_case" || c.type === "switch_default") {
            for (let j = 0; j < c.namedChildCount; j++) {
              const stmt = c.namedChild(j);
              collectDeclarationNames(stmt, blockFrame, false);
              if (stmt.type === "lexical_declaration") {
                collectDeclarationNames(stmt, blockVarParamFrame, false);
              }
            }
          }
        }
      } else if (type === "for_statement") {
        const initNode = node.childForFieldName("initializer");
        if (initNode && initNode.type === "lexical_declaration") {
          collectDeclarationNames(initNode, blockFrame, false);
          collectDeclarationNames(initNode, blockVarParamFrame, false);
        } else {
          for (let i = 0; i < node.namedChildCount; i++) {
            const c = node.namedChild(i);
            if (c.type === "lexical_declaration") {
              collectDeclarationNames(c, blockFrame, false);
              collectDeclarationNames(c, blockVarParamFrame, false);
            }
          }
        }
      } else if (type === "for_in_statement") {
        if (!isForInVarStatement(node)) {
          const leftNode = node.childForFieldName("left") || node.namedChild(0);
          extractBoundPatternNames(leftNode, blockFrame);
          extractBoundPatternNames(leftNode, blockVarParamFrame);
        }
      } else if (type === "catch_clause") {
        const paramNode =
          node.childForFieldName("parameter") ||
          (node.namedChildCount >= 2 ? node.namedChild(0) : null);
        if (paramNode && paramNode.type !== "statement_block") {
          extractBoundPatternNames(paramNode, blockFrame);
          extractBoundPatternNames(paramNode, blockVarParamFrame);
        }
      }
      // At top-level program, keep track of top-level lexical declarations only in blockFrame unless non-fn
      if (type === "program") {
        blockVarParamFrame.clear();
      }
      frames.push({ all: blockFrame, varParam: blockVarParamFrame });
      pushed++;
    }

    return pushed;
  }

  function popNodeScope(count) {
    for (let i = 0; i < count; i++) {
      frames.pop();
    }
  }

  function isBound(name) {
    if (!name) return false;
    for (let i = frames.length - 1; i >= 0; i--) {
      if (frames[i].all.has(name)) return true;
    }
    return false;
  }

  function getActiveShadowedBuiltins() {
    const out = [];
    const seen = new Set();
    for (let i = frames.length - 1; i >= 0; i--) {
      for (const name of frames[i].all) {
        if (!seen.has(name) && JS_SHADOWABLE_BUILTINS.has(name)) {
          seen.add(name);
          out.push(name);
        }
      }
    }
    return out.sort();
  }

  function getShadowedSubset(candidateNames) {
    if (!candidateNames || candidateNames.size === 0) return [];
    const matched = [];
    for (const name of candidateNames) {
      if (JS_SHADOWABLE_BUILTINS.has(name) && isBound(name)) {
        matched.push(name);
      }
    }
    return matched.sort();
  }

  function getNearestBindingKind(name) {
    for (let i = frames.length - 1; i >= 0; i--) {
      if (frames[i].varParam.has(name)) return "var_or_param";
      if (frames[i].all.has(name)) return "decl";
    }
    return null;
  }

  function getLocalVarParamShadows(candidateNames) {
    if (!candidateNames || candidateNames.size === 0) return [];
    const matched = [];
    for (const name of candidateNames) {
      if (getNearestBindingKind(name) === "var_or_param") {
        matched.push(name);
      }
    }
    return matched.sort();
  }

  return {
    pushNodeScope,
    popNodeScope,
    isBound,
    getActiveShadowedBuiltins,
    getShadowedSubset,
    getLocalVarParamShadows,
  };
}

function collectJsReferencedIdentifiers(exprDesc, outSet = new Set(), depth = 0) {
  if (!exprDesc || depth > 12) return outSet;
  if (exprDesc.kind === "identifier" && exprDesc.name) {
    outSet.add(exprDesc.name);
  } else if (exprDesc.kind === "new" && exprDesc.ctorName) {
    outSet.add(exprDesc.ctorName);
  } else if (exprDesc.kind === "builtin" && exprDesc.rootSymbol) {
    outSet.add(exprDesc.rootSymbol);
  } else if (exprDesc.kind === "call" && !exprDesc.isMemberCall && exprDesc.calleeName) {
    outSet.add(exprDesc.calleeName);
  }
  if (exprDesc.objectExpr) {
    collectJsReferencedIdentifiers(exprDesc.objectExpr, outSet, depth + 1);
  }
  if (exprDesc.receiverExpr) {
    collectJsReferencedIdentifiers(exprDesc.receiverExpr, outSet, depth + 1);
  }
  return outSet;
}

/**
 * Converts a JS/TS expression CST node into a bounded JSON-safe descriptor
 * for safe receiver-chain resolution without fabricating unknown types.
 */
function buildJsReceiverDescriptor(exprNode, depth = 0) {
  if (!exprNode || depth > 10) return { kind: "unknown" };
  let current = exprNode;
  while (current && current.type === "parenthesized_expression") {
    current = current.namedChild(0);
  }
  if (!current) return { kind: "unknown" };

  if (current.type === "string" || current.type === "template_string") {
    return { kind: "builtin", type: "String", rootSymbol: null };
  }
  if (current.type === "number") {
    return { kind: "builtin", type: "Number", rootSymbol: null };
  }
  if (current.type === "true" || current.type === "false") {
    return { kind: "builtin", type: "Boolean", rootSymbol: null };
  }
  if (current.type === "array") {
    return { kind: "builtin", type: "Array", rootSymbol: null };
  }
  if (current.type === "regex") {
    return { kind: "builtin", type: "RegExp", rootSymbol: null };
  }
  if (current.type === "this") {
    return { kind: "this" };
  }
  if (current.type === "identifier") {
    return { kind: "identifier", name: current.text };
  }

  if (current.type === "member_expression") {
    const obj = current.childForFieldName("object") || current.namedChild(0);
    const prop = current.childForFieldName("property") || current.namedChild(1);
    if (!obj || !prop) return { kind: "unknown" };
    return {
      kind: "member",
      property: prop.text,
      objectExpr: buildJsReceiverDescriptor(obj, depth + 1),
    };
  }

  if (current.type === "new_expression") {
    const ctorNode = current.childForFieldName("constructor") || current.namedChild(0);
    if (!ctorNode) return { kind: "unknown" };
    if (ctorNode.type === "identifier") {
      return { kind: "new", ctorName: ctorNode.text, receiverExpr: null };
    }
    if (ctorNode.type === "member_expression") {
      const obj = ctorNode.childForFieldName("object") || ctorNode.namedChild(0);
      const prop = ctorNode.childForFieldName("property") || ctorNode.namedChild(1);
      if (obj && prop) {
        return {
          kind: "new",
          ctorName: prop.text,
          receiverExpr: buildJsReceiverDescriptor(obj, depth + 1),
        };
      }
    }
    return { kind: "unknown" };
  }

  if (current.type === "call_expression") {
    const fn = current.childForFieldName("function") || current.namedChild(0);
    if (!fn) return { kind: "unknown" };
    if (fn.type === "identifier") {
      return { kind: "call", calleeName: fn.text, isMemberCall: false, receiverExpr: null };
    }
    if (fn.type === "member_expression") {
      const obj = fn.childForFieldName("object") || fn.namedChild(0);
      const prop = fn.childForFieldName("property") || fn.namedChild(1);
      if (obj && prop) {
        return {
          kind: "call",
          calleeName: prop.text,
          isMemberCall: true,
          receiverExpr: buildJsReceiverDescriptor(obj, depth + 1),
        };
      }
    }
  }

  return { kind: "unknown" };
}

function tsTypeToDescriptor(typeNode) {
  if (!typeNode) return null;
  let t = typeNode;
  if (t.type === "type_annotation") {
    t = t.namedChild(0);
  }
  if (!t) return null;

  if (t.type === "predefined_type") {
    const txt = t.text;
    if (txt === "string") return { kind: "builtin", type: "String", rootSymbol: null };
    if (txt === "number") return { kind: "builtin", type: "Number", rootSymbol: null };
    if (txt === "boolean") return { kind: "builtin", type: "Boolean", rootSymbol: null };
    return null;
  }

  if (t.type === "array_type") {
    return { kind: "builtin", type: "Array", rootSymbol: null };
  }

  if (t.type === "readonly_type") {
    for (let i = 0; i < t.namedChildCount; i++) {
      const inner = tsTypeToDescriptor(t.namedChild(i));
      if (inner) return inner;
    }
    return null;
  }

  if (t.type === "generic_type") {
    const nameNode = t.childForFieldName("name") || t.namedChild(0);
    if (!nameNode) return null;
    const gName = nameNode.text;
    if (gName === "Array" || gName === "ReadonlyArray") {
      return { kind: "builtin", type: "Array", rootSymbol: null };
    }
    if (gName === "Map" || gName === "Set" || gName === "Promise") {
      return { kind: "builtin", type: gName, rootSymbol: gName };
    }
    return { kind: "named_type", typeName: gName };
  }

  if (t.type === "type_identifier") {
    return { kind: "named_type", typeName: t.text };
  }

  return null;
}

/**
 * Extracts conservative JS/TS local variable types, explicit parameter/return type annotations,
 * unambiguous return descriptors, and class field types for call-graph resolution.
 */
function extractCallGraphHintsFromCst(rootNode, grammarId) {
  if (!rootNode || !JS_TS_GRAMMARS.has(String(grammarId || "").toLowerCase())) {
    return null;
  }

  const scopeVarHints = {}; // callerKey -> { varName: descriptor | null }
  const callableReturnHints = {}; // callerKey -> descriptor | null
  const classFieldHints = {}; // className -> { fieldName: descriptor | null }
  const callableShadowedBuiltins = {}; // callerKey -> string[]
  let moduleShadowedBuiltins = [];
  const scopeTracker = createJsScopeTracker();
  const returnShadowsByKey = new Map();
  const fnBodyKeyToCallerKey = new Map();

  function ensureScope(callerKey) {
    if (!scopeVarHints[callerKey]) scopeVarHints[callerKey] = {};
    return scopeVarHints[callerKey];
  }

  function recordVarHint(callerKey, varName, desc) {
    if (!varName) return;
    const scope = ensureScope(callerKey);
    if (!desc || desc.kind === "unknown") {
      scope[varName] = null;
      return;
    }
    if (Object.prototype.hasOwnProperty.call(scope, varName)) {
      if (scope[varName] === null || JSON.stringify(scope[varName]) !== JSON.stringify(desc)) {
        scope[varName] = null;
      }
    } else {
      scope[varName] = desc;
    }
  }

  function recordFieldHint(className, fieldName, desc) {
    if (!className || !fieldName) return;
    if (!classFieldHints[className]) classFieldHints[className] = {};
    const fields = classFieldHints[className];
    if (!desc || desc.kind === "unknown") {
      fields[fieldName] = null;
      return;
    }
    if (Object.prototype.hasOwnProperty.call(fields, fieldName)) {
      if (fields[fieldName] === null || JSON.stringify(fields[fieldName]) !== JSON.stringify(desc)) {
        fields[fieldName] = null;
      }
    } else {
      fields[fieldName] = desc;
    }
  }

  function recordParams(fnNode, callerKey) {
    const paramsNode =
      fnNode.childForFieldName("parameters") ||
      fnNode.childForFieldName("parameter");
    if (!paramsNode) return;

    const visitParam = (p) => {
      if (!p) return;
      if (p.type === "required_parameter" || p.type === "optional_parameter") {
        const pat = p.childForFieldName("pattern") || p.namedChild(0);
        const typeAnn = p.childForFieldName("type");
        if (pat && pat.type === "identifier" && typeAnn) {
          const td = tsTypeToDescriptor(typeAnn);
          if (td) recordVarHint(callerKey, pat.text, td);
        }
      }
    };

    if (paramsNode.type === "formal_parameters") {
      for (let i = 0; i < paramsNode.namedChildCount; i++) {
        visitParam(paramsNode.namedChild(i));
      }
    } else {
      visitParam(paramsNode);
    }
  }

  function inferBodyReturnDescriptor(fnNode, callerKey) {
    const explicitRet = fnNode.childForFieldName("return_type");
    if (explicitRet) {
      return tsTypeToDescriptor(explicitRet);
    }

    const bodyNode = fnNode.childForFieldName("body");
    if (!bodyNode) return null;

    const returnDescs = [];
    const returnShadowSets = [];
    let hasUnknownReturn = false;

    const collectReturns = (n) => {
      if (!n || hasUnknownReturn) return;
      if (n !== fnNode && JS_NESTED_FN_NODE_TYPES.has(n.type)) return;

      if (n.type === "return_statement") {
        if (n.namedChildCount === 0) return;
        const val = n.namedChild(0);
        if (!val || val.type === "null" || val.type === "undefined") return;
        let desc = buildJsReceiverDescriptor(val);
        if (desc.kind === "identifier" && scopeVarHints[callerKey]?.[desc.name]) {
          desc = scopeVarHints[callerKey][desc.name];
        }
        if (!desc || desc.kind === "unknown") {
          hasUnknownReturn = true;
          return;
        }
        const activeRetShadows =
          returnShadowsByKey.get(nodeSpanKey(n)) || callableShadowedBuiltins[callerKey] || [];
        const refs = collectJsReferencedIdentifiers(desc);
        const matchedShadows = activeRetShadows.filter((s) => refs.has(s)).sort();
        returnDescs.push(desc);
        returnShadowSets.push(matchedShadows);
        return;
      }

      for (let i = 0; i < n.namedChildCount; i++) {
        collectReturns(n.namedChild(i));
      }
    };

    if (fnNode.type === "arrow_function" && bodyNode.type !== "statement_block") {
      let desc = buildJsReceiverDescriptor(bodyNode);
      if (desc.kind === "identifier" && scopeVarHints[callerKey]?.[desc.name]) {
        desc = scopeVarHints[callerKey][desc.name];
      }
      return desc && desc.kind !== "unknown" ? desc : null;
    }

    collectReturns(bodyNode);
    if (hasUnknownReturn || returnDescs.length === 0) return null;

    const firstSig = JSON.stringify({ desc: returnDescs[0], shadows: returnShadowSets[0] });
    for (let i = 1; i < returnDescs.length; i++) {
      if (JSON.stringify({ desc: returnDescs[i], shadows: returnShadowSets[i] }) !== firstSig) {
        return null;
      }
    }
    if (returnShadowSets[0] && returnShadowSets[0].length > 0) {
      const merged = new Set(callableShadowedBuiltins[callerKey] || []);
      for (const s of returnShadowSets[0]) merged.add(s);
      callableShadowedBuiltins[callerKey] = Array.from(merged).sort();
    }
    return returnDescs[0];
  }

  const functionNodes = [];

  function walkHints(node, currentCaller = "(top-level)", currentClass = null) {
    if (!node) return;
    const pushedScopes = scopeTracker.pushNodeScope(node);
    try {
      const type = node.type;
      let nextCaller = currentCaller;
      let nextClass = currentClass;

      if (type === "program") {
        moduleShadowedBuiltins = scopeTracker.getActiveShadowedBuiltins();
      } else if (type === "statement_block" && fnBodyKeyToCallerKey.has(nodeSpanKey(node))) {
        const ck = fnBodyKeyToCallerKey.get(nodeSpanKey(node));
        const bodyShadows = scopeTracker.getActiveShadowedBuiltins();
        if (bodyShadows.length > 0) {
          const merged = new Set(callableShadowedBuiltins[ck] || []);
          for (const s of bodyShadows) merged.add(s);
          callableShadowedBuiltins[ck] = Array.from(merged).sort();
        }
      } else if (type === "return_statement") {
        const retShadows = scopeTracker.getActiveShadowedBuiltins();
        if (retShadows.length > 0) {
          returnShadowsByKey.set(nodeSpanKey(node), retShadows);
        }
      }

      if (type === "class_declaration" || type === "class") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        if (nameNode && nameNode.type !== "class") {
          nextClass = nameNode.text;
        }
      } else if (type === "field_definition" || type === "public_field_definition") {
        if (currentClass) {
          const propNode =
            node.childForFieldName("property") ||
            node.childForFieldName("name") ||
            node.namedChild(0);
          const typeAnn = node.childForFieldName("type");
          const valNode = node.childForFieldName("value");
          const desc = (typeAnn && tsTypeToDescriptor(typeAnn)) || (valNode && buildJsReceiverDescriptor(valNode));
          if (propNode && desc) {
            recordFieldHint(currentClass, propNode.text, desc);
          }
        }
        return;
      } else if (type === "function_declaration" || type === "generator_function_declaration") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        nextCaller = nameNode ? nameNode.text : "anonymous";
        recordParams(node, nextCaller);
        const bodyNode = node.childForFieldName("body");
        if (bodyNode) fnBodyKeyToCallerKey.set(nodeSpanKey(bodyNode), nextCaller);
        const fnShadows = scopeTracker.getActiveShadowedBuiltins();
        if (fnShadows.length > 0) callableShadowedBuiltins[nextCaller] = fnShadows;
        functionNodes.push({ fnNode: node, callerKey: nextCaller });
      } else if (type === "method_definition") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const mName = nameNode ? nameNode.text : "method";
        nextCaller = currentClass ? `${currentClass}.${mName}` : mName;
        recordParams(node, nextCaller);
        const bodyNode = node.childForFieldName("body");
        if (bodyNode) fnBodyKeyToCallerKey.set(nodeSpanKey(bodyNode), nextCaller);
        const fnShadows = scopeTracker.getActiveShadowedBuiltins();
        if (fnShadows.length > 0) callableShadowedBuiltins[nextCaller] = fnShadows;
        functionNodes.push({ fnNode: node, callerKey: nextCaller });
      } else if (type === "variable_declarator") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        const typeAnn = node.childForFieldName("type");
        const valNode = node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(node.namedChildCount - 1) : null);

        if (
          valNode &&
          (valNode.type === "arrow_function" ||
            valNode.type === "function_expression" ||
            valNode.type === "generator_function")
        ) {
          nextCaller = nameNode ? nameNode.text : "arrow";
          recordParams(valNode, nextCaller);
          const bodyNode = valNode.childForFieldName("body");
          if (bodyNode) fnBodyKeyToCallerKey.set(nodeSpanKey(bodyNode), nextCaller);
          functionNodes.push({ fnNode: valNode, callerKey: nextCaller });
        } else if (nameNode && nameNode.type === "identifier") {
          const desc = (typeAnn && tsTypeToDescriptor(typeAnn)) || (valNode && buildJsReceiverDescriptor(valNode));
          if (desc) recordVarHint(currentCaller, nameNode.text, desc);
        }
      } else if (
        (type === "arrow_function" ||
          type === "function_expression" ||
          type === "generator_function") &&
        node.parent &&
        node.parent.type === "variable_declarator"
      ) {
        const fnShadows = scopeTracker.getActiveShadowedBuiltins();
        if (fnShadows.length > 0) callableShadowedBuiltins[currentCaller] = fnShadows;
      } else if (
        (type === "arrow_function" ||
          type === "function_expression" ||
          type === "generator_function") &&
        (!node.parent || node.parent.type !== "variable_declarator")
      ) {
        const nameNode = node.childForFieldName("name");
        if (nameNode) nextCaller = nameNode.text;
        else if (node.parent && node.parent.type === "export_statement") nextCaller = "default";
        else nextCaller = `callback_L${node.startPosition.row + 1}_C${node.startPosition.column}`;
        recordParams(node, nextCaller);
        const bodyNode = node.childForFieldName("body");
        if (bodyNode) fnBodyKeyToCallerKey.set(nodeSpanKey(bodyNode), nextCaller);
        const fnShadows = scopeTracker.getActiveShadowedBuiltins();
        if (fnShadows.length > 0) callableShadowedBuiltins[nextCaller] = fnShadows;
        functionNodes.push({ fnNode: node, callerKey: nextCaller });
      } else if (type === "augmented_assignment_expression") {
        const leftNode = node.childForFieldName("left") || node.namedChild(0);
        if (leftNode && leftNode.type === "identifier") {
          recordVarHint(currentCaller, leftNode.text, null);
        }
      } else if (type === "assignment_expression") {
        const leftNode = node.childForFieldName("left") || node.namedChild(0);
        const rightNode = node.childForFieldName("right") || node.namedChild(1);
        if (leftNode && rightNode) {
          if (leftNode.type === "identifier") {
            recordVarHint(currentCaller, leftNode.text, buildJsReceiverDescriptor(rightNode));
          } else if (leftNode.type === "member_expression" && currentClass) {
            const obj = leftNode.childForFieldName("object") || leftNode.namedChild(0);
            const prop = leftNode.childForFieldName("property") || leftNode.namedChild(1);
            if (obj && obj.type === "this" && prop) {
              recordFieldHint(currentClass, prop.text, buildJsReceiverDescriptor(rightNode));
            }
          }
        }
      }

      for (let i = 0; i < node.namedChildCount; i++) {
        walkHints(node.namedChild(i), nextCaller, nextClass);
      }
    } finally {
      scopeTracker.popNodeScope(pushedScopes);
    }
  }

  walkHints(rootNode);

  for (const { fnNode, callerKey } of functionNodes) {
    const retDesc = inferBodyReturnDescriptor(fnNode, callerKey);
    if (retDesc) {
      callableReturnHints[callerKey] = retDesc;
    }
  }

  return {
    scopeVarHints,
    callableReturnHints,
    classFieldHints,
    moduleShadowedBuiltins,
    callableShadowedBuiltins,
  };
}

function isJsTsFile(fileEntry) {
  const lang = String(
    fileEntry?.classification?.language || fileEntry?.envelope?.language || ""
  ).toLowerCase();
  if (lang.includes("javascript") || lang.includes("typescript")) return true;
  const ext = String(fileEntry?.identity?.extension || "").toLowerCase();
  if ([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"].includes(ext)) return true;
  const rel = String(fileEntry?.identity?.relativePath || "").toLowerCase();
  return /\.(js|jsx|mjs|cjs|ts|tsx)$/.test(rel);
}

/**
 * Finds the first direct named child matching one of the candidate node types.
 */
function findCallChildByTypes(node, types) {
  if (!node) return null;
  for (let i = 0; i < node.namedChildCount; i++) {
    const c = node.namedChild(i);
    if (types.includes(c.type)) return c;
  }
  return null;
}

/**
 * Extracts call expressions from a CST node using language-appropriate rules.
 * 
 * @param {import("web-tree-sitter").SyntaxNode} rootNode 
 * @param {string} grammarId 
 * @returns {Array<object>}
 */
function extractCallSitesFromCst(rootNode, grammarId) {
  const calls = [];
  if (!rootNode) return calls;

  const isJsTsGrammar = JS_TS_GRAMMARS.has(String(grammarId || "").toLowerCase());
  const scopeTracker = isJsTsGrammar ? createJsScopeTracker() : null;

  /**
   * Helper: Extracts function/callee name, receiver, and flags from call/constructor nodes.
   */
  function extractCalleeInfo(node) {
    if (node.type === "new_expression") {
      const ctorNode = node.childForFieldName("constructor") || node.namedChild(0);
      if (!ctorNode) return null;
      if (ctorNode.type === "member_expression") {
        const propNode = ctorNode.childForFieldName("property") || ctorNode.namedChild(1);
        const objNode = ctorNode.childForFieldName("object") || ctorNode.namedChild(0);
        return {
          calleeName: propNode ? propNode.text : ctorNode.text,
          receiver: objNode ? objNode.text : null,
          isMemberCall: true,
          isConstructorCall: true,
        };
      }
      return {
        calleeName: ctorNode.text,
        receiver: null,
        isMemberCall: false,
        isConstructorCall: true,
      };
    }

    if (node.type === "object_creation_expression") {
      let typeNode = node.childForFieldName("type") ||
        findCallChildByTypes(node, ["qualified_name", "scoped_type_identifier", "generic_type", "type_identifier", "identifier", "name"]);
      if (typeNode && typeNode.type === "generic_type") {
        typeNode = typeNode.childForFieldName("type") || typeNode.namedChild(0);
      }
      if (!typeNode) return null;
      if (typeNode.type === "qualified_name" || typeNode.type === "scoped_type_identifier") {
        const parts = typeNode.text.split(/[.\\::]+/).filter(Boolean);
        return {
          calleeName: parts[parts.length - 1] || typeNode.text,
          receiver: parts.length > 1 ? parts.slice(0, -1).join(".") : null,
          isMemberCall: parts.length > 1,
          isConstructorCall: true,
        };
      }
      return {
        calleeName: typeNode.text,
        receiver: null,
        isMemberCall: false,
        isConstructorCall: true,
      };
    }

    if (node.type === "method_invocation") {
      const nameNode = node.childForFieldName("name");
      const objNode = node.childForFieldName("object");
      if (nameNode) {
        return {
          calleeName: nameNode.text,
          receiver: objNode ? objNode.text : null,
          isMemberCall: !!objNode,
          isConstructorCall: false,
        };
      }
    }

    if (node.type === "member_call_expression" || node.type === "nullsafe_member_call_expression") {
      const nameNode = node.childForFieldName("name");
      const objNode = node.childForFieldName("object");
      if (nameNode) {
        return {
          calleeName: nameNode.text,
          receiver: objNode ? objNode.text : null,
          isMemberCall: true,
          isConstructorCall: false,
        };
      }
    }

    if (node.type === "scoped_call_expression") {
      const nameNode = node.childForFieldName("name");
      const scopeNode = node.childForFieldName("scope");
      if (nameNode) {
        return {
          calleeName: nameNode.text,
          receiver: scopeNode ? scopeNode.text : null,
          isMemberCall: true,
          isConstructorCall: false,
        };
      }
    }

    const fnNode = node.childForFieldName("function") || node.namedChild(0);
    if (!fnNode) return null;

    let calleeName = "";
    let receiver = null;
    let isMemberCall = false;
    let receiverExpr = null;

    if (
      fnNode.type === "identifier" ||
      fnNode.type === "property_identifier" ||
      fnNode.type === "type_identifier" ||
      fnNode.type === "simple_identifier" ||
      fnNode.type === "name"
    ) {
      calleeName = fnNode.text;
    } else if (fnNode.type === "qualified_identifier") {
      isMemberCall = true;
      const scopeNode = fnNode.childForFieldName("scope") || fnNode.namedChild(0);
      const nameNode = fnNode.childForFieldName("name") || fnNode.namedChild(fnNode.namedChildCount - 1);
      calleeName = nameNode ? nameNode.text : fnNode.text;
      receiver = scopeNode ? scopeNode.text : null;
    } else if (
      fnNode.type === "member_expression" ||
      fnNode.type === "attribute" ||
      fnNode.type === "field_access" ||
      fnNode.type === "field_expression" ||
      fnNode.type === "scoped_identifier" ||
      fnNode.type === "selector_expression" ||
      fnNode.type === "member_access_expression" ||
      fnNode.type === "navigation_expression"
    ) {
      isMemberCall = true;
      let propNode = fnNode.childForFieldName("property") ||
        fnNode.childForFieldName("attribute") ||
        fnNode.childForFieldName("field") ||
        fnNode.childForFieldName("name") ||
        fnNode.childForFieldName("suffix") ||
        fnNode.namedChild(1) ||
        fnNode.namedChild(fnNode.namedChildCount - 1);
      if (propNode && propNode.type === "navigation_suffix") {
        propNode = propNode.childForFieldName("suffix") ||
          findCallChildByTypes(propNode, ["simple_identifier", "identifier"]) ||
          propNode;
      }
      const objNode = fnNode.childForFieldName("object") ||
        fnNode.childForFieldName("value") ||
        fnNode.childForFieldName("operand") ||
        fnNode.childForFieldName("expression") ||
        fnNode.childForFieldName("path") ||
        fnNode.childForFieldName("target") ||
        fnNode.namedChild(0);

      calleeName = propNode ? propNode.text : fnNode.text;
      receiver = objNode ? objNode.text : null;

      if (isJsTsGrammar && fnNode.type === "member_expression" && objNode) {
        receiverExpr = buildJsReceiverDescriptor(objNode);
      }
    } else {
      calleeName = fnNode.text;
    }

    return {
      calleeName,
      receiver,
      isMemberCall,
      isConstructorCall: false,
      receiverExpr,
    };
  }

  /**
   * Lexical traversal to associate calls with their enclosing caller function/method.
   */
  function walk(node, currentCaller = null, currentClass = null) {
    if (!node) return;
    const pushedScopes = scopeTracker ? scopeTracker.pushNodeScope(node) : 0;
    try {

    let nextCaller = currentCaller;
    let nextClass = currentClass;

    // Track enclosing function / method / class scopes across all 12 languages
    const type = node.type;

    if (grammarId === "rust" && type === "impl_item") {
      const typeNode = node.childForFieldName("type") || findCallChildByTypes(node, ["type_identifier", "generic_type", "scoped_type_identifier"]);
      if (typeNode) {
        let scopeName = typeNode.text;
        if (typeNode.type === "generic_type") {
          const inner = typeNode.childForFieldName("type") || typeNode.namedChild(0);
          if (inner) scopeName = inner.text;
        }
        nextClass = scopeName;
      }
    } else if (
      type === "class_declaration" ||
      type === "class" ||
      type === "class_definition" ||
      type === "class_specifier" ||
      type === "struct_specifier" ||
      type === "struct_declaration" ||
      type === "interface_declaration" ||
      type === "protocol_declaration" ||
      type === "object_declaration" ||
      type === "trait_declaration"
    ) {
      const nameNode = node.childForFieldName("name") ||
        findCallChildByTypes(node, ["type_identifier", "identifier", "simple_identifier", "name"]);
      if (nameNode && nameNode.type !== "class") {
        nextClass = nameNode.text;
      }
    } else if ((grammarId === "c" || grammarId === "cpp") && type === "function_definition") {
      const info = extractCDeclaratorInfo(node.childForFieldName("declarator"));
      const effectiveClass = info.className || currentClass;
      nextCaller = effectiveClass ? `${effectiveClass}.${info.name}` : info.name;
    } else if (grammarId === "go" && type === "method_declaration") {
      const nameNode = node.childForFieldName("name") || findCallChildByTypes(node, ["identifier", "field_identifier"]);
      const mName = nameNode ? nameNode.text : "method";
      const receiverType = extractGoReceiverType(node);
      nextCaller = receiverType ? `${receiverType}.${mName}` : mName;
    } else if (grammarId === "rust" && type === "function_item") {
      const nameNode = node.childForFieldName("name") || findCallChildByTypes(node, ["identifier"]);
      const fnName = nameNode ? nameNode.text : "fn";
      nextCaller = currentClass ? `${currentClass}.${fnName}` : fnName;
    } else if (type === "function_declaration" || type === "function_definition") {
      const nameNode = node.childForFieldName("name") ||
        findCallChildByTypes(node, ["identifier", "simple_identifier", "name"]);
      const fnName = nameNode ? nameNode.text : "anonymous";
      if (currentClass && (grammarId === "python" || grammarId === "kotlin" || grammarId === "swift" || grammarId === "php")) {
        nextCaller = `${currentClass}.${fnName}`;
      } else {
        nextCaller = fnName;
      }
    } else if (type === "method_definition" || type === "method_declaration" || type === "constructor_declaration") {
      const nameNode = node.childForFieldName("name") ||
        findCallChildByTypes(node, ["identifier", "simple_identifier", "name"]);
      const mName = nameNode ? nameNode.text : "method";
      nextCaller = currentClass ? `${currentClass}.${mName}` : mName;
    } else if (type === "variable_declarator") {
      const nameNode = node.childForFieldName("name") || node.namedChild(0);
      const valNode = node.childForFieldName("value") || node.namedChild(node.namedChildCount - 1);
      if (valNode && (valNode.type === "arrow_function" || valNode.type === "function_expression")) {
        nextCaller = nameNode ? nameNode.text : "arrow";
      }
    } else if (type === "assignment_expression" && node.parent && node.parent.type === "expression_statement") {
      const leftNode = node.childForFieldName("left") || node.namedChild(0);
      const valNode = node.childForFieldName("right") || node.namedChild(1);
      if (
        leftNode &&
        leftNode.type === "member_expression" &&
        valNode &&
        (valNode.type === "arrow_function" || valNode.type === "function_expression")
      ) {
        const objNode = leftNode.childForFieldName("object") || leftNode.namedChild(0);
        const propNode = leftNode.childForFieldName("property") || leftNode.namedChild(1);
        const objText = objNode ? objNode.text : "";
        if ((objText === "exports" || objText === "module.exports") && propNode && propNode.text) {
          nextCaller = propNode.text;
        }
      }
    } else if (
      (type === "arrow_function" || type === "function_expression") &&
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
      const nameNode = node.childForFieldName("name");
      if (nameNode) {
        nextCaller = nameNode.text;
      } else if (node.parent && node.parent.type === "export_statement") {
        nextCaller = "default";
      } else {
        nextCaller = `callback_L${node.startPosition.row + 1}_C${node.startPosition.column}`;
      }
    }

    // Check if current node is a call or constructor expression
    if (
      type === "call_expression" ||
      type === "call" ||
      type === "invocation_expression" ||
      type === "method_invocation" ||
      type === "function_call_expression" ||
      type === "member_call_expression" ||
      type === "nullsafe_member_call_expression" ||
      type === "scoped_call_expression" ||
      type === "new_expression" ||
      type === "object_creation_expression"
    ) {
      const calleeInfo = extractCalleeInfo(node);
      if (calleeInfo && calleeInfo.calleeName) {
        let assignedToVar = null;
        const p = node.parent;
        if (p) {
          if (p.type === "variable_declarator") {
            const nameNode = p.childForFieldName("name") || p.namedChild(0);
            if (nameNode && (nameNode.type === "identifier" || nameNode.type === "simple_identifier")) {
              assignedToVar = nameNode.text;
            }
          } else if (p.type === "assignment" || p.type === "assignment_expression") {
            const leftNode = p.childForFieldName("left") || p.namedChild(0);
            if (leftNode && (leftNode.type === "identifier" || leftNode.type === "variable_name" || leftNode.type === "simple_identifier")) {
              assignedToVar = leftNode.text;
            }
          } else if (p.type === "property_declaration") {
            const varDecl = findCallChildByTypes(p, ["variable_declaration", "pattern"]);
            const idNode = varDecl
              ? findCallChildByTypes(varDecl, ["simple_identifier", "identifier", "bound_identifier"])
              : p.childForFieldName("name");
            if (idNode) {
              assignedToVar = idNode.text;
            }
          }
        }

        let shadowedBuiltins;
        let localVarParamShadows;
        if (scopeTracker) {
          const refCandidates = new Set();
          if (!calleeInfo.isMemberCall && calleeInfo.calleeName) {
            refCandidates.add(calleeInfo.calleeName);
          } else if (calleeInfo.isMemberCall && calleeInfo.receiver) {
            refCandidates.add(calleeInfo.receiver);
          }
          if (calleeInfo.receiverExpr) {
            collectJsReferencedIdentifiers(calleeInfo.receiverExpr, refCandidates);
          }
          const matched = scopeTracker.getShadowedSubset(refCandidates);
          if (matched.length > 0) shadowedBuiltins = matched;
          const varMatched = scopeTracker.getLocalVarParamShadows(refCandidates);
          if (varMatched.length > 0) localVarParamShadows = varMatched;
        }

        calls.push({
          calleeName: calleeInfo.calleeName,
          receiver: calleeInfo.receiver,
          isMemberCall: calleeInfo.isMemberCall,
          isConstructorCall: !!calleeInfo.isConstructorCall,
          receiverExpr: calleeInfo.receiverExpr || null,
          ...(shadowedBuiltins ? { shadowedBuiltins } : {}),
          ...(localVarParamShadows ? { localVarParamShadows } : {}),
          assignedToVar,
          callerName: currentCaller || "(top-level)",
          enclosingClass: currentClass || null,
          line: node.startPosition.row + 1,
          location: {
            startLine: node.startPosition.row + 1,
            startColumn: node.startPosition.column,
            endLine: node.endPosition.row + 1,
            endColumn: node.endPosition.column,
            byteOffsetStart: node.startIndex,
            byteOffsetEnd: node.endIndex,
          },
        });
      }
    }

    for (let i = 0; i < node.namedChildCount; i++) {
      walk(node.namedChild(i), nextCaller, nextClass);
    }
    } finally {
      if (pushedScopes > 0) scopeTracker.popNodeScope(pushedScopes);
    }
  }

  walk(rootNode);
  return calls;
}

const CALLABLE_KINDS = new Set(["function", "method", "arrow", "class", "struct"]);

/**
 * Checks whether an external import targetModule matches a call receiver
 * (handles Go package suffixes like "encoding/json" -> `json.Unmarshal`,
 * Rust `std::fs` -> `fs`, C# `System.IO`, Java `java.nio.file.*`).
 */
function matchesExternalImportReceiver(fileLang, edge, receiver, calleeName) {
  if (!edge || !edge.isExternal) return false;
  if (receiver && edge.targetModule === receiver) return true;
  if (receiver && edge.importedSymbols.includes(receiver)) return true;
  if (edge.importedSymbols.includes(calleeName)) return true;
  if (
    Array.isArray(edge.symbolBindings) &&
    edge.symbolBindings.some((b) => b.localName === receiver || b.localName === calleeName)
  ) {
    return true;
  }
  if (receiver && edge.targetModule) {
    if (fileLang === "go" && edge.targetModule.split("/").pop() === receiver) {
      return true;
    }
    if (fileLang === "rust" && edge.targetModule.split("::").pop() === receiver) {
      return true;
    }
    if (
      (fileLang === "java" || fileLang === "kotlin" || fileLang === "c_sharp") &&
      isStdlibModule(fileLang, edge.targetModule, edge.importType) &&
      isLanguageBuiltinReceiver(fileLang, receiver)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Resolves all call sites in the repository against the canonical symbol inventory and resolved dependency graph.
 *
 * @param {object} params
 * @param {Array<object>} params.files - Inventory files array
 * @param {Array<object>} params.symbolInventory - Complete symbol inventory items
 * @param {object} params.resolvedGraph - Resolved dependency graph from Step 7
 * @param {object} [params.ecosystem=null] - Ecosystem metadata from E1/E2
 * @returns {object} Call Graph Structure
 */
function buildRepositoryCallGraph({
  files = [],
  symbolInventory = [],
  resolvedGraph = null,
  ecosystem = null,
}) {
  const edges = [];
  const edgeDedupSet = new Set();
  const diagnostics = [];

  const fileById = new Map();
  const fileByPath = new Map();
  for (const f of files) {
    fileById.set(f.fileId, f);
    fileByPath.set(f.identity.relativePath, f);
  }

  // Canonical symbol lookups
  const symbolById = new Map();
  const symbolsByFileId = new Map();
  const symbolsByFileAndName = new Map(); // fileId -> Map<shortName, symbolItem[]>
  const symbolsByFileAndQualName = new Map(); // fileId -> Map<qualifiedName, symbolItem[]>
  const symbolsByName = new Map(); // global shortName -> symbolItem[]

  for (const s of symbolInventory) {
    symbolById.set(s.id, s);

    if (!symbolsByFileId.has(s.fileId)) symbolsByFileId.set(s.fileId, []);
    symbolsByFileId.get(s.fileId).push(s);

    if (!symbolsByFileAndName.has(s.fileId)) symbolsByFileAndName.set(s.fileId, new Map());
    const nameMap = symbolsByFileAndName.get(s.fileId);
    if (!nameMap.has(s.name)) nameMap.set(s.name, []);
    nameMap.get(s.name).push(s);

    if (s.qualifiedName) {
      if (!symbolsByFileAndQualName.has(s.fileId)) symbolsByFileAndQualName.set(s.fileId, new Map());
      const qMap = symbolsByFileAndQualName.get(s.fileId);
      if (!qMap.has(s.qualifiedName)) qMap.set(s.qualifiedName, []);
      qMap.get(s.qualifiedName).push(s);
    }

    if (!symbolsByName.has(s.name)) symbolsByName.set(s.name, []);
    symbolsByName.get(s.name).push(s);
  }

  // Outgoing dependency edges per file
  const outgoingDepsByFile = new Map();
  if (resolvedGraph && Array.isArray(resolvedGraph.edges)) {
    for (const edge of resolvedGraph.edges) {
      if (!outgoingDepsByFile.has(edge.sourceFileId)) {
        outgoingDepsByFile.set(edge.sourceFileId, []);
      }
      outgoingDepsByFile.get(edge.sourceFileId).push(edge);
    }
  }

  /**
   * Builds per-file static import binding maps (local alias -> resolved target symbol/file, namespace -> target files).
   */
  function getFileImportBindings(fileId) {
    const namedBindings = new Map(); // localName -> { resolvedSymbolId, targetFileId, targetRelativePath, originalName }
    const namespaceBindings = new Map(); // localName -> [{ targetFileIds, targetRelativePath }]
    const packageWildcardFileIds = new Set();

    const fileEdges = outgoingDepsByFile.get(fileId) || [];
    for (const depEdge of fileEdges) {
      if (!depEdge.resolved || depEdge.isExternal) continue;

      if (Array.isArray(depEdge.packageFileIds)) {
        for (const pId of depEdge.packageFileIds) packageWildcardFileIds.add(pId);
      }

      if (Array.isArray(depEdge.resolvedSymbols)) {
        for (const rs of depEdge.resolvedSymbols) {
          const localName = rs.localName || rs.importedName;
          if (rs.status === "resolved" && rs.resolvedSymbolId) {
            const symObj = symbolById.get(rs.resolvedSymbolId);
            namedBindings.set(localName, {
              resolvedSymbolId: rs.resolvedSymbolId,
              targetFileId: rs.resolvedTargetFileId || depEdge.targetFileId,
              targetRelativePath: rs.resolvedTargetRelativePath || depEdge.targetRelativePath,
              originalName: symObj ? symObj.name : rs.importedName,
            });
          } else if (rs.status === "namespace") {
            const targets = [];
            if (depEdge.targetFileId) targets.push(depEdge.targetFileId);
            if (Array.isArray(depEdge.packageFileIds)) {
              for (const pId of depEdge.packageFileIds) {
                if (!targets.includes(pId)) targets.push(pId);
              }
            }
            if (localName && localName !== "*" && targets.length > 0) {
              namespaceBindings.set(localName, {
                targetFileIds: targets,
                targetRelativePath: depEdge.targetRelativePath,
              });
            }
            if (
              depEdge.targetFileId &&
              (depEdge.importType === "csharp_using" ||
                depEdge.importType === "c_include" ||
                depEdge.importType === "swift_import" ||
                depEdge.importType === "python_from")
            ) {
              packageWildcardFileIds.add(depEdge.targetFileId);
            }
          }
        }
      }
    }

    return {
      namedBindings,
      namespaceBindings,
      packageWildcardFileIds: Array.from(packageWildcardFileIds),
    };
  }

  /**
   * Resolves enclosing callerName cleanly to canonical symbolId using qualifiedName first.
   */
  function resolveCallerSymbolId(fileId, callerName) {
    if (!callerName || callerName === "(top-level)") return null;

    const qualMap = symbolsByFileAndQualName.get(fileId) || new Map();
    const qMatches = (qualMap.get(callerName) || []).filter((s) => s.kind !== "export");
    if (qMatches.length > 0) return qMatches[0].id;

    const nameMap = symbolsByFileAndName.get(fileId) || new Map();
    const directMatches = (nameMap.get(callerName) || []).filter((s) => s.kind !== "export");
    if (directMatches.length > 0) return directMatches[0].id;

    const parts = callerName.split(/[.\\::]+/);
    const shortName = parts[parts.length - 1];
    const shortMatches = (nameMap.get(shortName) || []).filter((s) => s.kind !== "export");
    if (shortMatches.length === 1) return shortMatches[0].id;

    return null;
  }

  /**
   * Looks up a method `ClassName.methodName` unambiguously in a specific target file.
   */
  function findClassMethodInFile(targetFileId, className, methodName) {
    if (!targetFileId || !className || !methodName) return null;
    const qualMap = symbolsByFileAndQualName.get(targetFileId) || new Map();
    const exact = (qualMap.get(`${className}.${methodName}`) || []).filter((s) => CALLABLE_KINDS.has(s.kind));
    if (exact.length === 1) return exact[0];

    const nameMap = symbolsByFileAndName.get(targetFileId) || new Map();
    const byShort = (nameMap.get(methodName) || []).filter(
      (s) => (s.kind === "method" || s.kind === "function") && s.className === className
    );
    if (byShort.length === 1) return byShort[0];
    return null;
  }

  const importBindingsByFile = new Map();
  const hintsByFile = new Map();
  for (const f of files) {
    importBindingsByFile.set(f.fileId, getFileImportBindings(f.fileId));
    const env = f.envelope || {};
    const hints =
      (env.code && env.code.metadata && env.code.metadata.callGraphHints) ||
      (env.metadata && env.metadata.callGraphHints) ||
      null;
    if (hints) hintsByFile.set(f.fileId, hints);
  }

  function getCallableShadowSet(targetFileId, callableKey) {
    const hints = hintsByFile.get(targetFileId);
    const s = new Set(hints?.moduleShadowedBuiltins || []);
    const fnShadows = hints?.callableShadowedBuiltins?.[callableKey];
    if (Array.isArray(fnShadows)) {
      for (const name of fnShadows) s.add(name);
    }
    return s;
  }

  function isJsBuiltinShadowed(targetFileId, symName, activeScopeShadows = null) {
    if (!symName) return false;
    if (activeScopeShadows && activeScopeShadows.has(symName)) return true;
    const ib = importBindingsByFile.get(targetFileId);
    if (ib && (ib.namedBindings.has(symName) || ib.namespaceBindings.has(symName))) {
      return true;
    }
    const hints = hintsByFile.get(targetFileId);
    if (hints && Array.isArray(hints.moduleShadowedBuiltins)) {
      return hints.moduleShadowedBuiltins.includes(symName);
    }
    return hasSameFileOrImportedSymbol(targetFileId, symName);
  }

  function hasSameFileOrImportedSymbol(targetFileId, symName) {
    if (!symName) return false;
    const localSyms = ((symbolsByFileAndName.get(targetFileId) || new Map()).get(symName) || []).filter(
      (s) => s.kind !== "export"
    );
    if (localSyms.length > 0) return true;
    const ib = importBindingsByFile.get(targetFileId);
    return Boolean(ib && (ib.namedBindings.has(symName) || ib.namespaceBindings.has(symName)));
  }

  function resolveClassByName(targetFileId, className, receiverDesc = null) {
    if (!targetFileId || !className) return null;
    const ib = importBindingsByFile.get(targetFileId);
    if (!receiverDesc) {
      const localTypes = (symbolsByFileAndName.get(targetFileId)?.get(className) || []).filter(
        (s) => s.kind === "class" || s.kind === "struct"
      );
      if (localTypes.length === 1) {
        return {
          kind: "class",
          className: localTypes[0].name,
          targetFileId,
          targetRelativePath: fileById.get(targetFileId)?.identity.relativePath || null,
        };
      }
      if (ib && ib.namedBindings.has(className)) {
        const b = ib.namedBindings.get(className);
        const targetClass = b.originalName || className;
        const targetSyms = (symbolsByFileAndName.get(b.targetFileId)?.get(targetClass) || []).filter(
          (s) => s.kind === "class" || s.kind === "struct"
        );
        if (targetSyms.length === 1) {
          return {
            kind: "class",
            className: targetSyms[0].name,
            targetFileId: b.targetFileId,
            targetRelativePath: b.targetRelativePath,
          };
        }
      }
    } else if (receiverDesc.kind === "identifier" && ib && ib.namespaceBindings.has(receiverDesc.name)) {
      const ns = ib.namespaceBindings.get(receiverDesc.name);
      for (const tId of ns.targetFileIds) {
        const tSyms = (symbolsByFileAndName.get(tId)?.get(className) || []).filter(
          (s) => s.kind === "class" || s.kind === "struct"
        );
        if (tSyms.length === 1) {
          return {
            kind: "class",
            className: tSyms[0].name,
            targetFileId: tId,
            targetRelativePath: fileById.get(tId)?.identity.relativePath || ns.targetRelativePath,
          };
        }
      }
    }
    return null;
  }

  function resolveDirectCallableSymbol(targetFileId, name) {
    if (!targetFileId || !name) return null;
    const localSyms = ((symbolsByFileAndName.get(targetFileId) || new Map()).get(name) || []).filter(
      (s) => CALLABLE_KINDS.has(s.kind) && s.kind !== "method"
    );
    if (localSyms.length === 1) {
      return { sym: localSyms[0], fileId: targetFileId };
    }
    const ib = importBindingsByFile.get(targetFileId);
    if (ib && ib.namedBindings.has(name)) {
      const b = ib.namedBindings.get(name);
      const symObj = symbolById.get(b.resolvedSymbolId);
      if (symObj) return { sym: symObj, fileId: b.targetFileId || symObj.fileId };
    }
    return null;
  }

  function resolveNamespaceCallableSymbol(targetFileId, nsName, memberName) {
    const ib = importBindingsByFile.get(targetFileId);
    if (!ib || !ib.namespaceBindings.has(nsName)) return null;
    const ns = ib.namespaceBindings.get(nsName);
    const matches = [];
    for (const tId of ns.targetFileIds) {
      const tSyms = (symbolsByFileAndName.get(tId)?.get(memberName) || []).filter(
        (s) => CALLABLE_KINDS.has(s.kind) && s.kind !== "method"
      );
      for (const m of tSyms) matches.push({ sym: m, fileId: tId });
    }
    return matches.length === 1 ? matches[0] : null;
  }

  function resolveExprType(targetFileId, scopeKey, enclosingClass, exprDesc, ctx = {}) {
    const depth = ctx.depth || 0;
    const visited = ctx.visited || new Set();
    const localBindings = ctx.localBindings || null;
    const shadowedBuiltins =
      ctx.shadowedBuiltins !== undefined
        ? ctx.shadowedBuiltins
        : getCallableShadowSet(targetFileId, scopeKey);
    if (!exprDesc || exprDesc.kind === "unknown" || depth > 10) return null;

    if (exprDesc.kind === "builtin") {
      if (exprDesc.rootSymbol && isJsBuiltinShadowed(targetFileId, exprDesc.rootSymbol, shadowedBuiltins)) {
        return null;
      }
      return { kind: "builtin", builtinType: exprDesc.type };
    }

    if (exprDesc.kind === "this") {
      if (!enclosingClass) return null;
      return {
        kind: "class",
        className: enclosingClass,
        targetFileId,
        targetRelativePath: fileById.get(targetFileId)?.identity.relativePath || null,
      };
    }

    if (exprDesc.kind === "named_type") {
      const cls = resolveClassByName(targetFileId, exprDesc.typeName);
      if (cls) return cls;
      if (
        JS_BUILTIN_PROTOTYPES.has(exprDesc.typeName) &&
        !isJsBuiltinShadowed(targetFileId, exprDesc.typeName, shadowedBuiltins)
      ) {
        return { kind: "builtin", builtinType: exprDesc.typeName };
      }
      return null;
    }

    if (exprDesc.kind === "identifier") {
      const name = exprDesc.name;
      const varHints = hintsByFile.get(targetFileId)?.scopeVarHints?.[scopeKey];
      if (varHints && Object.prototype.hasOwnProperty.call(varHints, name) && varHints[name] === null) {
        return null;
      }
      if (localBindings && localBindings.has(name)) {
        const b = localBindings.get(name);
        return {
          kind: "class",
          className: b.className,
          targetFileId: b.targetFileId,
          targetRelativePath: b.targetRelativePath,
        };
      }
      if (varHints && Object.prototype.hasOwnProperty.call(varHints, name)) {
        const hintDesc = varHints[name];
        if (!hintDesc) return null;
        const hintKey = `var:${targetFileId}:${scopeKey}:${name}`;
        if (visited.has(hintKey)) return null;
        const nextVisited = new Set(visited);
        nextVisited.add(hintKey);
        return resolveExprType(targetFileId, scopeKey, enclosingClass, hintDesc, {
          depth: depth + 1,
          visited: nextVisited,
          localBindings,
          shadowedBuiltins,
        });
      }
      return null;
    }

    if (exprDesc.kind === "new") {
      const cls = resolveClassByName(targetFileId, exprDesc.ctorName, exprDesc.receiverExpr);
      if (cls) return cls;
      if (
        !exprDesc.receiverExpr &&
        JS_BUILTIN_PROTOTYPES.has(exprDesc.ctorName) &&
        !isJsBuiltinShadowed(targetFileId, exprDesc.ctorName, shadowedBuiltins)
      ) {
        return { kind: "builtin", builtinType: exprDesc.ctorName };
      }
      return null;
    }

    if (exprDesc.kind === "member") {
      const objType = resolveExprType(targetFileId, scopeKey, enclosingClass, exprDesc.objectExpr, {
        depth: depth + 1,
        visited,
        localBindings,
        shadowedBuiltins,
      });
      if (!objType || objType.kind !== "class") return null;
      const fieldDesc =
        hintsByFile.get(objType.targetFileId)?.classFieldHints?.[objType.className]?.[exprDesc.property];
      if (!fieldDesc) return null;
      const fieldKey = `field:${objType.targetFileId}:${objType.className}:${exprDesc.property}`;
      if (visited.has(fieldKey)) return null;
      const nextVisited = new Set(visited);
      nextVisited.add(fieldKey);
      return resolveExprType(objType.targetFileId, objType.className, objType.className, fieldDesc, {
        depth: depth + 1,
        visited: nextVisited,
        localBindings: null,
        shadowedBuiltins: new Set(hintsByFile.get(objType.targetFileId)?.moduleShadowedBuiltins || []),
      });
    }

    if (exprDesc.kind === "call") {
      if (!exprDesc.isMemberCall) {
        const directMatch = resolveDirectCallableSymbol(targetFileId, exprDesc.calleeName);
        const bypassNestedShadowBuiltin =
          directMatch &&
          directMatch.fileId === targetFileId &&
          JS_SHADOWABLE_BUILTINS.has(exprDesc.calleeName) &&
          !isJsBuiltinShadowed(targetFileId, exprDesc.calleeName, shadowedBuiltins);
        if (directMatch && !bypassNestedShadowBuiltin) {
          const sym = directMatch.sym;
          const symScopeKey = sym.qualifiedName || sym.name;
          const retDesc = hintsByFile.get(directMatch.fileId)?.callableReturnHints?.[symScopeKey];
          if (!retDesc) return null;
          const callKey = `ret:${sym.id}`;
          if (visited.has(callKey)) return null;
          const nextVisited = new Set(visited);
          nextVisited.add(callKey);
          return resolveExprType(directMatch.fileId, symScopeKey, sym.className || null, retDesc, {
            depth: depth + 1,
            visited: nextVisited,
            localBindings: null,
            shadowedBuiltins: getCallableShadowSet(directMatch.fileId, symScopeKey),
          });
        }

        if (
          Object.prototype.hasOwnProperty.call(JS_BUILTIN_CONSTRUCTOR_RETURN_TYPES, exprDesc.calleeName) &&
          !isJsBuiltinShadowed(targetFileId, exprDesc.calleeName, shadowedBuiltins)
        ) {
          return {
            kind: "builtin",
            builtinType: JS_BUILTIN_CONSTRUCTOR_RETURN_TYPES[exprDesc.calleeName],
          };
        }
        return null;
      }

      // Member call inside chain
      if (exprDesc.receiverExpr && exprDesc.receiverExpr.kind === "identifier") {
        const rName = exprDesc.receiverExpr.name;
        const staticKey = `${rName}.${exprDesc.calleeName}`;
        if (
          Object.prototype.hasOwnProperty.call(JS_STATIC_FACTORY_RETURN_TYPES, staticKey) &&
          !isJsBuiltinShadowed(targetFileId, rName, shadowedBuiltins)
        ) {
          return {
            kind: "builtin",
            builtinType: JS_STATIC_FACTORY_RETURN_TYPES[staticKey].type,
          };
        }

        // Static method call on a same-file or imported class (e.g. Service.create())
        const staticClass = resolveClassByName(targetFileId, rName);
        if (staticClass) {
          const staticMethod = findClassMethodInFile(
            staticClass.targetFileId,
            staticClass.className,
            exprDesc.calleeName
          );
          if (staticMethod) {
            const symScopeKey = staticMethod.qualifiedName || staticMethod.name;
            const retDesc = hintsByFile.get(staticClass.targetFileId)?.callableReturnHints?.[symScopeKey];
            if (retDesc) {
              const callKey = `ret:${staticMethod.id}`;
              if (!visited.has(callKey)) {
                const nextVisited = new Set(visited);
                nextVisited.add(callKey);
                return resolveExprType(
                  staticClass.targetFileId,
                  symScopeKey,
                  staticClass.className,
                  retDesc,
                  {
                    depth: depth + 1,
                    visited: nextVisited,
                    localBindings: null,
                    shadowedBuiltins: getCallableShadowSet(staticClass.targetFileId, symScopeKey),
                  }
                );
              }
            }
          }
        }

        const nsMatch = resolveNamespaceCallableSymbol(targetFileId, rName, exprDesc.calleeName);
        if (nsMatch) {
          const symScopeKey = nsMatch.sym.qualifiedName || nsMatch.sym.name;
          const retDesc = hintsByFile.get(nsMatch.fileId)?.callableReturnHints?.[symScopeKey];
          if (retDesc) {
            const callKey = `ret:${nsMatch.sym.id}`;
            if (!visited.has(callKey)) {
              const nextVisited = new Set(visited);
              nextVisited.add(callKey);
              return resolveExprType(
                nsMatch.fileId,
                symScopeKey,
                nsMatch.sym.className || null,
                retDesc,
                {
                  depth: depth + 1,
                  visited: nextVisited,
                  localBindings: null,
                  shadowedBuiltins: getCallableShadowSet(nsMatch.fileId, symScopeKey),
                }
              );
            }
          }
        }
      }

      const recvType = resolveExprType(targetFileId, scopeKey, enclosingClass, exprDesc.receiverExpr, {
        depth: depth + 1,
        visited,
        localBindings,
        shadowedBuiltins,
      });
      if (!recvType) return null;

      if (recvType.kind === "builtin") {
        const proto = JS_BUILTIN_PROTOTYPES.get(recvType.builtinType);
        const retType = proto && proto.returnTypes.get(exprDesc.calleeName);
        return retType ? { kind: "builtin", builtinType: retType } : null;
      }

      if (recvType.kind === "class") {
        const methodSym = findClassMethodInFile(
          recvType.targetFileId,
          recvType.className,
          exprDesc.calleeName
        );
        if (!methodSym) return null;
        const symScopeKey = methodSym.qualifiedName || methodSym.name;
        const retDesc = hintsByFile.get(recvType.targetFileId)?.callableReturnHints?.[symScopeKey];
        if (!retDesc) return null;
        const callKey = `ret:${methodSym.id}`;
        if (visited.has(callKey)) return null;
        const nextVisited = new Set(visited);
        nextVisited.add(callKey);
        return resolveExprType(recvType.targetFileId, symScopeKey, recvType.className, retDesc, {
          depth: depth + 1,
          visited: nextVisited,
          localBindings: null,
          shadowedBuiltins: getCallableShadowSet(recvType.targetFileId, symScopeKey),
        });
      }
    }

    return null;
  }

  let totalCallsCount = 0;
  let resolvedCallsCount = 0;
  let unresolvedCallsCount = 0;
  let externalCallsCount = 0;
  let ambiguousCallsCount = 0;

  for (const fileEntry of files) {
    const fileId = fileEntry.fileId;
    const relativePath = fileEntry.identity.relativePath;
    const envelope = fileEntry.envelope || {};
    const rawCalls = envelope.calls || [];
    const importBindings = importBindingsByFile.get(fileId) || getFileImportBindings(fileId);
    const fileEdges = outgoingDepsByFile.get(fileId) || [];
    const isJsTs = isJsTsFile(fileEntry);
    const fileLang = normalizeLanguageKey(
      fileEntry.classification?.language ||
        fileEntry.envelope?.identity?.language ||
        fileEntry.language ||
        fileEntry.grammarId ||
        ""
    );

    // Per-function unambiguous local variable -> { className, targetFileId, targetRelativePath } from constructor calls
    const localClassBindingsByScope = new Map();
    const conflictingLocalVars = new Set();

    for (const cs of rawCalls) {
      if (!cs.assignedToVar || !cs.calleeName) continue;
      const scopeKey = cs.callerName || "(top-level)";
      const varKey = `${scopeKey}::${cs.assignedToVar}`;
      if (conflictingLocalVars.has(varKey)) continue;

      let resolvedClassInfo = null;
      // Same-file class/struct
      const localTypes = (symbolsByFileAndName.get(fileId)?.get(cs.calleeName) || []).filter(
        (s) => s.kind === "class" || s.kind === "struct"
      );
      if (localTypes.length === 1) {
        resolvedClassInfo = {
          className: localTypes[0].name,
          targetFileId: fileId,
          targetRelativePath: relativePath,
        };
      } else if (importBindings.namedBindings.has(cs.calleeName)) {
        const b = importBindings.namedBindings.get(cs.calleeName);
        resolvedClassInfo = {
          className: b.originalName || cs.calleeName,
          targetFileId: b.targetFileId,
          targetRelativePath: b.targetRelativePath,
        };
      } else if (cs.isMemberCall && cs.receiver && importBindings.namespaceBindings.has(cs.receiver)) {
        const ns = importBindings.namespaceBindings.get(cs.receiver);
        for (const tId of ns.targetFileIds) {
          const tSyms = (symbolsByFileAndName.get(tId)?.get(cs.calleeName) || []).filter(
            (s) => s.kind === "class" || s.kind === "struct"
          );
          if (tSyms.length === 1) {
            resolvedClassInfo = {
              className: tSyms[0].name,
              targetFileId: tId,
              targetRelativePath: fileById.get(tId)?.identity.relativePath || ns.targetRelativePath,
            };
            break;
          }
        }
      } else if (!cs.isMemberCall && importBindings.packageWildcardFileIds.length > 0) {
        const pkgClassMatches = [];
        for (const pId of importBindings.packageWildcardFileIds) {
          const tSyms = (symbolsByFileAndName.get(pId)?.get(cs.calleeName) || []).filter(
            (s) => s.kind === "class" || s.kind === "struct"
          );
          for (const s of tSyms) pkgClassMatches.push({ sym: s, fileId: pId });
        }
        if (pkgClassMatches.length === 1) {
          resolvedClassInfo = {
            className: pkgClassMatches[0].sym.name,
            targetFileId: pkgClassMatches[0].fileId,
            targetRelativePath: fileById.get(pkgClassMatches[0].fileId)?.identity.relativePath || null,
          };
        }
      }

      if (resolvedClassInfo) {
        if (!localClassBindingsByScope.has(scopeKey)) localClassBindingsByScope.set(scopeKey, new Map());
        const scopeVars = localClassBindingsByScope.get(scopeKey);
        if (scopeVars.has(cs.assignedToVar) && scopeVars.get(cs.assignedToVar).className !== resolvedClassInfo.className) {
          scopeVars.delete(cs.assignedToVar);
          conflictingLocalVars.add(varKey);
        } else {
          scopeVars.set(cs.assignedToVar, resolvedClassInfo);
        }
      }
    }

    // Invalidate local constructor bindings when JS/TS scopeVarHints recorded a conflicting/non-class reassignment
    if (isJsTs) {
      const fileScopeHints = hintsByFile.get(fileId)?.scopeVarHints;
      if (fileScopeHints) {
        for (const [sk, scopeVars] of localClassBindingsByScope.entries()) {
          const sHints = fileScopeHints[sk];
          if (!sHints) continue;
          for (const vName of Array.from(scopeVars.keys())) {
            if (Object.prototype.hasOwnProperty.call(sHints, vName) && sHints[vName] === null) {
              scopeVars.delete(vName);
              conflictingLocalVars.add(`${sk}::${vName}`);
            }
          }
        }
      }
    }

    for (const callSite of rawCalls) {
      const {
        calleeName,
        receiver,
        isMemberCall,
        isConstructorCall = false,
        callerName,
        enclosingClass,
        line,
        location,
      } = callSite;

      const callerSymbolId = resolveCallerSymbolId(fileId, callerName);

      let resolutionStatus = "unresolved";
      let calleeSymbolId = null;
      let targetFileId = null;
      let targetRelativePath = null;
      let resolutionMethod = null;
      let apiOrigin = "unresolved";
      let packageRef = null;
      let framework = null;

      const callSiteShadows =
        isJsTs && Array.isArray(callSite.shadowedBuiltins)
          ? new Set(callSite.shadowedBuiltins)
          : null;
      const callSiteVarParamShadows =
        isJsTs && Array.isArray(callSite.localVarParamShadows)
          ? new Set(callSite.localVarParamShadows)
          : null;

      const sameFileSyms = (symbolsByFileAndName.get(fileId) || new Map()).get(calleeName) || [];
      const sameFileCallables = sameFileSyms.filter((s) => CALLABLE_KINDS.has(s.kind));

      // --- STRATEGY A: Same-file & Same-class resolution ---
      if (!isMemberCall) {
        const preferred = isConstructorCall
          ? sameFileCallables.filter((s) => s.kind === "class" || s.kind === "struct" || s.kind === "function")
          : sameFileCallables.filter((s) => s.kind !== "method");

        const candidates = preferred.length > 0 ? preferred : sameFileCallables;
        const bypassUnscopedNestedBuiltinShadow =
          isJsTs &&
          JS_SHADOWABLE_BUILTINS.has(calleeName) &&
          !isJsBuiltinShadowed(fileId, calleeName, callSiteShadows);
        const shadowedByLocalVarOrParam =
          isJsTs && Boolean(callSiteVarParamShadows && callSiteVarParamShadows.has(calleeName));
        if (
          candidates.length === 1 &&
          !bypassUnscopedNestedBuiltinShadow &&
          !shadowedByLocalVarOrParam
        ) {
          resolutionStatus = "resolved";
          calleeSymbolId = candidates[0].id;
          targetFileId = fileId;
          targetRelativePath = relativePath;
          resolutionMethod = isConstructorCall ? "same_file_constructor" : "same_file_declaration";
        }
      } else if ((receiver === "this" || receiver === "self" || receiver === "cls" || receiver === "Self") && enclosingClass) {
        const classMethod = findClassMethodInFile(fileId, enclosingClass, calleeName);
        if (classMethod) {
          resolutionStatus = "resolved";
          calleeSymbolId = classMethod.id;
          targetFileId = fileId;
          targetRelativePath = relativePath;
          resolutionMethod = "same_class_method";
        }
      } else if (receiver) {
        // Explicit scoped/static call on same-file class/struct/namespace (e.g. User::new(), Helper.run())
        const localScoped = findClassMethodInFile(fileId, receiver, calleeName);
        if (localScoped) {
          resolutionStatus = "resolved";
          calleeSymbolId = localScoped.id;
          targetFileId = fileId;
          targetRelativePath = relativePath;
          resolutionMethod = "same_file_scoped_call";
        } else {
          // Local instance variable statically instantiated from a known class
          const scopeKey = callerName || "(top-level)";
          const cleanReceiver = receiver.replace(/^\$/, "");
          const fileScopeHints = isJsTs ? hintsByFile.get(fileId)?.scopeVarHints?.[scopeKey] : null;
          const isConflictedInScope = Boolean(
            fileScopeHints &&
              ((Object.prototype.hasOwnProperty.call(fileScopeHints, receiver) &&
                fileScopeHints[receiver] === null) ||
                (Object.prototype.hasOwnProperty.call(fileScopeHints, cleanReceiver) &&
                  fileScopeHints[cleanReceiver] === null))
          );
          const boundClass =
            !isConflictedInScope &&
            (localClassBindingsByScope.get(scopeKey)?.get(receiver) ||
              localClassBindingsByScope.get(scopeKey)?.get(cleanReceiver));
          if (boundClass) {
            const instMethod = findClassMethodInFile(boundClass.targetFileId, boundClass.className, calleeName);
            if (instMethod) {
              resolutionStatus = "resolved";
              calleeSymbolId = instMethod.id;
              targetFileId = boundClass.targetFileId;
              targetRelativePath = boundClass.targetRelativePath;
              resolutionMethod = "local_instance_method";
            }
          }
        }
      }

      // --- STRATEGY B: Cross-file imported symbol, alias, re-export, namespace & scoped calls ---
      if (resolutionStatus === "unresolved") {
        if (!isMemberCall && importBindings.namedBindings.has(calleeName)) {
          const binding = importBindings.namedBindings.get(calleeName);
          resolutionStatus = "resolved";
          calleeSymbolId = binding.resolvedSymbolId;
          targetFileId = binding.targetFileId;
          targetRelativePath = binding.targetRelativePath;
          resolutionMethod = "cross_file_import";
        } else if (isMemberCall && receiver && importBindings.namespaceBindings.has(receiver)) {
          const ns = importBindings.namespaceBindings.get(receiver);
          const matches = [];
          for (const tId of ns.targetFileIds) {
            const tSyms = (symbolsByFileAndName.get(tId)?.get(calleeName) || []).filter(
              (s) => CALLABLE_KINDS.has(s.kind) && s.kind !== "method"
            );
            for (const m of tSyms) matches.push({ sym: m, fileId: tId });
            if (matches.length === 0) {
              const allMatching = (symbolsByFileAndName.get(tId)?.get(calleeName) || []).filter((s) => CALLABLE_KINDS.has(s.kind));
              for (const m of allMatching) matches.push({ sym: m, fileId: tId });
            }
          }
          if (matches.length === 1) {
            resolutionStatus = "resolved";
            calleeSymbolId = matches[0].sym.id;
            targetFileId = matches[0].fileId;
            targetRelativePath = fileById.get(matches[0].fileId)?.identity.relativePath || ns.targetRelativePath;
            resolutionMethod = "cross_file_namespace_call";
          } else if (matches.length > 1) {
            resolutionStatus = "ambiguous";
            resolutionMethod = "multiple_namespace_candidates";
          }
        } else if (isMemberCall && receiver && importBindings.namedBindings.has(receiver)) {
          // Static/scoped call on an imported class/alias (e.g. H::run() where H aliases App\Utils\Helper)
          const clsBinding = importBindings.namedBindings.get(receiver);
          const clsMethod = findClassMethodInFile(
            clsBinding.targetFileId,
            clsBinding.originalName || receiver,
            calleeName
          );
          if (clsMethod) {
            resolutionStatus = "resolved";
            calleeSymbolId = clsMethod.id;
            targetFileId = clsBinding.targetFileId;
            targetRelativePath = clsBinding.targetRelativePath;
            resolutionMethod = "cross_file_scoped_call";
          }
        } else if (!isMemberCall && importBindings.packageWildcardFileIds.length > 0) {
          const pkgMatches = [];
          for (const pId of importBindings.packageWildcardFileIds) {
            const tSyms = (symbolsByFileAndName.get(pId)?.get(calleeName) || []).filter((s) => CALLABLE_KINDS.has(s.kind));
            for (const m of tSyms) pkgMatches.push({ sym: m, fileId: pId });
          }
          if (pkgMatches.length === 1) {
            resolutionStatus = "resolved";
            calleeSymbolId = pkgMatches[0].sym.id;
            targetFileId = pkgMatches[0].fileId;
            targetRelativePath = fileById.get(pkgMatches[0].fileId)?.identity.relativePath || null;
            resolutionMethod = "package_import";
          }
        } else if (isMemberCall && receiver === null && !isConstructorCall) {
          // No receiver guard
        } else if (!isMemberCall && fileEdges.length > 0) {
          // C/C++ local header functions: when `#include "hdr.h"` resolved as namespace include
          const headerMatches = [];
          for (const depEdge of fileEdges) {
            if (depEdge.resolved && !depEdge.isExternal && depEdge.importType === "c_include" && depEdge.targetFileId) {
              const hdrSyms = (symbolsByFileAndName.get(depEdge.targetFileId)?.get(calleeName) || []).filter(
                (s) => CALLABLE_KINDS.has(s.kind)
              );
              for (const hSym of hdrSyms) headerMatches.push({ sym: hSym, fileId: depEdge.targetFileId });
            }
          }
          if (headerMatches.length === 1) {
            resolutionStatus = "resolved";
            calleeSymbolId = headerMatches[0].sym.id;
            targetFileId = headerMatches[0].fileId;
            targetRelativePath = fileById.get(headerMatches[0].fileId)?.identity.relativePath || null;
            resolutionMethod = "cross_file_include";
          }
        }
      }

      // --- STRATEGY B2: JS/TS Chained, Typed Local/TS Parameter, & Class-Field Receiver Resolution ---
      let resolvedBuiltinChain = false;
      if (resolutionStatus === "unresolved" && isJsTs && isMemberCall && callSite.receiverExpr) {
        const scopeKey = callerName || "(top-level)";
        const recvType = resolveExprType(
          fileId,
          scopeKey,
          enclosingClass || null,
          callSite.receiverExpr,
          {
            localBindings: localClassBindingsByScope.get(scopeKey) || null,
            shadowedBuiltins: callSiteShadows || new Set(),
          }
        );
        if (recvType && recvType.kind === "class") {
          const instMethod = findClassMethodInFile(
            recvType.targetFileId,
            recvType.className,
            calleeName
          );
          if (instMethod) {
            resolutionStatus = "resolved";
            calleeSymbolId = instMethod.id;
            targetFileId = recvType.targetFileId;
            targetRelativePath = recvType.targetRelativePath;
            resolutionMethod =
              callSite.receiverExpr.kind === "identifier"
                ? "local_instance_method"
                : "chained_method_call";
          }
        } else if (recvType && recvType.kind === "builtin") {
          const proto = JS_BUILTIN_PROTOTYPES.get(recvType.builtinType);
          if (proto && proto.methods.has(calleeName)) {
            resolvedBuiltinChain = true;
          }
        }
      }

      // --- STRATEGY C: External package or strictly language-scoped built-in / stdlib check ---
      if (resolutionStatus === "resolved") {
        apiOrigin = "project";
      } else if (resolutionStatus === "ambiguous") {
        apiOrigin = "ambiguous";
      } else {
        const matchedExtEdge = fileEdges.find((edge) =>
          matchesExternalImportReceiver(fileLang, edge, receiver, calleeName)
        );

        const isKnownJsBuiltinGlobal =
          isJsTs &&
          !isMemberCall &&
          (JS_TS_BUILTIN_GLOBALS.has(calleeName) || isLanguageBuiltinCallee(fileLang, calleeName)) &&
          !isJsBuiltinShadowed(fileId, calleeName, callSiteShadows);

        const isKnownJsBuiltinReceiver =
          isJsTs &&
          Boolean(receiver) &&
          (KNOWN_EXTERNAL_RECEIVERS.has(receiver) || isLanguageBuiltinReceiver(fileLang, receiver)) &&
          !isJsBuiltinShadowed(fileId, receiver, callSiteShadows);

        // Non-JS/TS built-in & stdlib checks are strictly scoped to fileLang (never match global JS/Go/Java names across languages)
        const isScopedNonJsBuiltinGlobal =
          !isJsTs &&
          !isMemberCall &&
          isLanguageBuiltinCallee(fileLang, calleeName) &&
          !hasSameFileOrImportedSymbol(fileId, calleeName);

        const isScopedNonJsBuiltinReceiver =
          !isJsTs &&
          Boolean(receiver) &&
          (isLanguageBuiltinReceiver(fileLang, receiver) || isStdlibModule(fileLang, receiver)) &&
          !hasSameFileOrImportedSymbol(fileId, receiver);

        if (matchedExtEdge) {
          resolutionStatus = "external";
          resolutionMethod = "external_library_call";
          apiOrigin = matchedExtEdge.apiOrigin || "third_party";
          packageRef = matchedExtEdge.packageRef || null;
          framework = matchedExtEdge.framework || null;
        } else if (
          resolvedBuiltinChain ||
          isKnownJsBuiltinGlobal ||
          isKnownJsBuiltinReceiver ||
          isScopedNonJsBuiltinGlobal ||
          isScopedNonJsBuiltinReceiver
        ) {
          resolutionStatus = "external";
          resolutionMethod = "external_library_call";
          if (!isJsTs && receiver && isStdlibModule(fileLang, receiver)) {
            apiOrigin = "stdlib";
          } else {
            apiOrigin = "builtin";
          }
        }
      }

      // --- STRATEGY D: Ambiguous vs Unresolved (no false resolution) ---
      if (resolutionStatus === "unresolved") {
        if (!isMemberCall) {
          const allCandidates = (symbolsByName.get(calleeName) || []).filter(
            (s) => s.kind === "function" || s.kind === "method" || s.kind === "arrow"
          );
          if (allCandidates.length > 1) {
            resolutionStatus = "ambiguous";
            resolutionMethod = "multiple_global_candidates";
            apiOrigin = "ambiguous";
          } else {
            resolutionStatus = "unresolved";
            resolutionMethod = "no_matching_declaration";
            apiOrigin = "unresolved";
          }
        } else {
          resolutionStatus = "unresolved";
          resolutionMethod = "dynamic_or_unknown_receiver";
          apiOrigin = "unresolved";
        }
      }

      // Deduplicate identical call edges at same caller/callee/receiver/line
      const callerKey = callerSymbolId || callerName || "(top-level)";
      const dedupKey = `${fileId}::${callerKey}::${calleeSymbolId || calleeName}::${receiver || ""}::${line}`;
      if (edgeDedupSet.has(dedupKey)) {
        continue;
      }
      edgeDedupSet.add(dedupKey);

      totalCallsCount++;
      if (resolutionStatus === "resolved") resolvedCallsCount++;
      else if (resolutionStatus === "external") externalCallsCount++;
      else if (resolutionStatus === "ambiguous") ambiguousCallsCount++;
      else unresolvedCallsCount++;

      edges.push({
        sourceFileId: fileId,
        sourceRelativePath: relativePath,
        callerSymbolId,
        callerName: callerName || "(top-level)",
        calleeName,
        calleeSymbolId,
        targetFileId,
        targetRelativePath,
        isMemberCall,
        isConstructorCall: !!isConstructorCall,
        receiver,
        status: resolutionStatus,
        resolutionMethod,
        apiOrigin,
        ...(packageRef ? { packageRef } : {}),
        ...(framework ? { framework } : {}),
        line,
        location,
      });
    }
  }

  // 4. Circular call chain / direct & mutual recursion detection
  const recursiveCycles = detectCallGraphCycles(edges);

  return {
    schemaVersion: "1.0.0",
    stats: {
      totalCalls: totalCallsCount,
      resolvedCalls: resolvedCallsCount,
      unresolvedCalls: unresolvedCallsCount,
      externalCalls: externalCallsCount,
      ambiguousCalls: ambiguousCallsCount,
      recursiveCyclesCount: recursiveCycles.length,
    },
    edges,
    recursiveCycles,
    diagnostics,
  };
}

/**
 * Produces a rotation-invariant signature for a cycle `[a, b, c, a]` so equivalent cycles aren't duplicated.
 */
function canonicalCycleSignature(cycle) {
  if (!Array.isArray(cycle) || cycle.length <= 1) return String(cycle);
  const core = cycle.slice(0, -1);
  if (core.length === 1) return `${core[0]}->${core[0]}`;
  let best = core.join("->");
  for (let i = 1; i < core.length; i++) {
    const rotated = core.slice(i).concat(core.slice(0, i)).join("->");
    if (rotated < best) best = rotated;
  }
  return best;
}

/**
 * Detects direct recursion (A -> A) and mutual recursion (A -> B -> A) in the function call graph.
 * @param {Array<object>} edges
 * @returns {Array<string[]>} List of unique cycle chains
 */
function detectCallGraphCycles(edges) {
  const adj = new Map();

  for (const edge of edges) {
    if (edge.status === "resolved") {
      const u = edge.callerSymbolId || `${edge.sourceRelativePath}#${edge.callerName}`;
      const v = edge.calleeSymbolId || `${edge.targetRelativePath}#${edge.calleeName}`;

      if (!adj.has(u)) {
        adj.set(u, new Set());
      }
      adj.get(u).add(v);
    }
  }

  const cycles = [];
  const seenSignatures = new Set();
  const visited = new Set();
  const recursionStack = new Set();
  const currentPath = [];

  function dfs(node) {
    visited.add(node);
    recursionStack.add(node);
    currentPath.push(node);

    const neighbors = adj.get(node) || [];
    for (const neighbor of neighbors) {
      if (neighbor === node) {
        const selfCycle = [node, node];
        const sig = canonicalCycleSignature(selfCycle);
        if (!seenSignatures.has(sig)) {
          seenSignatures.add(sig);
          cycles.push(selfCycle);
        }
      } else if (!visited.has(neighbor)) {
        dfs(neighbor);
      } else if (recursionStack.has(neighbor)) {
        const cycleStartIndex = currentPath.indexOf(neighbor);
        if (cycleStartIndex !== -1) {
          const cycle = currentPath.slice(cycleStartIndex).concat(neighbor);
          const sig = canonicalCycleSignature(cycle);
          if (!seenSignatures.has(sig)) {
            seenSignatures.add(sig);
            cycles.push(cycle);
          }
        }
      }
    }

    currentPath.pop();
    recursionStack.delete(node);
  }

  for (const node of adj.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }

  return cycles;
}

module.exports = {
  extractCallSitesFromCst,
  extractCallGraphHintsFromCst,
  buildRepositoryCallGraph,
  detectCallGraphCycles,
};
