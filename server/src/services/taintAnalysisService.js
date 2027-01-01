/**
 * @file taintAnalysisService.js
 * Repository Intelligence Engine - Unified Security & Taint Analysis Service
 *
 * Implements Milestones 1, 2, 3 (summary emitter), and 5 (bounded field/alias/guard/HOF flow):
 * 1. Declarative Registry lookup (language + framework packs, exact import/module bindings).
 * 2. Intra-procedural taint propagation across all 12 supported languages (CFG-assisted unreachable filtering,
 *    DFG parameter metadata, switch/ternary/try-catch, closures, top-level module code, DOM/HTML/ctor sinks).
 * 3. Pure-JSON `taintSummary` generation per callable for cross-file/inter-procedural solving (zero WASM retention).
 * 4. Bounded field-sensitive tracking, copy/alias propagation, path-sensitive guards, and HOF callback taint.
 */

const { getDefaultRegistry, normalizeGrammarKey } = require("../security/registry");
const { applySuppressionsAndBaselines, computeFindingFingerprint } = require("../security/suppressionService");
const {
  normalizeLanguageKey,
  isLanguageBuiltinCallee,
  isLanguageBuiltinReceiver,
  isStdlibModule,
} = require("./ecosystemCatalogs");

const TAINT_SCHEMA_VERSION = "1.0.0";

const MAX_FIELD_DEPTH = 3;
const MAX_FIELDS_PER_OBJECT = 16;
const MAX_PATH_STEPS = 32;
const MAX_LOOP_PASSES = 6;

const _defaultReg = getDefaultRegistry();
const _legacyViews = _defaultReg.exportLegacyViews();
const SOURCE_PATTERNS = _legacyViews.sourcePatterns;
const SINK_PATTERNS = _legacyViews.sinkPatterns;
const SANITIZER_PATTERNS = _legacyViews.sanitizerPatterns;

const CALL_NODE_TYPES = new Set([
  "call_expression",
  "call",
  "method_invocation",
  "invocation_expression",
  "function_call_expression",
  "member_call_expression",
  "nullsafe_member_call_expression",
  "scoped_call_expression",
]);

const NEW_EXPR_TYPES = new Set([
  "new_expression",
  "object_creation_expression",
]);

const INCLUDE_EXPR_TYPES = new Set([
  "include_expression",
  "include_once_expression",
  "require_expression",
  "require_once_expression",
]);

const MEMBER_NODE_TYPES = new Set([
  "member_expression",
  "attribute",
  "field_access",
  "member_access_expression",
  "selector_expression",
  "field_expression",
  "navigation_expression",
]);

const QUALIFIED_NODE_TYPES = new Set([
  "scoped_identifier",
  "qualified_identifier",
  "qualified_name",
]);

const LITERAL_NODE_TYPES = new Set([
  "string",
  "string_literal",
  "interpreted_string_literal",
  "raw_string_literal",
  "encapsed_string",
  "line_string_literal",
  "multi_line_string_literal",
  "template_string",
  "string_fragment",
  "string_content",
  "character_literal",
  "number",
  "number_literal",
  "integer_literal",
  "float_literal",
  "boolean",
  "true",
  "false",
  "null",
  "nil",
  "none",
  "comment",
  "line_comment",
  "block_comment",
]);

const INTERPOLATED_STRING_TYPES = new Set([
  "template_string",
  "encapsed_string",
  "line_string_literal",
  "multi_line_string_literal",
  "interpolated_string_expression",
  "string",
]);

const VAR_IDENTIFIER_TYPES = new Set([
  "identifier",
  "simple_identifier",
  "bound_identifier",
  "variable_name",
]);

const NESTED_FUNCTION_TYPES = new Set([
  "function_declaration",
  "function_definition",
  "arrow_function",
  "function_expression",
  "method_declaration",
  "method_definition",
  "lambda_expression",
  "lambda",
  "closure_expression",
  "anonymous_function",
  "anonymous_function_creation_expression",
  "func_literal",
]);

const BLOCK_SCOPE_TYPES = new Set([
  "statement_block",
  "block",
  "compound_statement",
  "function_body",
  "control_structure_body",
  "statements",
]);

const FUNCTION_SCOPED_LANGS = new Set(["python", "php"]);

function normalizeGrammarId(grammarId = "generic") {
  return normalizeGrammarKey(grammarId);
}

function makeLocation(node) {
  return {
    startLine: node.startPosition.row + 1,
    startColumn: node.startPosition.column,
    endLine: node.endPosition.row + 1,
    endColumn: node.endPosition.column,
    byteOffsetStart: node.startIndex,
    byteOffsetEnd: node.endIndex,
  };
}

function nodeSpanKey(node) {
  return node ? `${node.type}:${node.startIndex}:${node.endIndex}` : "";
}

function buildImportContext(imports = []) {
  const named = new Map();
  const namespaces = new Map();
  const rawModules = new Set();

  for (const imp of imports || []) {
    if (!imp || !imp.source) continue;
    rawModules.add(imp.source);
    if (Array.isArray(imp.symbolBindings)) {
      for (const b of imp.symbolBindings) {
        if (!b || !b.localName) continue;
        if (b.isNamespace || b.importedName === "*") {
          namespaces.set(b.localName, { module: imp.source });
        } else {
          named.set(b.localName, {
            module: imp.source,
            imported: b.importedName || b.localName,
          });
        }
      }
    }
  }

  return { named, namespaces, rawModules };
}

function hasInterpolationChildren(node) {
  if (!node) return false;
  for (let i = 0; i < node.namedChildCount; i++) {
    const c = node.namedChild(i);
    if (
      c.type === "template_substitution" ||
      c.type === "interpolation" ||
      c.type === "interpolated_string_expression" ||
      c.type === "variable_name"
    ) {
      return true;
    }
  }
  return false;
}

function unwrapArgNode(arg) {
  if (!arg) return null;
  if (arg.type === "argument" || arg.type === "value_argument") {
    const val = arg.childForFieldName("value");
    if (val) return val;
    for (let i = arg.namedChildCount - 1; i >= 0; i--) {
      const ch = arg.namedChild(i);
      if (ch.type !== "value_argument_label" && ch.type !== "comment") {
        return ch;
      }
    }
  }
  return arg;
}

/**
 * Extracts normalized callee name, receiver text, full callable name, and argument AST nodes.
 */
function extractCallInfo(callNode) {
  if (!callNode) return null;
  if (NEW_EXPR_TYPES.has(callNode.type)) {
    let ctorNode = callNode.childForFieldName("constructor") || callNode.childForFieldName("type");
    if (!ctorNode) {
      for (let i = 0; i < callNode.namedChildCount; i++) {
        const c = callNode.namedChild(i);
        if (c.type !== "arguments" && c.type !== "argument_list" && c.type !== "type_arguments") {
          ctorNode = c;
          break;
        }
      }
    }
    if (!ctorNode) return null;
    const argsContainer = callNode.childForFieldName("arguments") || callNode.childForFieldName("argument_list");
    const args = [];
    if (argsContainer) {
      for (let i = 0; i < argsContainer.namedChildCount; i++) {
        const rawArg = argsContainer.namedChild(i);
        if (rawArg.type !== "comment") {
          const u = unwrapArgNode(rawArg);
          if (u) args.push(u);
        }
      }
    }
    return {
      calleeName: ctorNode.text,
      receiver: null,
      receiverNode: null,
      fullName: ctorNode.text,
      args,
      rawArgs: [],
      isNew: true,
    };
  }

  if (!CALL_NODE_TYPES.has(callNode.type)) return null;

  let calleeName = "";
  let receiver = null;
  let receiverNode = null;
  let fullName = "";

  if (callNode.type === "method_invocation") {
    const nameNode = callNode.childForFieldName("name");
    const objNode = callNode.childForFieldName("object");
    if (nameNode) {
      calleeName = nameNode.text;
      receiverNode = objNode || null;
      receiver = objNode ? objNode.text : null;
      fullName = receiver ? `${receiver}.${calleeName}` : calleeName;
    } else if (callNode.namedChildCount > 0) {
      calleeName = callNode.namedChild(0).text;
      fullName = calleeName;
    }
  } else if (
    callNode.type === "member_call_expression" ||
    callNode.type === "nullsafe_member_call_expression" ||
    callNode.type === "scoped_call_expression"
  ) {
    const objNode = callNode.childForFieldName("object") || callNode.childForFieldName("scope") || callNode.namedChild(0);
    const nameNode = callNode.childForFieldName("name") || callNode.namedChild(1);
    receiverNode = objNode || null;
    receiver = objNode ? objNode.text : null;
    calleeName = nameNode ? nameNode.text : callNode.text;
    const sep =
      callNode.type === "scoped_call_expression"
        ? "::"
        : (callNode.type === "nullsafe_member_call_expression" ? "?->" : "->");
    fullName = receiver ? `${receiver}${sep}${calleeName}` : calleeName;
  } else {
    let fnNode = callNode.childForFieldName("function") || callNode.namedChild(0);
    if (!fnNode) return null;
    var typeArgsText = null;
    if (fnNode.type === "generic_function") {
      const taNode = fnNode.childForFieldName("type_arguments");
      typeArgsText = taNode ? taNode.text : null;
      fnNode = fnNode.childForFieldName("function") || fnNode.namedChild(0);
      if (!fnNode) return null;
    }
    fullName = fnNode.text;

    if (VAR_IDENTIFIER_TYPES.has(fnNode.type) || fnNode.type === "property_identifier" || fnNode.type === "identifier_name" || fnNode.type === "name") {
      calleeName = fnNode.text;
    } else if (MEMBER_NODE_TYPES.has(fnNode.type)) {
      if (fnNode.type === "navigation_expression") {
        receiverNode = fnNode.namedChild(0);
        receiver = receiverNode ? receiverNode.text : null;
        const suffix = fnNode.namedChild(1);
        const suffixId = suffix && suffix.namedChildCount > 0 ? suffix.namedChild(0) : null;
        calleeName = suffixId ? suffixId.text : (suffix ? suffix.text.replace(/^\./, "") : fnNode.text);
      } else {
        const propNode =
          fnNode.childForFieldName("property") ||
          fnNode.childForFieldName("attribute") ||
          fnNode.childForFieldName("field") ||
          fnNode.childForFieldName("name") ||
          fnNode.namedChild(1);
        const objNode =
          fnNode.childForFieldName("object") ||
          fnNode.childForFieldName("value") ||
          fnNode.childForFieldName("expression") ||
          fnNode.childForFieldName("operand") ||
          fnNode.childForFieldName("argument") ||
          fnNode.namedChild(0);
        calleeName = propNode ? propNode.text : fnNode.text;
        receiverNode = objNode || null;
        receiver = objNode ? objNode.text : null;
      }
    } else if (QUALIFIED_NODE_TYPES.has(fnNode.type)) {
      const nameNode = fnNode.childForFieldName("name") || fnNode.namedChild(fnNode.namedChildCount - 1);
      const scopeNode = fnNode.childForFieldName("scope") || fnNode.childForFieldName("path") || (fnNode.namedChildCount > 1 ? fnNode.namedChild(0) : null);
      calleeName = nameNode ? nameNode.text : fnNode.text;
      receiverNode = scopeNode || null;
      receiver = scopeNode ? scopeNode.text : null;
    } else {
      calleeName = fnNode.text;
    }
  }

  let argsContainer = callNode.childForFieldName("arguments");
  if (!argsContainer) {
    for (let i = 0; i < callNode.namedChildCount; i++) {
      const c = callNode.namedChild(i);
      if (
        c.type === "arguments" ||
        c.type === "argument_list" ||
        c.type === "value_arguments" ||
        c.type === "call_suffix"
      ) {
        argsContainer = c;
        break;
      }
    }
  }

  if (argsContainer && argsContainer.type === "call_suffix") {
    let valArgs = null;
    for (let i = 0; i < argsContainer.namedChildCount; i++) {
      if (argsContainer.namedChild(i).type === "value_arguments") {
        valArgs = argsContainer.namedChild(i);
        break;
      }
    }
    argsContainer = valArgs;
  }

  const args = [];
  const rawArgs = [];
  if (argsContainer) {
    if (
      argsContainer.type === "arguments" ||
      argsContainer.type === "argument_list" ||
      argsContainer.type === "value_arguments"
    ) {
      for (let i = 0; i < argsContainer.namedChildCount; i++) {
        const rawArg = argsContainer.namedChild(i);
        if (rawArg.type === "comment") continue;
        rawArgs.push(rawArg);
        const unwrapped = unwrapArgNode(rawArg);
        if (unwrapped) args.push(unwrapped);
      }
    } else {
      rawArgs.push(argsContainer);
      args.push(argsContainer);
    }
  }

  return {
    calleeName,
    receiver,
    receiverNode,
    fullName,
    typeArgsText: typeof typeArgsText === "string" ? typeArgsText : null,
    args,
    rawArgs,
    isNew: false,
  };
}

function satisfiesArgPredicates(rule, callInfo) {
  const preds = rule?.match?.argPredicates;
  if (!Array.isArray(preds) || preds.length === 0) return true;

  for (const pred of preds) {
    if (pred.kind === "kwarg_not_false") {
      let kwVal = null;
      for (const raw of callInfo.rawArgs || []) {
        if (raw.type === "keyword_argument") {
          const k = raw.childForFieldName("name") || raw.namedChild(0);
          const v = raw.childForFieldName("value") || raw.namedChild(1);
          if (k && k.text === pred.name && v) {
            kwVal = v.text.trim();
          }
        }
      }
      if (kwVal === "False" || kwVal === "false") return false;
      if (pred.requireIfNonArray && kwVal !== "True" && kwVal !== "true") {
        const firstArg = callInfo.args && callInfo.args[0];
        if (firstArg && firstArg.type === "list") return false;
      }
    }
  }
  return true;
}

function matchesSourceBoundary(candidateText, pattern) {
  if (!candidateText || !pattern) return false;
  if (candidateText === pattern) return true;
  if (candidateText.startsWith(pattern)) {
    const next = candidateText[pattern.length];
    return next === "." || next === "[" || next === "(" || next === ":" || next === "?" || next === "-";
  }
  return false;
}

function identifySource(node, grammarId, options = {}) {
  if (!node) return null;
  if (LITERAL_NODE_TYPES.has(node.type)) return null;

  if (
    node.type === "binary_expression" ||
    node.type === "binary_operator" ||
    node.type === "parenthesized_expression" ||
    node.type === "array" ||
    node.type === "tuple"
  ) {
    return null;
  }

  const registry = options.registry || getDefaultRegistry();
  const sourceRules = registry.getRules(grammarId, "source", options.activeFrameworks || null);
  if (sourceRules.length === 0) return null;

  const isCall = CALL_NODE_TYPES.has(node.type);
  const callInfo = isCall ? extractCallInfo(node) : null;
  const text = node.text;

  for (const rule of sourceRules) {
    if (rule.match.outParamIndex !== null) continue;
    if (rule.match.callOnly && !isCall) continue;

    for (const pattern of rule.match.patterns) {
      let matched = false;
      if (isCall && callInfo) {
        if (
          callInfo.fullName === pattern ||
          matchesSourceBoundary(callInfo.fullName, pattern) ||
          (pattern.includes(".") && callInfo.fullName && callInfo.fullName.endsWith(`.${pattern}`)) ||
          (!callInfo.receiver && callInfo.calleeName === pattern) ||
          (callInfo.receiver && matchesSourceBoundary(callInfo.receiver, pattern))
        ) {
          matched = true;
        }
      } else if (
        MEMBER_NODE_TYPES.has(node.type) ||
        QUALIFIED_NODE_TYPES.has(node.type) ||
        VAR_IDENTIFIER_TYPES.has(node.type) ||
        node.type === "subscript_expression" ||
        node.type === "subscript" ||
        node.type === "element_access_expression" ||
        node.type === "indexing_expression"
      ) {
        matched = matchesSourceBoundary(text, pattern);
      }

      if (matched) {
        return {
          ruleId: rule.id,
          type: rule.sourceType || "untrusted_input",
          category: rule.category,
          framework: rule.framework || null,
          confidence: rule.confidence || "confirmed",
          expression: text,
          line: node.startPosition.row + 1,
          location: makeLocation(node),
        };
      }
    }
  }

  return null;
}

function identifySink(callNode, options = {}) {
  if (!callNode) return null;
  const isNew = NEW_EXPR_TYPES.has(callNode.type);
  const callInfo = extractCallInfo(callNode);
  if (!callInfo) return null;

  const registry = options.registry || getDefaultRegistry();
  const grammarId = options.grammarId || "javascript";
  const matched = registry.matchSinkCall(grammarId, callInfo, {
    importContext: options.importContext || null,
    activeFrameworks: options.activeFrameworks || null,
    nodeKind: isNew ? "new" : "call",
  });
  if (!matched) return null;
  if (!satisfiesArgPredicates(matched.rule, callInfo)) return null;

  const { rule, matchEvidence } = matched;
  return {
    ruleId: rule.id,
    category: rule.category,
    severity: rule.severity,
    confidence: matched.confidence || rule.confidence,
    cwe: rule.cwe,
    owasp: rule.owasp,
    framework: rule.framework || null,
    remediation: rule.remediation,
    matchEvidence,
    callee: callInfo.calleeName,
    receiver: callInfo.receiver,
    sensitiveArgs: rule.match.sensitiveArgs,
    sensitiveArgIndex: Array.isArray(rule.match.sensitiveArgs) ? (rule.match.sensitiveArgs[0] ?? 0) : 0,
    supportsParameterization: rule.supportsParameterization,
    args: callInfo.args,
    line: callNode.startPosition.row + 1,
    location: makeLocation(callNode),
  };
}

function identifySanitizer(exprNode, options = {}) {
  const callInfo = extractCallInfo(exprNode);
  if (!callInfo) return null;

  const registry = options.registry || getDefaultRegistry();
  const grammarId = options.grammarId || "javascript";
  const rule = registry.matchSanitizerCall(grammarId, callInfo, {
    importContext: options.importContext || null,
    activeFrameworks: options.activeFrameworks || null,
  });
  if (!rule) return null;

  const fullMatch = rule.match.callees.includes(callInfo.fullName) ? callInfo.fullName : callInfo.calleeName;
  return {
    ruleId: rule.id,
    callee: fullMatch,
    neutralizes: rule.neutralizes,
    sanitizerContext: rule.sanitizerContext,
    confidence: "confirmed",
    line: exprNode.startPosition.row + 1,
    location: makeLocation(exprNode),
  };
}

/**
 * Extracts bounded member access path `{ rootName, fieldPath }` from member AST nodes.
 * Returns null when LHS is not a clean `root.a.b` identifier chain.
 */
function extractMemberTargetPath(node) {
  const parts = [];
  let cur = node;
  let depth = 0;
  while (cur && MEMBER_NODE_TYPES.has(cur.type) && depth <= MAX_FIELD_DEPTH + 2) {
    depth++;
    if (cur.type === "navigation_expression") {
      const suffix = cur.namedChild(1);
      const id = suffix && suffix.namedChildCount > 0 ? suffix.namedChild(0) : suffix;
      if (id) parts.unshift(id.text.replace(/^\./, ""));
      cur = cur.namedChild(0);
    } else {
      const prop =
        cur.childForFieldName("property") ||
        cur.childForFieldName("attribute") ||
        cur.childForFieldName("field") ||
        cur.childForFieldName("name") ||
        cur.namedChild(1);
      const obj =
        cur.childForFieldName("object") ||
        cur.childForFieldName("value") ||
        cur.childForFieldName("expression") ||
        cur.childForFieldName("operand") ||
        cur.childForFieldName("argument") ||
        cur.namedChild(0);
      if (prop) parts.unshift(prop.text);
      cur = obj;
    }
  }
  if (!cur) return null;
  if (VAR_IDENTIFIER_TYPES.has(cur.type) || cur.type === "this" || cur.type === "self") {
    const fieldParts = parts.slice(0, MAX_FIELD_DEPTH);
    return {
      rootName: cur.text,
      fieldPath: fieldParts.length > 0 ? fieldParts.join(".") : null,
      leafProp: parts.length > 0 ? parts[parts.length - 1] : null,
    };
  }
  return null;
}

function findFunctionBody(functionNode) {
  if (!functionNode) return null;
  if (functionNode.type === "program" || functionNode.type === "module" || functionNode.type === "translation_unit") {
    return functionNode;
  }
  const byField = functionNode.childForFieldName("body");
  if (byField) return byField;

  for (let i = functionNode.namedChildCount - 1; i >= 0; i--) {
    const child = functionNode.namedChild(i);
    if (BLOCK_SCOPE_TYPES.has(child.type)) return child;
  }
  return functionNode.namedChildCount > 0 ? functionNode.namedChild(functionNode.namedChildCount - 1) : null;
}

function extractFunctionParamNames(functionNode) {
  const names = [];
  if (!functionNode || functionNode.type === "program") return names;
  const paramsNode =
    functionNode.childForFieldName("parameters") ||
    functionNode.childForFieldName("parameter");
  if (!paramsNode) return names;

  const extractOne = (p) => {
    if (!p) return;
    if (VAR_IDENTIFIER_TYPES.has(p.type)) {
      names.push(p.text);
      return;
    }
    if (p.type === "required_parameter" || p.type === "optional_parameter" || p.type === "parameter") {
      const pat = p.childForFieldName("pattern") || p.childForFieldName("name") || p.namedChild(0);
      if (pat && VAR_IDENTIFIER_TYPES.has(pat.type)) names.push(pat.text);
      else if (pat) {
        const sub = extractBoundIdentifiers(pat);
        if (sub.length > 0) names.push(sub[0]);
      }
      return;
    }
    if (
      p.type === "assignment_pattern" ||
      p.type === "default_parameter" ||
      p.type === "typed_parameter" ||
      p.type === "typed_default_parameter"
    ) {
      const left = p.childForFieldName("left") || p.childForFieldName("name") || p.namedChild(0);
      extractOne(left);
      return;
    }
    if (p.type === "formal_parameter" || p.type === "parameter_declaration") {
      const nameNode = p.childForFieldName("name") || p.childForFieldName("declarator");
      if (nameNode && VAR_IDENTIFIER_TYPES.has(nameNode.type)) {
        names.push(nameNode.text);
        return;
      }
      const sub = extractBoundIdentifiers(p);
      if (sub.length > 0) names.push(sub[0]);
      return;
    }
    const sub = extractBoundIdentifiers(p);
    if (sub.length === 1) names.push(sub[0]);
  };

  if (
    paramsNode.type === "formal_parameters" ||
    paramsNode.type === "parameters" ||
    paramsNode.type === "parameter_list"
  ) {
    for (let i = 0; i < paramsNode.namedChildCount; i++) {
      extractOne(paramsNode.namedChild(i));
    }
  } else {
    extractOne(paramsNode);
  }
  return names;
}

function extractBoundIdentifiers(node) {
  const names = [];
  if (!node) return names;
  if (MEMBER_NODE_TYPES.has(node.type)) return names;

  if (
    VAR_IDENTIFIER_TYPES.has(node.type) ||
    node.type === "shorthand_property_identifier_pattern" ||
    node.type === "shorthand_property_identifier"
  ) {
    if (node.text && node.text !== "_") names.push(node.text);
    return names;
  }

  if (node.type === "pair_pattern") {
    const valNode = node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(1) : null);
    return extractBoundIdentifiers(valNode);
  }

  if (node.type === "object_assignment_pattern" || node.type === "assignment_pattern") {
    const leftNode = node.childForFieldName("left") || node.namedChild(0);
    return extractBoundIdentifiers(leftNode);
  }

  if (node.type === "rest_pattern" || node.type === "splat_pattern") {
    const argNode = node.childForFieldName("argument") || node.namedChild(0);
    return extractBoundIdentifiers(argNode);
  }

  if (
    node.type === "object_pattern" ||
    node.type === "array_pattern" ||
    node.type === "pattern_list" ||
    node.type === "tuple_pattern" ||
    node.type === "expression_list" ||
    node.type === "variable_declaration" ||
    node.type === "multi_variable_declaration" ||
    node.type === "pattern" ||
    node.type === "pointer_declarator" ||
    node.type === "reference_declarator"
  ) {
    for (let i = 0; i < node.namedChildCount; i++) {
      names.push(...extractBoundIdentifiers(node.namedChild(i)));
    }
    return names;
  }

  for (let i = 0; i < node.namedChildCount; i++) {
    const ch = node.namedChild(i);
    if (ch.type.includes("type")) continue;
    names.push(...extractBoundIdentifiers(ch));
  }

  return names;
}

function findInitializerAfterEquals(declNode) {
  if (!declNode) return null;
  const byField = declNode.childForFieldName("value");
  if (byField) return byField;

  let seenEquals = false;
  for (let i = 0; i < declNode.childCount; i++) {
    const c = declNode.child(i);
    if (c.text === "=" || c.type === "=") {
      seenEquals = true;
      continue;
    }
    if (seenEquals && c.isNamed && c.type !== "comment") {
      return c;
    }
  }
  return null;
}

function mergeParamDeps(listOfParamDepArrays) {
  const byIdx = new Map();
  for (const arr of listOfParamDepArrays) {
    for (const p of arr || []) {
      if (!byIdx.has(p.paramIndex)) {
        byIdx.set(p.paramIndex, {
          paramIndex: p.paramIndex,
          paramName: p.paramName,
          sanitizedFor: new Set(p.sanitizedFor),
          isUnresolvedSanitization: Boolean(p.isUnresolvedSanitization),
          hasDirectParamFlow: Boolean(p.hasDirectParamFlow),
          viaCallSiteKeys: Array.isArray(p.viaCallSiteKeys) ? [...p.viaCallSiteKeys] : [],
          steps: [...(p.steps || [])].slice(-MAX_PATH_STEPS),
        });
      } else {
        const cur = byIdx.get(p.paramIndex);
        cur.isUnresolvedSanitization = cur.isUnresolvedSanitization || Boolean(p.isUnresolvedSanitization);
        cur.hasDirectParamFlow = Boolean(cur.hasDirectParamFlow) || Boolean(p.hasDirectParamFlow);
        cur.viaCallSiteKeys = Array.from(
          new Set([...(cur.viaCallSiteKeys || []), ...(Array.isArray(p.viaCallSiteKeys) ? p.viaCallSiteKeys : [])])
        );
        for (const c of Array.from(cur.sanitizedFor)) {
          if (!p.sanitizedFor || !p.sanitizedFor.has(c)) cur.sanitizedFor.delete(c);
        }
      }
    }
  }
  return Array.from(byIdx.values());
}

function mergeCallDeps(listOfCallDepArrays) {
  const bySite = new Map();
  for (const arr of listOfCallDepArrays) {
    for (const c of arr || []) {
      if (!c || !c.callSiteKey) continue;
      if (!bySite.has(c.callSiteKey)) {
        bySite.set(c.callSiteKey, {
          callSiteKey: c.callSiteKey,
          calleeName: c.calleeName,
          sanitizedFor: new Set(c.sanitizedFor),
          isUnresolvedSanitization: Boolean(c.isUnresolvedSanitization),
          steps: [...(c.steps || [])].slice(-MAX_PATH_STEPS),
        });
      } else {
        const cur = bySite.get(c.callSiteKey);
        cur.isUnresolvedSanitization = cur.isUnresolvedSanitization || Boolean(c.isUnresolvedSanitization);
        for (const cat of Array.from(cur.sanitizedFor)) {
          if (!c.sanitizedFor || !c.sanitizedFor.has(cat)) cur.sanitizedFor.delete(cat);
        }
      }
    }
  }
  return Array.from(bySite.values());
}

/**
 * Combines taint & symbolic parameter dependency results across compound operands:
 *   clean < sanitized(C) < potential < confirmed
 */
function combineTaintResults(results, contextNode = null, propagationLabel = "propagated_in_expression") {
  const all = results || [];
  const tainted = all.filter((r) => r && r.isTainted);
  const allParamDeps = mergeParamDeps(all.map((r) => (r && r.paramDeps) || []));
  const allCallDeps = mergeCallDeps(all.map((r) => (r && r.callDeps) || []));

  if (tainted.length === 0) {
    return {
      isTainted: false,
      source: null,
      sanitizedFor: new Set(),
      isUnresolvedSanitization: false,
      usedTaintedVars: [],
      pathSteps: [],
      paramDeps: allParamDeps,
      callDeps: allCallDeps,
    };
  }

  let hasRawConfirmed = false;
  let hasUnresolved = false;
  let primarySource = tainted[0].source;
  let commonSanitized = new Set(tainted[0].sanitizedFor);
  let confirmedExceptFor = null;
  const usedVarsSet = new Set();
  const combinedSteps = [];

  for (const r of tainted) {
    for (const v of r.usedTaintedVars || []) usedVarsSet.add(v);
    for (const step of r.pathSteps || []) {
      if (combinedSteps.length < MAX_PATH_STEPS) combinedSteps.push(step);
    }

    if (r.isUnresolvedSanitization) {
      hasUnresolved = true;
      if (r.confirmedExceptFor instanceof Set) {
        if (confirmedExceptFor === null) {
          confirmedExceptFor = new Set(r.confirmedExceptFor);
        } else {
          for (const cat of Array.from(confirmedExceptFor)) {
            if (!r.confirmedExceptFor.has(cat)) confirmedExceptFor.delete(cat);
          }
        }
      }
    } else {
      const rSan = r.sanitizedFor instanceof Set ? r.sanitizedFor : new Set();
      if (confirmedExceptFor === null) {
        confirmedExceptFor = new Set(rSan);
      } else {
        for (const cat of Array.from(confirmedExceptFor)) {
          if (!rSan.has(cat)) confirmedExceptFor.delete(cat);
        }
      }
      if (!r.sanitizedFor || r.sanitizedFor.size === 0) {
        hasRawConfirmed = true;
        primarySource = r.source || primarySource;
      }
    }

    for (const cat of Array.from(commonSanitized)) {
      if (!r.sanitizedFor || !r.sanitizedFor.has(cat)) {
        commonSanitized.delete(cat);
      }
    }
  }

  if (hasUnresolved && !hasRawConfirmed && !tainted.some((r) => !r.isUnresolvedSanitization && r.sanitizedFor.size === 0)) {
    primarySource = tainted.find((r) => r.isUnresolvedSanitization)?.source || primarySource;
  }

  if (contextNode && propagationLabel && combinedSteps.length < MAX_PATH_STEPS) {
    combinedSteps.push({
      type: propagationLabel,
      expression: String(contextNode.text || "").slice(0, 180),
      fromVariable: Array.from(usedVarsSet).join(", "),
      line: contextNode.startPosition.row + 1,
      location: makeLocation(contextNode),
    });
  }

  return {
    isTainted: true,
    source: primarySource,
    sanitizedFor: commonSanitized,
    confirmedExceptFor,
    isUnresolvedSanitization: hasRawConfirmed ? false : hasUnresolved,
    usedTaintedVars: Array.from(usedVarsSet),
    pathSteps: combinedSteps,
    paramDeps: allParamDeps,
    callDeps: allCallDeps,
  };
}

function cloneTaintMap(map) {
  const copy = new Map();
  for (const [k, state] of map.entries()) {
    copy.set(k, {
      ...state,
      sanitizedFor: new Set(state.sanitizedFor),
      confirmedExceptFor: state.confirmedExceptFor instanceof Set ? new Set(state.confirmedExceptFor) : null,
      propagationPath: [...state.propagationPath],
      paramDeps: (state.paramDeps || []).map((p) => ({
        ...p,
        sanitizedFor: new Set(p.sanitizedFor),
        steps: [...(p.steps || [])],
      })),
      callDeps: (state.callDeps || []).map((c) => ({
        ...c,
        sanitizedFor: new Set(c.sanitizedFor),
        steps: [...(c.steps || [])],
      })),
    });
  }
  return copy;
}

function mergeTaintMaps(maps) {
  const merged = new Map();
  const allKeys = new Set();
  for (const m of maps) {
    for (const k of m.keys()) allKeys.add(k);
  }

  for (const key of allKeys) {
    const states = maps.map((m) => m.get(key)).filter(Boolean);
    if (states.length === 0) continue;
    if (states.length === 1) {
      merged.set(key, {
        ...states[0],
        sanitizedFor: new Set(states[0].sanitizedFor),
        confirmedExceptFor: states[0].confirmedExceptFor instanceof Set ? new Set(states[0].confirmedExceptFor) : null,
        propagationPath: [...states[0].propagationPath],
        paramDeps: (states[0].paramDeps || []).map((p) => ({
          ...p,
          sanitizedFor: new Set(p.sanitizedFor),
          steps: [...(p.steps || [])],
        })),
        callDeps: (states[0].callDeps || []).map((c) => ({
          ...c,
          sanitizedFor: new Set(c.sanitizedFor),
          steps: [...(c.steps || [])],
        })),
      });
      continue;
    }

    const joined = combineTaintResults(
      states.map((s) => ({
        isTainted: Boolean(s.source),
        source: s.source,
        sanitizedFor: s.sanitizedFor,
        confirmedExceptFor: s.confirmedExceptFor instanceof Set ? s.confirmedExceptFor : null,
        isUnresolvedSanitization: s.isUnresolvedSanitization,
        usedTaintedVars: [s.variable],
        pathSteps: s.propagationPath,
        paramDeps: s.paramDeps || [],
        callDeps: s.callDeps || [],
      })),
      null,
      null
    );

    merged.set(key, {
      variable: states[0].variable,
      source: joined.source,
      sanitizedFor: joined.sanitizedFor,
      confirmedExceptFor: joined.confirmedExceptFor instanceof Set ? joined.confirmedExceptFor : null,
      isUnresolvedSanitization: joined.isUnresolvedSanitization,
      propagationPath: joined.pathSteps,
      paramDeps: joined.paramDeps,
      callDeps: joined.callDeps,
    });
  }

  return merged;
}

function taintMapSignature(map) {
  const entries = Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  return entries
    .map(([k, v]) => {
      const pSig = (v.paramDeps || []).map((p) => `${p.paramIndex}:${Array.from(p.sanitizedFor).join(",")}`).join(";");
      return `${k}:${v.source ? v.source.expression : ""}:${Array.from(v.sanitizedFor).sort().join(",")}:${v.isUnresolvedSanitization}:${pSig}`;
    })
    .join("|");
}

const ALL_GUARD_CATEGORIES = ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"];

function isStrongStartsWithPrefixArg(rawArgText) {
  if (!rawArgText) return false;
  let inner = rawArgText.trim();
  const commaIdx = inner.indexOf(",");
  if (commaIdx !== -1) inner = inner.slice(0, commaIdx).trim();
  if (!inner) return false;
  if (/^['"](?:\/|\.{1,2}\/?|(?:https?|file):\/{0,2}|)['"]$/.test(inner)) return false;
  if (/^['"]/.test(inner)) {
    const unquoted = inner.replace(/^['"]|['"]$/g, "");
    if (!unquoted || unquoted === "/" || unquoted === "." || unquoted === "..") return false;
    return /^(?:\/[^/]+\/|[A-Za-z_][\w.-]*[/\\])/.test(unquoted);
  }
  return /^[A-Za-z_$][\w$.()]*(?:\s*\+\s*(?:['"][/\\]['"]|path\.sep))?$/.test(inner);
}

function detectConditionGuards(condNode) {
  if (!condNode) return [];
  let inner = condNode;
  while (inner && inner.type === "parenthesized_expression") inner = inner.namedChild(0);
  if (!inner) return [];

  if (
    inner.type === "binary_expression" ||
    inner.type === "boolean_operator" ||
    inner.type === "logical_expression"
  ) {
    const left = inner.childForFieldName("left") || inner.namedChild(0);
    const right = inner.childForFieldName("right") || (inner.namedChildCount > 1 ? inner.namedChild(inner.namedChildCount - 1) : null);
    const opNode = inner.childForFieldName("operator");
    const opText = opNode ? opNode.text.trim() : "";
    const fullText = inner.text || "";
    const isAnd = opText === "&&" || opText === "and" || (!opText && /\)\s*(?:&&|and)\s*\(|&&|\band\b/.test(fullText));
    const isOr = opText === "||" || opText === "or";
    if (isAnd && left && right) {
      return [
        ...detectConditionGuards(left).filter((g) => g.appliesOnTrue),
        ...detectConditionGuards(right).filter((g) => g.appliesOnTrue),
      ];
    }
    if (isOr && left && right) {
      return [
        ...detectConditionGuards(left).filter((g) => !g.appliesOnTrue),
        ...detectConditionGuards(right).filter((g) => !g.appliesOnTrue),
      ];
    }
  }

  const txt = inner.text.replace(/\s+/g, " ").trim();
  let negated = false;
  let expr = txt;
  if (expr.startsWith("!") && !expr.startsWith("!=")) {
    negated = true;
    expr = expr.slice(1).trim();
    if (expr.startsWith("(") && expr.endsWith(")")) expr = expr.slice(1, -1).trim();
  } else if (/^not\s+/i.test(expr)) {
    negated = true;
    expr = expr.slice(4).trim();
    if (expr.startsWith("(") && expr.endsWith(")")) expr = expr.slice(1, -1).trim();
  }

  const targetPat = "\\$?[A-Za-z_$][\\w$]*(?:(?:\\.|->)[A-Za-z_$][\\w$]*)*";

  // `typeof x === "number"` / `typeof req.query.id !== "number"`
  let m = expr.match(new RegExp(`^typeof\\s+(${targetPat})\\s*(===|==|!==|!=)\\s*['"](number|boolean)['"]$`));
  if (m) {
    const isEq = m[2] === "===" || m[2] === "==";
    return [{
      varName: m[1].split(/\.|->/)[0],
      targetExpr: m[1],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: negated ? !isEq : isEq,
      guardLabel: `typeof ${m[1]} ${m[2]} "${m[3]}"`,
    }];
  }

  // `Number.isInteger(x)` / `Number.isFinite(req.query.id)`
  m = expr.match(new RegExp(`^Number\\.(isInteger|isFinite)\\(\\s*(${targetPat})\\s*\\)$`));
  if (m) {
    return [{
      varName: m[2].split(/\.|->/)[0],
      targetExpr: m[2],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: !negated,
      guardLabel: `Number.${m[1]}(${m[2]})`,
    }];
  }

  // Python `isinstance(x, (int, float, bool))` / `isinstance(x, int)`
  m = expr.match(new RegExp(`^isinstance\\(\\s*(${targetPat})\\s*,\\s*(?:(?:int|float|bool)|\\(\\s*(?:int|float|bool)(?:\\s*,\\s*(?:int|float|bool))*\\s*\\))\\s*\\)$`));
  if (m) {
    return [{
      varName: m[1].split(/\.|->/)[0],
      targetExpr: m[1],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: !negated,
      guardLabel: `isinstance(${m[1]}, numeric)`,
    }];
  }

  // PHP `is_numeric($x)` / `is_int($x)` / `is_integer($x)` / `is_float($x)` / `ctype_digit($x)`
  m = expr.match(new RegExp(`^(is_numeric|is_int|is_integer|is_float|ctype_digit)\\(\\s*(${targetPat})\\s*\\)$`));
  if (m) {
    return [{
      varName: m[2].split(/\.|->/)[0],
      targetExpr: m[2],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: !negated,
      guardLabel: `${m[1]}(${m[2]})`,
    }];
  }

  // Kotlin `x is Int` / `x !is Int`
  m = expr.match(new RegExp(`^(${targetPat})\\s+(is|!is)\\s+(?:Int|Long|Short|Byte|Double|Float|Number|Boolean)$`));
  if (m) {
    const isPositive = m[2] === "is";
    return [{
      varName: m[1].split(/\.|->/)[0],
      targetExpr: m[1],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: negated ? !isPositive : isPositive,
      guardLabel: `${m[1]} ${m[2]} numeric`,
    }];
  }

  // `fullPath.startsWith(BASE_DIR)` -> strict path traversal guard
  m = expr.match(new RegExp(`^(${targetPat})\\.startsWith\\((.+)\\)$`));
  if (m && isStrongStartsWithPrefixArg(m[2])) {
    return [{
      varName: m[1].split(/\.|->/)[0],
      targetExpr: m[1],
      neutralizes: ["path_traversal"],
      appliesOnTrue: !negated,
      guardLabel: `${m[1]}.startsWith(...)`,
    }];
  }

  // `ALLOWLIST.includes(x)` / `allowlist.has(x)`
  m = expr.match(new RegExp(`^[A-Za-z_$][\\w$.]*\\.(includes|has)\\(\\s*(${targetPat})\\s*\\)$`));
  if (m) {
    return [{
      varName: m[2].split(/\.|->/)[0],
      targetExpr: m[2],
      neutralizes: ALL_GUARD_CATEGORIES,
      appliesOnTrue: !negated,
      guardLabel: `allowlist.${m[1]}(${m[2]})`,
    }];
  }

  return [];
}

function detectConditionGuard(condNode) {
  const guards = detectConditionGuards(condNode);
  return guards.length > 0 ? guards[0] : null;
}

function blockAlwaysTerminates(blockNode) {
  if (!blockNode) return false;
  const checkStmts = (n) => {
    if (!n) return false;
    if (n.type === "return_statement" || n.type === "throw_statement" || n.type === "raise_statement") {
      return true;
    }
    if (BLOCK_SCOPE_TYPES.has(n.type)) {
      for (let i = n.namedChildCount - 1; i >= 0; i--) {
        const ch = n.namedChild(i);
        if (ch.type === "comment") continue;
        return checkStmts(ch);
      }
    }
    return false;
  };
  return checkStmts(blockNode);
}

/**
 * Performs intra-procedural taint analysis and builds a serializable summary.
 */
function analyzeFunctionTaint({
  functionSymbolId,
  functionName,
  fileId,
  relativePath,
  functionNode,
  cfg = null,
  dfg = null,
  grammarId = "generic",
  fileImports = [],
  activeFrameworks = null,
  capturedTaint = null,
  entrypointSpec = null,
  strictPublicEntrypoints = false,
  isExported = false,
  isTopLevelModule = false,
}) {
  const lang = normalizeGrammarId(grammarId);
  const isFunctionScopedLang = FUNCTION_SCOPED_LANGS.has(lang);
  const registry = getDefaultRegistry();
  const importContext = buildImportContext(fileImports);

  const sourcesIdentified = [];
  const sinksIdentified = [];
  const findings = [];
  const seenSourceOffsets = new Set();
  const emittedSinkKeys = new Set();
  const emittedFindingKeys = new Set();

  // M3 Summary accumulators (JSON-safe)
  const paramFlowsToSinks = [];
  const seenParamSinkKeys = new Set();
  const callResultFlowsToSinks = [];
  const seenCallSinkKeys = new Set();
  const returnParamDeps = [];
  const returnCallDeps = [];
  let returnsDirectSource = null;
  const outboundCalls = [];
  const seenOutboundKeys = new Set();
  const capturedSnapshots = new Map(); // nestedFnSpanKey -> { vars: Map, hofCallbacks: Map }

  // CFG unreachable byte ranges so dead statements after return/throw don't create false findings
  const unreachableRanges = [];
  if (cfg && Array.isArray(cfg.nodes)) {
    for (const n of cfg.nodes) {
      if (n.type === "unreachable" && n.location && n.location.byteOffsetStart != null) {
        unreachableRanges.push([n.location.byteOffsetStart, n.location.byteOffsetEnd]);
      }
    }
  }
  function isNodeUnreachableByCfg(node) {
    if (!node || unreachableRanges.length === 0) return false;
    return unreachableRanges.some(([s, e]) => node.startIndex >= s && node.endIndex <= e);
  }

  let taintMap = new Map();

  const rootScopeId = 0;
  const scopeStack = [rootScopeId];
  const declaredInScope = new Map([[rootScopeId, new Set()]]);

  const bodyNode = findFunctionBody(functionNode);
  if (!bodyNode) {
    return {
      functionSymbolId,
      functionName,
      fileId,
      relativePath,
      stats: { sourcesCount: 0, sinksCount: 0, findingsCount: 0 },
      sources: [],
      sinks: [],
      findings: [],
      taintSummary: {
        schemaVersion: "1.0.0",
        functionSymbolId,
        functionName,
        fileId,
        relativePath,
        paramNames: [],
        paramFlowsToSinks: [],
        callResultFlowsToSinks: [],
        returnSummary: { returnsDirectSource: null, paramDeps: [], callDeps: [] },
        outboundCalls: [],
      },
      capturedSnapshots,
    };
  }

  function currentBlockScopeId() {
    return scopeStack[scopeStack.length - 1];
  }

  function bindDeclarationKey(varName, isVarHoisted = false) {
    const targetScopeId = (isFunctionScopedLang || isVarHoisted) ? rootScopeId : currentBlockScopeId();
    if (!declaredInScope.has(targetScopeId)) {
      declaredInScope.set(targetScopeId, new Set());
    }
    declaredInScope.get(targetScopeId).add(varName);
    return `${varName}#s${targetScopeId}`;
  }

  function resolveVarKey(varName) {
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      const sid = scopeStack[i];
      if (declaredInScope.get(sid)?.has(varName)) {
        return `${varName}#s${sid}`;
      }
    }
    return `${varName}#s${rootScopeId}`;
  }

  function pushScopeForNode(scopeNode) {
    if (isFunctionScopedLang) return null;
    const sid = scopeNode ? scopeNode.startIndex + 1 : 0;
    if (!declaredInScope.has(sid)) {
      declaredInScope.set(sid, new Set());
    }
    scopeStack.push(sid);
    return sid;
  }

  function popScope(sid) {
    if (sid === null) return;
    if (scopeStack.length > 1 && scopeStack[scopeStack.length - 1] === sid) {
      scopeStack.pop();
    }
    const suffix = `#s${sid}`;
    for (const k of Array.from(taintMap.keys())) {
      if (k === k.split(".")[0] ? k.endsWith(suffix) : k.split(".")[0].endsWith(suffix)) {
        taintMap.delete(k);
      }
    }
  }

  let guardedExpressions = new Map();
  const cleanStringVars = new Map();

  function cloneGuardedMap(map) {
    const copy = new Map();
    for (const [k, v] of map.entries()) {
      copy.set(k, { ...v, neutralizes: new Set(v.neutralizes) });
    }
    return copy;
  }

  function recordSource(src) {
    const key = `${src.location.byteOffsetStart}:${src.location.byteOffsetEnd}`;
    if (!seenSourceOffsets.has(key)) {
      seenSourceOffsets.add(key);
      sourcesIdentified.push(src);
    }
  }

  // Seed parameters using DFG metadata (`variable` / `name`) or CST extraction fallback
  const dfgParamNames =
    dfg && Array.isArray(dfg.parameters) && dfg.parameters.length > 0
      ? dfg.parameters.map((p) => (p && (p.name || p.variable || p.varName)) || null)
      : null;
  const paramNames =
    dfgParamNames && dfgParamNames.some(Boolean)
      ? dfgParamNames
      : extractFunctionParamNames(functionNode);

  // Seed captured closure state BEFORE parameter declarations so parameter names cleanly shadow captured names
  if (capturedTaint instanceof Map) {
    for (const [k, st] of capturedTaint.entries()) {
      const rootVar = st.variable;
      const rootKey = k.includes(".") ? `${rootVar}#s0.${k.split(".").slice(1).join(".")}` : `${rootVar}#s0`;
      declaredInScope.get(rootScopeId).add(rootVar);
      taintMap.set(rootKey, {
        ...st,
        sanitizedFor: new Set(st.sanitizedFor),
        propagationPath: [...st.propagationPath],
        paramDeps: [...(st.paramDeps || [])],
      });
    }
  }

  for (let i = 0; i < paramNames.length; i++) {
    const pName = paramNames[i];
    if (!pName) continue;
    const key = bindDeclarationKey(pName, true);
    const prevCaptured = taintMap.get(key);

    const isEntrypointTainted =
      (entrypointSpec && Array.isArray(entrypointSpec.taintedParamIndices) && entrypointSpec.taintedParamIndices.includes(i)) ||
      (entrypointSpec && Array.isArray(entrypointSpec.taintedParamNames) && entrypointSpec.taintedParamNames.includes(pName));

    let seededSource = null;
    let isPotentialOnly = false;
    let preservedState = null;

    if (isEntrypointTainted) {
      seededSource = {
        ruleId: entrypointSpec.ruleId || "framework.entrypoint",
        type: entrypointSpec.sourceType || "http_request",
        category: "web_parameter",
        framework: entrypointSpec.framework || null,
        confidence: "confirmed",
        expression: pName,
        line: functionNode.startPosition.row + 1,
        location: makeLocation(functionNode),
      };
      recordSource(seededSource);
    } else if (prevCaptured && prevCaptured.source) {
      // Preserve HOF callback tainted element binding seeded by outer `.map((item) => ...)` / `.forEach(...)`
      preservedState = prevCaptured;
    } else if (strictPublicEntrypoints && isExported && !isTopLevelModule) {
      seededSource = {
        ruleId: "policy.strict_public_entrypoint",
        type: "public_parameter",
        category: "unverified_parameter",
        framework: null,
        expression: pName,
        line: functionNode.startPosition.row + 1,
        location: makeLocation(functionNode),
      };
      isPotentialOnly = true;
    }

    taintMap.set(key, preservedState
      ? {
          ...preservedState,
          paramDeps: [
            ...(preservedState.paramDeps || []),
            {
              paramIndex: i,
              paramName: pName,
              sanitizedFor: new Set(),
              isUnresolvedSanitization: false,
              hasDirectParamFlow: true,
              viaCallSiteKeys: [],
              steps: [],
            },
          ],
        }
      : {
          variable: pName,
          source: seededSource,
          sanitizedFor: new Set(),
          isUnresolvedSanitization: isPotentialOnly,
          propagationPath: seededSource
            ? [{ type: "source_introduced", expression: pName, line: seededSource.line, location: seededSource.location }]
            : [],
          paramDeps: [
            {
              paramIndex: i,
              paramName: pName,
              sanitizedFor: new Set(),
              isUnresolvedSanitization: false,
              hasDirectParamFlow: true,
              viaCallSiteKeys: [],
              steps: [],
            },
          ],
        });
  }

  function applyGuardSanitization(targetExpr, neutralizesCategories, label, locNode) {
    if (!targetExpr) return;
    const normExpr = String(targetExpr).replace(/\s+/g, "");
    if (normExpr) {
      const existing = guardedExpressions.get(normExpr);
      const nextSet = existing ? new Set(existing.neutralizes) : new Set();
      for (const cat of neutralizesCategories) nextSet.add(cat);
      guardedExpressions.set(normExpr, {
        neutralizes: nextSet,
        guardLabel: label,
        line: locNode ? locNode.startPosition.row + 1 : 1,
      });
    }

    const parts = String(targetExpr).split(/\.|->/);
    const rootVar = parts[0];
    const fieldRest = parts.length > 1 ? parts.slice(1).join(".") : null;
    const rootKey = resolveVarKey(rootVar);
    const matchKey = fieldRest ? `${rootKey}.${fieldRest}` : rootKey;
    for (const [k, st] of taintMap.entries()) {
      if (k === matchKey || k.startsWith(`${matchKey}.`)) {
        for (const cat of neutralizesCategories) {
          st.sanitizedFor.add(cat);
          for (const pd of st.paramDeps || []) pd.sanitizedFor.add(cat);
          for (const cd of st.callDeps || []) cd.sanitizedFor.add(cat);
        }
        st.isUnresolvedSanitization = false;
        if (st.propagationPath.length < MAX_PATH_STEPS) {
          st.propagationPath.push({
            type: "sanitizer_applied",
            sanitizer: label,
            neutralizes: neutralizesCategories,
            line: locNode ? locNode.startPosition.row + 1 : 1,
          });
        }
      }
    }
  }

  function countFieldsForRoot(rootKey) {
    let count = 0;
    const prefix = `${rootKey}.`;
    for (const k of taintMap.keys()) {
      if (k.startsWith(prefix)) count++;
    }
    return count;
  }

  /**
   * Evaluates an expression AST subtree returning:
   * - real taint status (`isTainted`, `source`, `sanitizedFor`, `isUnresolvedSanitization`, `pathSteps`)
   * - symbolic parameter dependency flows (`paramDeps`)
   */
  function evaluateExpression(exprNode) {
    const clean = {
      isTainted: false,
      source: null,
      sanitizedFor: new Set(),
      isUnresolvedSanitization: false,
      usedTaintedVars: [],
      pathSteps: [],
      paramDeps: [],
      callDeps: [],
    };
    if (!exprNode) return clean;

    if (LITERAL_NODE_TYPES.has(exprNode.type)) {
      if (!INTERPOLATED_STRING_TYPES.has(exprNode.type) || !hasInterpolationChildren(exprNode)) {
        return clean;
      }
    }

    // 1. Sanitizer Call FIRST
    const sanitizer = identifySanitizer(exprNode, { grammarId, registry, importContext, activeFrameworks });
    if (sanitizer) {
      const callInfo = extractCallInfo(exprNode);
      const subResults = [];
      if (callInfo) {
        if (callInfo.receiverNode) subResults.push(evaluateExpression(callInfo.receiverNode));
        for (const arg of callInfo.args) subResults.push(evaluateExpression(arg));
      }
      const combined = combineTaintResults(subResults, null, null);
      const updatedParams = (combined.paramDeps || []).map((pd) => {
        const sSet = new Set(pd.sanitizedFor);
        sanitizer.neutralizes.forEach((cat) => sSet.add(cat));
        return {
          ...pd,
          sanitizedFor: sSet,
          isUnresolvedSanitization: false,
          steps: [
            ...(pd.steps || []),
            { type: "sanitizer_applied", sanitizer: sanitizer.callee, neutralizes: sanitizer.neutralizes, line: sanitizer.line },
          ].slice(-MAX_PATH_STEPS),
        };
      });

      const updatedCalls = (combined.callDeps || []).map((cd) => {
        const sSet = new Set(cd.sanitizedFor);
        sanitizer.neutralizes.forEach((cat) => sSet.add(cat));
        return {
          ...cd,
          sanitizedFor: sSet,
          isUnresolvedSanitization: false,
          steps: [
            ...(cd.steps || []),
            { type: "sanitizer_applied", sanitizer: sanitizer.callee, neutralizes: sanitizer.neutralizes, line: sanitizer.line },
          ].slice(-MAX_PATH_STEPS),
        };
      });

      if (combined.isTainted) {
        const sanitizedSet = new Set(combined.sanitizedFor);
        sanitizer.neutralizes.forEach((cat) => sanitizedSet.add(cat));
        return {
          isTainted: true,
          source: combined.source,
          sanitizedFor: sanitizedSet,
          isUnresolvedSanitization: false,
          usedTaintedVars: combined.usedTaintedVars,
          pathSteps: [
            ...combined.pathSteps,
            {
              type: "sanitizer_applied",
              sanitizer: sanitizer.callee,
              neutralizes: sanitizer.neutralizes,
              line: sanitizer.line,
              location: sanitizer.location,
            },
          ].slice(-MAX_PATH_STEPS),
          paramDeps: updatedParams,
          callDeps: updatedCalls,
        };
      }
      return { ...clean, paramDeps: updatedParams, callDeps: updatedCalls };
    }

    // 2. Direct Source Match SECOND
    const directSource = identifySource(exprNode, grammarId, { registry, activeFrameworks });
    if (directSource) {
      recordSource(directSource);
      const normKey = String(exprNode.text || "").replace(/\s+/g, "");
      const guarded = normKey ? guardedExpressions.get(normKey) : null;
      const sanSet = guarded ? new Set(guarded.neutralizes) : new Set();
      const extraSteps = guarded
        ? [{ type: "sanitizer_applied", sanitizer: guarded.guardLabel, neutralizes: Array.from(sanSet), line: guarded.line }]
        : [];
      return {
        isTainted: true,
        source: directSource,
        sanitizedFor: sanSet,
        isUnresolvedSanitization: false,
        usedTaintedVars: [],
        pathSteps: [
          {
            type: "source_introduced",
            expression: directSource.expression,
            line: directSource.line,
            location: directSource.location,
          },
          ...extraSteps,
        ],
        paramDeps: [],
      };
    }

    // 3. Member Expressions: check field-sensitive entry BEFORE falling back to whole-object/framework root
    if (MEMBER_NODE_TYPES.has(exprNode.type)) {
      const mPath = extractMemberTargetPath(exprNode);
      const normKey = String(exprNode.text || "").replace(/\s+/g, "");
      const guarded = normKey ? guardedExpressions.get(normKey) : null;
      const applyGuardedOverlay = (resObj) => {
        if (!guarded || !resObj || !resObj.isTainted) return resObj;
        const sSet = new Set(resObj.sanitizedFor);
        for (const cat of guarded.neutralizes) sSet.add(cat);
        return {
          ...resObj,
          sanitizedFor: sSet,
          isUnresolvedSanitization: false,
        };
      };
      if (mPath) {
        const rootKey = resolveVarKey(mPath.rootName);
        if (mPath.fieldPath) {
          const fieldKey = `${rootKey}.${mPath.fieldPath}`;
          if (taintMap.has(fieldKey)) {
            const ft = taintMap.get(fieldKey);
            return applyGuardedOverlay({
              isTainted: Boolean(ft.source),
              source: ft.source,
              sanitizedFor: new Set(ft.sanitizedFor),
              confirmedExceptFor: ft.confirmedExceptFor instanceof Set ? new Set(ft.confirmedExceptFor) : null,
              isUnresolvedSanitization: ft.isUnresolvedSanitization,
              usedTaintedVars: [`${mPath.rootName}.${mPath.fieldPath}`],
              pathSteps: [...ft.propagationPath],
              paramDeps: (ft.paramDeps || []).map((p) => ({ ...p, sanitizedFor: new Set(p.sanitizedFor), steps: [...p.steps] })),
            });
          }
          // Check if the object has explicit field tracking (e.g. `obj.clean` is unset while `obj.dirty` IS tracked!)
          if (countFieldsForRoot(rootKey) > 0 && !(taintMap.get(rootKey)?.source)) {
            return clean;
          }
        }
      }
      const obj =
        exprNode.childForFieldName("object") ||
        exprNode.childForFieldName("value") ||
        exprNode.childForFieldName("expression") ||
        exprNode.childForFieldName("operand") ||
        exprNode.childForFieldName("argument") ||
        exprNode.namedChild(0);
      return applyGuardedOverlay(evaluateExpression(obj));
    }

    // 4. Unrecognized Call Wrapper THIRD
    if (CALL_NODE_TYPES.has(exprNode.type)) {
      const callInfo = extractCallInfo(exprNode);
      const subResults = [];
      if (callInfo) {
        if (callInfo.receiverNode) subResults.push(evaluateExpression(callInfo.receiverNode));
        for (const arg of callInfo.args) subResults.push(evaluateExpression(arg));
      }
      const combined = combineTaintResults(subResults, null, null);
      const callSiteKey = `${relativePath}#${functionName}#L${exprNode.startPosition.row + 1}#C${exprNode.startPosition.column}#${exprNode.startIndex}`;
      const wrappedParams = (combined.paramDeps || []).map((pd) => ({
        ...pd,
        hasDirectParamFlow: false,
        viaCallSiteKeys: [...new Set([...(Array.isArray(pd.viaCallSiteKeys) ? pd.viaCallSiteKeys : []), callSiteKey])],
        isUnresolvedSanitization: pd.sanitizedFor.size === 0 ? true : pd.isUnresolvedSanitization,
        steps: [...(pd.steps || []), { type: "unrecognized_call", expression: exprNode.text.slice(0, 120), line: exprNode.startPosition.row + 1 }].slice(-MAX_PATH_STEPS),
      }));
      const directCallDep = callInfo && callInfo.calleeName
        ? [{
            callSiteKey,
            calleeName: callInfo.calleeName,
            sanitizedFor: new Set(),
            isUnresolvedSanitization: false,
            steps: [{ type: "call_return_bound", callee: callInfo.calleeName, relativePath, line: exprNode.startPosition.row + 1 }],
          }]
        : [];
      const wrappedCalls = (combined.callDeps || []).map((cd) => ({
        ...cd,
        isUnresolvedSanitization: cd.sanitizedFor.size === 0 ? true : cd.isUnresolvedSanitization,
        steps: [...(cd.steps || []), { type: "unrecognized_call", expression: exprNode.text.slice(0, 120), line: exprNode.startPosition.row + 1 }].slice(-MAX_PATH_STEPS),
      }));
      const mergedCalls = mergeCallDeps([wrappedCalls, directCallDep]);

      if (combined.isTainted) {
        const alreadySanitized = combined.sanitizedFor && combined.sanitizedFor.size > 0 && !combined.isUnresolvedSanitization;
        return {
          isTainted: true,
          source: combined.source,
          sanitizedFor: new Set(combined.sanitizedFor),
          isUnresolvedSanitization: alreadySanitized ? false : true,
          usedTaintedVars: combined.usedTaintedVars,
          pathSteps: [
            ...combined.pathSteps,
            {
              type: "unrecognized_call",
              expression: exprNode.text.slice(0, 120),
              line: exprNode.startPosition.row + 1,
              location: makeLocation(exprNode),
            },
          ].slice(-MAX_PATH_STEPS),
          paramDeps: wrappedParams,
          callDeps: mergedCalls,
        };
      }
      return { ...clean, paramDeps: wrappedParams, callDeps: mergedCalls };
    }

    // 5. Direct Variable Read FOURTH (lexical scope-aware lookup)
    if (VAR_IDENTIFIER_TYPES.has(exprNode.type)) {
      const key = resolveVarKey(exprNode.text);
      if (taintMap.has(key)) {
        const parentTaint = taintMap.get(key);
        const paramDeps = (parentTaint.paramDeps || []).map((p) => ({
          ...p,
          sanitizedFor: new Set(p.sanitizedFor),
          steps: [...(p.steps || [])],
        }));
        const callDeps = (parentTaint.callDeps || []).map((c) => ({
          ...c,
          sanitizedFor: new Set(c.sanitizedFor),
          steps: [...(c.steps || [])],
        }));
        return {
          isTainted: Boolean(parentTaint.source),
          source: parentTaint.source,
          sanitizedFor: new Set(parentTaint.sanitizedFor),
          confirmedExceptFor: parentTaint.confirmedExceptFor instanceof Set ? new Set(parentTaint.confirmedExceptFor) : null,
          isUnresolvedSanitization: parentTaint.isUnresolvedSanitization,
          usedTaintedVars: parentTaint.source ? [exprNode.text] : [],
          pathSteps: [...parentTaint.propagationPath],
          paramDeps,
          callDeps,
        };
      }
      // Also aggregate any tainted fields of this whole object if passed wholesale to a sink
      const prefix = `${key}.`;
      const fieldStates = [];
      for (const [k, st] of taintMap.entries()) {
        if (k.startsWith(prefix)) {
          fieldStates.push({
            isTainted: Boolean(st.source),
            source: st.source,
            sanitizedFor: st.sanitizedFor,
            isUnresolvedSanitization: st.isUnresolvedSanitization,
            usedTaintedVars: [st.variable],
            pathSteps: st.propagationPath,
            paramDeps: st.paramDeps || [],
          });
        }
      }
      if (fieldStates.length > 0) {
        return combineTaintResults(fieldStates, null, null);
      }
      return clean;
    }

    if (QUALIFIED_NODE_TYPES.has(exprNode.type)) {
      return clean;
    }

    // 6. Compound Expressions (concatenation, templates, ternary, arrays, object literals)
    const childResults = [];
    for (let i = 0; i < exprNode.namedChildCount; i++) {
      const child = exprNode.namedChild(i);
      if (NESTED_FUNCTION_TYPES.has(child.type)) continue;
      const res = evaluateExpression(child);
      if (res.isTainted || (res.paramDeps && res.paramDeps.length > 0) || (res.callDeps && res.callDeps.length > 0)) {
        childResults.push(res);
      }
    }

    if (childResults.length === 0) return clean;

    const isUnwrappingOnly =
      exprNode.type === "parenthesized_expression" ||
      exprNode.type === "template_substitution" ||
      exprNode.type === "interpolation" ||
      exprNode.type === "equals_value_clause" ||
      exprNode.type === "try_expression";

    return combineTaintResults(
      childResults,
      isUnwrappingOnly ? null : exprNode,
      isUnwrappingOnly ? null : "propagated_in_expression"
    );
  }

  function recordBinding(varName, targetKey, evalRes, stepType, locNode) {
    if (!varName) return;
    const isFieldKey = targetKey.includes(".");
    if (isFieldKey) {
      const rootKey = targetKey.split(".")[0];
      if (!taintMap.has(targetKey) && countFieldsForRoot(rootKey) >= MAX_FIELDS_PER_OBJECT) {
        return;
      }
    } else {
      // Clear any child field keys on whole-variable overwrite
      const prefix = `${targetKey}.`;
      for (const k of Array.from(taintMap.keys())) {
        if (k.startsWith(prefix)) taintMap.delete(k);
      }
    }

    if (evalRes.isTainted || (evalRes.paramDeps && evalRes.paramDeps.length > 0) || (evalRes.callDeps && evalRes.callDeps.length > 0)) {
      taintMap.set(targetKey, {
        variable: varName,
        source: evalRes.source || null,
        sanitizedFor: new Set(evalRes.sanitizedFor),
        confirmedExceptFor: evalRes.confirmedExceptFor instanceof Set ? new Set(evalRes.confirmedExceptFor) : null,
        isUnresolvedSanitization: Boolean(evalRes.isUnresolvedSanitization),
        propagationPath: evalRes.isTainted
          ? [
              ...evalRes.pathSteps,
              {
                type: stepType,
                variable: varName,
                line: locNode.startPosition.row + 1,
                location: makeLocation(locNode),
              },
            ].slice(-MAX_PATH_STEPS)
          : [],
        paramDeps: (evalRes.paramDeps || []).map((pd) => ({
          ...pd,
          sanitizedFor: new Set(pd.sanitizedFor),
          steps: [
            ...(pd.steps || []),
            { type: stepType, variable: varName, line: locNode.startPosition.row + 1 },
          ].slice(-MAX_PATH_STEPS),
        })),
        callDeps: (evalRes.callDeps || []).map((cd) => ({
          ...cd,
          sanitizedFor: new Set(cd.sanitizedFor),
          steps: [
            ...(cd.steps || []),
            { type: stepType, variable: varName, line: locNode.startPosition.row + 1 },
          ].slice(-MAX_PATH_STEPS),
        })),
      });
    } else if (taintMap.has(targetKey)) {
      taintMap.delete(targetKey);
    }
  }

  function emitFindingForSink({ sink, activeTaint, isParameterizedSafe, statusOverride = null, emitSinks }) {
    if (!emitSinks) return;
    const sinkLoc = sink.location;
    const sinkKey = `${sink.line}:${sink.category}:${sink.callee}:${sinkLoc.byteOffsetStart}`;
    if (!emittedSinkKeys.has(sinkKey)) {
      emittedSinkKeys.add(sinkKey);
      sinksIdentified.push({
        ruleId: sink.ruleId,
        category: sink.category,
        severity: sink.severity,
        confidence: sink.confidence || null,
        matchEvidence: sink.matchEvidence || null,
        cwe: sink.cwe,
        owasp: sink.owasp,
        framework: sink.framework,
        callee: sink.callee,
        receiver: sink.receiver,
        line: sink.line,
        location: sinkLoc,
      });
    }

    if (!activeTaint) return;
    const isSanitized = Boolean(
      isParameterizedSafe ||
        (!activeTaint.isUnresolvedSanitization && activeTaint.sanitizedFor && activeTaint.sanitizedFor.has(sink.category))
    );

    let status = statusOverride || "confirmed";
    let severity = sink.severity;
    const confirmedOnCategory = Boolean(
      !isSanitized &&
      activeTaint.confirmedExceptFor instanceof Set &&
      !activeTaint.confirmedExceptFor.has(sink.category) &&
      statusOverride !== "potential" &&
      sink.confidence !== "potential"
    );
    if (isSanitized) {
      status = "sanitized";
      severity = "info";
    } else if (!confirmedOnCategory && (activeTaint.isUnresolvedSanitization || sink.confidence === "potential" || status === "potential")) {
      status = "potential";
      if (severity === "critical" || severity === "high") severity = "medium";
    }

    const completePath = [
      ...(activeTaint.pathSteps || []),
      {
        type: "sink_reached",
        callee: sink.callee,
        sinkCategory: sink.category,
        relativePath,
        line: sink.line,
        location: sinkLoc,
      },
    ].slice(-MAX_PATH_STEPS);

    const col = sinkLoc.startColumn || 0;
    const safeSym = functionSymbolId.replace(/[^\w.-]/g, "_");
    // Guaranteed unique across multiple sinks on the exact same line (L + C + byteOffsetStart)
    const findingId = `taint_${safeSym}_${sink.category}_L${sink.line}_C${col}_${sinkLoc.byteOffsetStart}`;

    if (!emittedFindingKeys.has(findingId)) {
      emittedFindingKeys.add(findingId);
      const confidence = status === "confirmed" ? "high" : (status === "sanitized" ? "high" : "medium");
      const srcExpr = activeTaint.source ? activeTaint.source.expression : "untrusted";
      const findingObj = {
        id: findingId,
        ruleId: sink.ruleId || null,
        cwe: sink.cwe || null,
        owasp: sink.owasp || null,
        framework: sink.framework || null,
        scope: "intra",
        remediation: sink.remediation || null,
        functionSymbolId,
        functionName,
        fileId,
        relativePath,
        sinkCategory: sink.category,
        severity,
        status,
        confidence,
        message: isSanitized
          ? `Tainted data reaches ${sink.category} sink '${sink.callee}' through validated/sanitized path.`
          : (status === "potential"
              ? `Potential ${sink.category} vulnerability: untrusted data flows to '${sink.callee}' with unresolved transformation.`
              : `Confirmed unsafe taint flow: untrusted data reaches ${sink.category} sink '${sink.callee}' without sanitization.`),
        source: activeTaint.source,
        sink: {
          category: sink.category,
          callee: sink.callee,
          receiver: sink.receiver,
          line: sink.line,
          location: sinkLoc,
        },
        propagationPath: completePath,
        isSanitized,
      };
      findingObj.fingerprint = computeFindingFingerprint(findingObj);
      findings.push(findingObj);
    }
    return findingId;
  }

  function recordParamFlowToSink(sink, evalRes, isParameterizedSafe, linkedFindingId = null) {
    if (!evalRes) return;
    for (const pd of evalRes.paramDeps || []) {
      const key = `${pd.paramIndex}:${sink.category}:${sink.line}:${sink.location.byteOffsetStart}`;
      if (seenParamSinkKeys.has(key)) continue;
      seenParamSinkKeys.add(key);
      paramFlowsToSinks.push({
        paramIndex: pd.paramIndex,
        paramName: pd.paramName,
        sinkCategory: sink.category,
        ruleId: sink.ruleId,
        cwe: sink.cwe,
        owasp: sink.owasp,
        framework: sink.framework,
        remediation: sink.remediation,
        callee: sink.callee,
        receiver: sink.receiver,
        severity: sink.severity,
        sanitizedFor: Array.from(pd.sanitizedFor || []),
        isUnresolvedSanitization: Boolean(pd.isUnresolvedSanitization),
        isParameterizedSafe: Boolean(isParameterizedSafe),
        sinkLine: sink.line,
        sinkLocation: sink.location,
        steps: [
          ...(pd.steps || []),
          { type: "sink_reached", callee: sink.callee, sinkCategory: sink.category, relativePath, line: sink.line },
        ].slice(-MAX_PATH_STEPS),
      });
    }
    for (const cd of evalRes.callDeps || []) {
      const key = `${cd.callSiteKey}:${sink.category}:${sink.line}:${sink.location.byteOffsetStart}`;
      if (seenCallSinkKeys.has(key)) continue;
      seenCallSinkKeys.add(key);
      callResultFlowsToSinks.push({
        callSiteKey: cd.callSiteKey,
        calleeName: cd.calleeName,
        linkedFindingId,
        sinkCategory: sink.category,
        ruleId: sink.ruleId,
        cwe: sink.cwe,
        owasp: sink.owasp,
        framework: sink.framework,
        remediation: sink.remediation,
        callee: sink.callee,
        receiver: sink.receiver,
        severity: sink.severity,
        sanitizedFor: Array.from(cd.sanitizedFor || []),
        isUnresolvedSanitization: Boolean(cd.isUnresolvedSanitization),
        isParameterizedSafe: Boolean(isParameterizedSafe),
        sinkLine: sink.line,
        sinkLocation: sink.location,
        steps: [
          ...(cd.steps || []),
          { type: "sink_reached", callee: sink.callee, sinkCategory: sink.category, relativePath, line: sink.line },
        ].slice(-MAX_PATH_STEPS),
      });
    }
  }

  function recordOutboundCall(callNode, assignedToVar = null) {
    const callInfo = extractCallInfo(callNode);
    if (!callInfo || !callInfo.calleeName) return;
    const callSiteKey = `${relativePath}#${functionName}#L${callNode.startPosition.row + 1}#C${callNode.startPosition.column}#${callNode.startIndex}`;
    if (seenOutboundKeys.has(callSiteKey)) return;

    const evaluatedArgs = callInfo.args.map((arg, index) => {
      const res = evaluateExpression(arg);
      if (res.isTainted) {
        return {
          index,
          state: "tainted",
          source: res.source,
          sanitizedFor: Array.from(res.sanitizedFor),
          isUnresolvedSanitization: Boolean(res.isUnresolvedSanitization),
          steps: res.pathSteps.slice(-MAX_PATH_STEPS),
          paramDeps: res.paramDeps.map((p) => ({
            paramIndex: p.paramIndex,
            sanitizedFor: Array.from(p.sanitizedFor),
            isUnresolvedSanitization: Boolean(p.isUnresolvedSanitization),
            hasDirectParamFlow: Boolean(p.hasDirectParamFlow),
            viaCallSiteKeys: Array.isArray(p.viaCallSiteKeys) ? [...p.viaCallSiteKeys] : [],
            steps: p.steps.slice(-MAX_PATH_STEPS),
          })),
          callDeps: (res.callDeps || []).map((c) => ({
            callSiteKey: c.callSiteKey,
            calleeName: c.calleeName,
            sanitizedFor: Array.from(c.sanitizedFor || []),
            isUnresolvedSanitization: Boolean(c.isUnresolvedSanitization),
            steps: (c.steps || []).slice(-MAX_PATH_STEPS),
          })),
        };
      }
      if (res.paramDeps && res.paramDeps.length > 0) {
        return {
          index,
          state: "param",
          paramDeps: res.paramDeps.map((p) => ({
            paramIndex: p.paramIndex,
            sanitizedFor: Array.from(p.sanitizedFor),
            isUnresolvedSanitization: Boolean(p.isUnresolvedSanitization),
            hasDirectParamFlow: Boolean(p.hasDirectParamFlow),
            viaCallSiteKeys: Array.isArray(p.viaCallSiteKeys) ? [...p.viaCallSiteKeys] : [],
            steps: p.steps.slice(-MAX_PATH_STEPS),
          })),
          callDeps: (res.callDeps || []).map((c) => ({
            callSiteKey: c.callSiteKey,
            calleeName: c.calleeName,
            sanitizedFor: Array.from(c.sanitizedFor || []),
            isUnresolvedSanitization: Boolean(c.isUnresolvedSanitization),
            steps: (c.steps || []).slice(-MAX_PATH_STEPS),
          })),
        };
      }
      if (res.callDeps && res.callDeps.length > 0) {
        return {
          index,
          state: "call_result",
          callDeps: res.callDeps.map((c) => ({
            callSiteKey: c.callSiteKey,
            calleeName: c.calleeName,
            sanitizedFor: Array.from(c.sanitizedFor || []),
            isUnresolvedSanitization: Boolean(c.isUnresolvedSanitization),
            steps: (c.steps || []).slice(-MAX_PATH_STEPS),
          })),
        };
      }
      return { index, state: "clean" };
    });

    seenOutboundKeys.add(callSiteKey);
    outboundCalls.push({
      callSiteKey,
      calleeName: callInfo.calleeName,
      receiver: callInfo.receiver,
      line: callNode.startPosition.row + 1,
      byteOffsetStart: callNode.startIndex,
      args: evaluatedArgs,
      assignedToVar: assignedToVar ? resolveVarKey(assignedToVar) : null,
      assignedVarName: assignedToVar || null,
    });

    // Record M5 HOF callback captured taint for inline arrow/function arguments (e.g. `arr.map(x => sink(x))`)
    if (
      callInfo.receiverNode &&
      ["map", "forEach", "filter", "flatMap", "then"].includes(callInfo.calleeName)
    ) {
      const recvEval = evaluateExpression(callInfo.receiverNode);
      if (recvEval.isTainted) {
        for (const arg of callInfo.args) {
          if (NESTED_FUNCTION_TYPES.has(arg.type)) {
            const pNames = extractFunctionParamNames(arg);
            if (pNames[0]) {
              const snap = cloneTaintMap(taintMap);
              snap.set(`${pNames[0]}#s0`, {
                variable: pNames[0],
                source: recvEval.source,
                sanitizedFor: new Set(recvEval.sanitizedFor),
                isUnresolvedSanitization: recvEval.isUnresolvedSanitization,
                propagationPath: [...recvEval.pathSteps],
                paramDeps: [],
              });
              capturedSnapshots.set(nodeSpanKey(arg), snap);
            }
          }
        }
      }
    }
  }

  function checkSinkCall(callNode, emitSinks, assignedToVar = null) {
    // Handle out-param source APIs like C `fgets(buf, len, stdin)` or `scanf(..., buf)`
    if (CALL_NODE_TYPES.has(callNode.type)) {
      const callInfo = extractCallInfo(callNode);
      if (callInfo) {
        const srcRules = registry.getRules(grammarId, "source", activeFrameworks).filter(
          (r) => r.match.outParamIndex !== null && r.match.callees.includes(callInfo.calleeName)
        );
        for (const r of srcRules) {
          const arg = callInfo.args[r.match.outParamIndex];
          if (arg && VAR_IDENTIFIER_TYPES.has(arg.type)) {
            const srcObj = {
              ruleId: r.id,
              type: r.sourceType || "stdin_input",
              category: r.category,
              framework: r.framework || null,
              confidence: r.confidence || "confirmed",
              expression: callNode.text,
              line: callNode.startPosition.row + 1,
              location: makeLocation(callNode),
            };
            recordSource(srcObj);
            const targetKey = resolveVarKey(arg.text);
            recordBinding(arg.text, targetKey, {
              isTainted: true,
              source: srcObj,
              sanitizedFor: new Set(),
              isUnresolvedSanitization: false,
              pathSteps: [{ type: "source_introduced", expression: callNode.text, line: srcObj.line, location: srcObj.location }],
              paramDeps: [],
            }, "assignment", arg);
          }
        }
      }
    }

    const sink = identifySink(callNode, { grammarId, registry, importContext, activeFrameworks });
    if (sink && emitSinks) {
      const sinkKey = `${sink.line}:${sink.category}:${sink.callee}:${sink.location.byteOffsetStart}`;
      if (!emittedSinkKeys.has(sinkKey)) {
        emittedSinkKeys.add(sinkKey);
        sinksIdentified.push({
          ruleId: sink.ruleId,
          category: sink.category,
          severity: sink.severity,
          confidence: sink.confidence || null,
          matchEvidence: sink.matchEvidence || null,
          cwe: sink.cwe,
          owasp: sink.owasp,
          framework: sink.framework,
          callee: sink.callee,
          receiver: sink.receiver,
          line: sink.line,
          location: sink.location,
        });
      }

      const indices =
        sink.sensitiveArgs === "all"
          ? sink.args.map((_, idx) => idx)
          : (Array.isArray(sink.sensitiveArgs) ? sink.sensitiveArgs : [sink.sensitiveArgIndex]);

      const argEvaluations = [];
      for (const idx of indices) {
        if (sink.args[idx]) {
          argEvaluations.push(evaluateExpression(sink.args[idx]));
        }
      }

      const combinedArgsEval = combineTaintResults(argEvaluations, null, null);

      const extractStaticSqlText = (expr) => {
        if (!expr) return null;
        let cur = expr;
        while (cur && (cur.type === "parenthesized_expression" || cur.type === "equals_value_clause")) {
          cur = cur.namedChild(0);
        }
        if (!cur) return null;
        if (
          cur.type === "string" ||
          cur.type === "string_literal" ||
          cur.type === "interpreted_string_literal" ||
          cur.type === "raw_string_literal" ||
          cur.type === "line_string_literal" ||
          cur.type === "multi_line_string_literal" ||
          cur.type === "template_string"
        ) {
          if (hasInterpolationChildren(cur)) return null;
          return cur.text.replace(/^["'`]|["'`]$/g, "");
        }
        if (cur.type === "binary_expression" && cur.text.includes("+")) {
          const left = cur.childForFieldName("left") || cur.namedChild(0);
          const right = cur.childForFieldName("right") || cur.namedChild(1);
          const lStr = extractStaticSqlText(left);
          const rStr = extractStaticSqlText(right);
          if (lStr !== null && rStr !== null) return lStr + rStr;
        }
        return null;
      };

      const hasSqlPlaceholder = (sqlText) => {
        if (!sqlText) return false;
        if (/\?|\$\d+|:\w+|@\w+/.test(sqlText)) return true;
        if (lang === "python" && /%(?:\([^)]+\))?s/.test(sqlText)) return true;
        return false;
      };

      // Parameterized SQL check (clean query arg with real placeholder + params args after queryIdx carry taint/param)
      let isParameterizedSafe = false;
      let paramsEval = null;
      const queryIdx = Number.isInteger(indices[0]) ? indices[0] : 0;
      if (
        sink.category === "sql_injection" &&
        sink.supportsParameterization &&
        !combinedArgsEval.isTainted &&
        sink.args.length > queryIdx + 1
      ) {
        const queryArg = sink.args[queryIdx];
        let queryText = extractStaticSqlText(queryArg);
        if (queryText === null && queryArg && VAR_IDENTIFIER_TYPES.has(queryArg.type)) {
          queryText = cleanStringVars.get(resolveVarKey(queryArg.text)) || null;
        }
        if (hasSqlPlaceholder(queryText)) {
          const trailingEvals = sink.args.slice(queryIdx + 1).map((a) => evaluateExpression(a));
          paramsEval = combineTaintResults(trailingEvals, null, null);
          if (paramsEval && paramsEval.isTainted) isParameterizedSafe = true;
        }
      }

      let emittedId = null;
      if (combinedArgsEval.isTainted || isParameterizedSafe) {
        emittedId = emitFindingForSink({
          sink,
          activeTaint: isParameterizedSafe ? paramsEval : combinedArgsEval,
          isParameterizedSafe,
          emitSinks,
        });
      }

      // Record M3 parameter-to-sink & call-result-to-sink summary entries
      if (!sink.supportsParameterization || (combinedArgsEval.paramDeps && combinedArgsEval.paramDeps.length > 0) || (combinedArgsEval.callDeps && combinedArgsEval.callDeps.length > 0)) {
        recordParamFlowToSink(sink, combinedArgsEval, false, emittedId);
      }
      if (sink.supportsParameterization && paramsEval && ((paramsEval.paramDeps && paramsEval.paramDeps.length > 0) || (paramsEval.callDeps && paramsEval.callDeps.length > 0))) {
        recordParamFlowToSink(sink, paramsEval, true, emittedId);
      }
    }

    if (!sink && !NEW_EXPR_TYPES.has(callNode.type)) {
      recordOutboundCall(callNode, assignedToVar);
    }

    // Recurse into nested sink calls inside function/constructor target, receiver, or arguments
    const fnChild = callNode.childForFieldName("function");
    if (fnChild && (NEW_EXPR_TYPES.has(fnChild.type) || CALL_NODE_TYPES.has(fnChild.type))) {
      scanSinksInExpr(fnChild, emitSinks);
    }
    const callInfo = extractCallInfo(callNode);
    if (callInfo) {
      if (callInfo.receiverNode) scanSinksInExpr(callInfo.receiverNode, emitSinks);
      for (const arg of callInfo.args) scanSinksInExpr(arg, emitSinks);
    }
  }

  function checkHtmlTemplateReturn(retNode, emitSinks) {
    if (!retNode || retNode.namedChildCount === 0) return;
    const valNode = retNode.namedChild(0);
    if (!valNode || !INTERPOLATED_STRING_TYPES.has(valNode.type) || !hasInterpolationChildren(valNode)) {
      return;
    }
    if (!/<[a-zA-Z!][\s\S]*>/.test(valNode.text)) return;

    const rules = registry.getRules(grammarId, "sink", activeFrameworks).filter(
      (r) => r.match.nodeKind === "template_return"
    );
    if (rules.length === 0) return;
    const rule = rules[0];

    const evalRes = evaluateExpression(valNode);
    const sink = {
      ruleId: rule.id,
      category: rule.category,
      severity: "medium",
      confidence: "potential",
      cwe: rule.cwe,
      owasp: rule.owasp,
      framework: rule.framework,
      remediation: rule.remediation,
      callee: "html_template_return",
      receiver: null,
      line: retNode.startPosition.row + 1,
      location: makeLocation(retNode),
    };
    if (evalRes.isTainted) {
      emitFindingForSink({ sink, activeTaint: evalRes, statusOverride: "potential", emitSinks });
    }
    recordParamFlowToSink(sink, evalRes, false);
  }

  function scanSinksInExpr(node, emitSinks) {
    if (!node) return;
    if (NESTED_FUNCTION_TYPES.has(node.type)) {
      if (!capturedSnapshots.has(nodeSpanKey(node))) {
        capturedSnapshots.set(nodeSpanKey(node), cloneTaintMap(taintMap));
      }
      return;
    }
    if (CALL_NODE_TYPES.has(node.type) || NEW_EXPR_TYPES.has(node.type)) {
      checkSinkCall(node, emitSinks);
      return;
    }
    for (let i = 0; i < node.namedChildCount; i++) {
      scanSinksInExpr(node.namedChild(i), emitSinks);
    }
  }

  function checkDomAssignmentSink(leftNode, rightNode, emitSinks) {
    if (!leftNode || !MEMBER_NODE_TYPES.has(leftNode.type)) return false;
    const target = extractMemberTargetPath(leftNode);
    if (!target || !target.leafProp) return false;

    const propRules = registry.getRules(grammarId, "sink", activeFrameworks).filter(
      (r) => r.match.nodeKind === "property_assignment"
    );
    for (const rule of propRules) {
      if (rule.match.excludeProperties.includes(target.leafProp)) return false;
      if (rule.match.properties.includes(target.leafProp)) {
        const evalRes = evaluateExpression(rightNode);
        const sink = {
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          owasp: rule.owasp,
          framework: rule.framework,
          remediation: rule.remediation,
          callee: target.leafProp,
          receiver: target.rootName,
          line: leftNode.startPosition.row + 1,
          location: makeLocation(leftNode),
        };
        if (evalRes.isTainted) {
          emitFindingForSink({ sink, activeTaint: evalRes, emitSinks });
        } else {
          emitFindingForSink({ sink, activeTaint: null, emitSinks });
        }
        recordParamFlowToSink(sink, evalRes, false);
        return true;
      }
    }
    return false;
  }

  function handleBindingStatement(lhsNode, rhsNode, { isDeclaration, isVarHoisted, stepType, emitSinks }) {
    if (!lhsNode || !rhsNode) return;

    // 1. Check DOM HTML assignment sinks (innerHTML / outerHTML, excluding textContent)
    if (!isDeclaration && MEMBER_NODE_TYPES.has(lhsNode.type)) {
      scanSinksInExpr(rhsNode, emitSinks);
      checkDomAssignmentSink(lhsNode, rhsNode, emitSinks);
      const target = extractMemberTargetPath(lhsNode);
      if (target && target.fieldPath) {
        const rootKey = resolveVarKey(target.rootName);
        const evalRes = evaluateExpression(rhsNode);
        recordBinding(`${target.rootName}.${target.fieldPath}`, `${rootKey}.${target.fieldPath}`, evalRes, stepType, lhsNode);
      }
      return;
    }

    // Extract single assigned variable name for M3 outbound call return tracking
    const names = extractBoundIdentifiers(lhsNode);
    const singleTargetName = names.length === 1 ? names[0] : null;
    if (CALL_NODE_TYPES.has(rhsNode.type) || NEW_EXPR_TYPES.has(rhsNode.type)) {
      checkSinkCall(rhsNode, emitSinks, singleTargetName);
    } else {
      scanSinksInExpr(rhsNode, emitSinks);
    }

    if (names.length === 0) return;

    // Object literal `{ a: src, b: "ok" }` -> field-sensitive taint population (M5)
    if (singleTargetName && rhsNode.type === "object") {
      const targetKey = isDeclaration ? bindDeclarationKey(singleTargetName, isVarHoisted) : resolveVarKey(singleTargetName);
      recordBinding(singleTargetName, targetKey, { isTainted: false, paramDeps: [] }, stepType, lhsNode);
      let fieldCount = 0;
      for (let i = 0; i < rhsNode.namedChildCount && fieldCount < MAX_FIELDS_PER_OBJECT; i++) {
        const pair = rhsNode.namedChild(i);
        if (pair.type === "pair" || pair.type === "shorthand_property_identifier") {
          const kNode = pair.type === "pair" ? (pair.childForFieldName("key") || pair.namedChild(0)) : pair;
          const vNode = pair.type === "pair" ? (pair.childForFieldName("value") || pair.namedChild(1)) : pair;
          if (kNode && vNode) {
            const propName = kNode.text.replace(/^["']|["']$/g, "");
            const fEval = evaluateExpression(vNode);
            if (fEval.isTainted || (fEval.paramDeps && fEval.paramDeps.length > 0)) {
              recordBinding(`${singleTargetName}.${propName}`, `${targetKey}.${propName}`, fEval, stepType, pair);
              fieldCount++;
            }
          }
        }
      }
      return;
    }

    // Object copy / alias (`const copy = obj;`) -> copy child field states cleanly (M5)
    if (singleTargetName && VAR_IDENTIFIER_TYPES.has(rhsNode.type)) {
      const srcKey = resolveVarKey(rhsNode.text);
      const targetKey = isDeclaration ? bindDeclarationKey(singleTargetName, isVarHoisted) : resolveVarKey(singleTargetName);
      const evalRes = evaluateExpression(rhsNode);
      recordBinding(singleTargetName, targetKey, evalRes, stepType, lhsNode);
      const srcPrefix = `${srcKey}.`;
      let copied = 0;
      for (const [k, st] of Array.from(taintMap.entries())) {
        if (k.startsWith(srcPrefix) && copied < MAX_FIELDS_PER_OBJECT) {
          const suffix = k.slice(srcPrefix.length);
          taintMap.set(`${targetKey}.${suffix}`, {
            ...st,
            variable: `${singleTargetName}.${suffix}`,
            sanitizedFor: new Set(st.sanitizedFor),
            propagationPath: [...st.propagationPath],
            paramDeps: [...(st.paramDeps || [])],
          });
          copied++;
        }
      }
      return;
    }

    // Pairwise tuple/list unpacking when both sides align in item count
    const rhsItems = [];
    if (
      (rhsNode.type === "expression_list" || rhsNode.type === "array" || rhsNode.type === "tuple") &&
      rhsNode.namedChildCount === names.length
    ) {
      for (let i = 0; i < rhsNode.namedChildCount; i++) {
        rhsItems.push(rhsNode.namedChild(i));
      }
    }

    if (rhsItems.length === names.length && names.length > 1) {
      for (let i = 0; i < names.length; i++) {
        const evalRes = evaluateExpression(rhsItems[i]);
        const targetKey = isDeclaration ? bindDeclarationKey(names[i], isVarHoisted) : resolveVarKey(names[i]);
        recordBinding(names[i], targetKey, evalRes, stepType, lhsNode);
      }
      return;
    }

    const evalRes = evaluateExpression(rhsNode);
    for (const varName of names) {
      const targetKey = isDeclaration ? bindDeclarationKey(varName, isVarHoisted) : resolveVarKey(varName);
      if (names.length === 1 && !evalRes.isTainted) {
        let cur = rhsNode;
        while (cur && (cur.type === "parenthesized_expression" || cur.type === "equals_value_clause")) cur = cur.namedChild(0);
        if (
          cur &&
          (cur.type === "string" || cur.type === "string_literal" || cur.type === "interpreted_string_literal" || cur.type === "raw_string_literal" || cur.type === "template_string") &&
          !hasInterpolationChildren(cur)
        ) {
          cleanStringVars.set(targetKey, cur.text.replace(/^["'`]|["'`]$/g, ""));
        } else {
          cleanStringVars.delete(targetKey);
        }
      } else {
        cleanStringVars.delete(targetKey);
      }
      recordBinding(varName, targetKey, evalRes, stepType, lhsNode);
    }
  }

  function walkIfChain(node, emitSinks) {
    const preState = cloneTaintMap(taintMap);
    const preGuards = cloneGuardedMap(guardedExpressions);
    const branchOutputs = [];
    let hasTerminalElse = false;
    const negativeGuards = [];

    const applyGuardList = (guardsList, locNode) => {
      for (const g of guardsList) {
        applyGuardSanitization(g.targetExpr || g.varName, g.neutralizes, g.guardLabel, locNode);
      }
    };

    const cond = node.childForFieldName("condition") || node.namedChild(0);
    if (cond) scanSinksInExpr(cond, emitSinks);

    const guards = detectConditionGuards(cond);
    let consequenceTerminates = false;

    const consequence = node.childForFieldName("consequence") || node.childForFieldName("body");
    if (consequence) {
      taintMap = cloneTaintMap(preState);
      guardedExpressions = cloneGuardedMap(preGuards);
      applyGuardList(guards.filter((g) => g.appliesOnTrue), cond);
      walk(consequence, emitSinks);
      consequenceTerminates = blockAlwaysTerminates(consequence);
      if (!consequenceTerminates) {
        branchOutputs.push(cloneTaintMap(taintMap));
      }
    } else if (node.namedChildCount > 1) {
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch !== cond && ch.type !== "elif_clause" && ch.type !== "else_if_clause" && ch.type !== "else_clause") {
          taintMap = cloneTaintMap(preState);
          guardedExpressions = cloneGuardedMap(preGuards);
          applyGuardList(guards.filter((g) => g.appliesOnTrue), cond);
          walk(ch, emitSinks);
          consequenceTerminates = blockAlwaysTerminates(ch);
          if (!consequenceTerminates) {
            branchOutputs.push(cloneTaintMap(taintMap));
          }
          break;
        }
      }
    }

    for (const g of guards) {
      if (!g.appliesOnTrue) negativeGuards.push({ guard: g, locNode: cond });
    }

    const applyNegativeGuards = () => {
      for (const entry of negativeGuards) {
        applyGuardSanitization(
          entry.guard.targetExpr || entry.guard.varName,
          entry.guard.neutralizes,
          entry.guard.guardLabel,
          entry.locNode
        );
      }
    };

    const alternative = node.childForFieldName("alternative");
    if (alternative) {
      taintMap = cloneTaintMap(preState);
      guardedExpressions = cloneGuardedMap(preGuards);
      applyNegativeGuards();
      if (alternative.type === "else_clause") {
        let innerIf = null;
        for (let i = 0; i < alternative.namedChildCount; i++) {
          const ch = alternative.namedChild(i);
          if (ch.type === "if_statement" || ch.type === "if_expression") {
            innerIf = ch;
            break;
          }
        }
        if (innerIf) {
          const innerAllTerminated = walkIfChain(innerIf, emitSinks);
          hasTerminalElse = true;
          if (!innerAllTerminated) branchOutputs.push(cloneTaintMap(taintMap));
        } else {
          hasTerminalElse = true;
          walk(alternative, emitSinks);
          if (!blockAlwaysTerminates(alternative)) {
            branchOutputs.push(cloneTaintMap(taintMap));
          }
        }
      } else if (alternative.type === "if_statement" || alternative.type === "if_expression") {
        const innerAllTerminated = walkIfChain(alternative, emitSinks);
        hasTerminalElse = true;
        if (!innerAllTerminated) branchOutputs.push(cloneTaintMap(taintMap));
      } else {
        hasTerminalElse = true;
        walk(alternative, emitSinks);
        if (!blockAlwaysTerminates(alternative)) {
          branchOutputs.push(cloneTaintMap(taintMap));
        }
      }
    } else {
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch.type === "elif_clause" || ch.type === "else_if_clause") {
          const elifCond = ch.childForFieldName("condition") || ch.namedChild(0);
          const elifGuards = detectConditionGuards(elifCond);
          taintMap = cloneTaintMap(preState);
          guardedExpressions = cloneGuardedMap(preGuards);
          applyNegativeGuards();
          if (elifCond) scanSinksInExpr(elifCond, emitSinks);
          applyGuardList(elifGuards.filter((g) => g.appliesOnTrue), elifCond);
          let elifTerminates = false;
          for (let j = 0; j < ch.namedChildCount; j++) {
            const sub = ch.namedChild(j);
            if (sub !== elifCond) {
              walk(sub, emitSinks);
              if (blockAlwaysTerminates(sub)) elifTerminates = true;
            }
          }
          if (!elifTerminates) {
            branchOutputs.push(cloneTaintMap(taintMap));
          }
          for (const g of elifGuards) {
            if (!g.appliesOnTrue) negativeGuards.push({ guard: g, locNode: elifCond });
          }
        } else if (ch.type === "else_clause") {
          hasTerminalElse = true;
          taintMap = cloneTaintMap(preState);
          guardedExpressions = cloneGuardedMap(preGuards);
          applyNegativeGuards();
          walk(ch, emitSinks);
          if (!blockAlwaysTerminates(ch)) {
            branchOutputs.push(cloneTaintMap(taintMap));
          }
        }
      }
    }

    if (!hasTerminalElse) {
      taintMap = cloneTaintMap(preState);
      guardedExpressions = cloneGuardedMap(preGuards);
      applyNegativeGuards();
      branchOutputs.push(cloneTaintMap(taintMap));
      if (!consequenceTerminates || negativeGuards.length === 0) {
        guardedExpressions = preGuards;
      }
    } else {
      guardedExpressions = preGuards;
    }

    taintMap = branchOutputs.length > 0 ? mergeTaintMaps(branchOutputs) : cloneTaintMap(preState);
    return hasTerminalElse && branchOutputs.length === 0;
  }

  function walkSwitch(node, emitSinks) {
    const cond = node.childForFieldName("value") || node.childForFieldName("condition") || node.namedChild(0);
    if (cond) scanSinksInExpr(cond, emitSinks);
    const body = node.childForFieldName("body") || node;
    const preState = cloneTaintMap(taintMap);
    const branchOutputs = [];
    let hasDefault = false;

    for (let i = 0; i < body.namedChildCount; i++) {
      const c = body.namedChild(i);
      if (c.type === "switch_case" || c.type === "switch_default" || c.type === "case_clause" || c.type === "default_clause") {
        if (c.type === "switch_default" || c.type === "default_clause") hasDefault = true;
        taintMap = cloneTaintMap(preState);
        walk(c, emitSinks);
        branchOutputs.push(cloneTaintMap(taintMap));
      }
    }

    if (!hasDefault || branchOutputs.length === 0) {
      branchOutputs.push(cloneTaintMap(preState));
    }
    taintMap = mergeTaintMaps(branchOutputs);
  }

  function walkTryCatch(node, emitSinks) {
    const tryScope = cloneTaintMap(taintMap);
    const tryBody = node.childForFieldName("body") || node.namedChild(0);
    if (tryBody) walk(tryBody, emitSinks);
    const afterTry = cloneTaintMap(taintMap);

    const branchOutputs = [afterTry];
    let finallyNode = node.childForFieldName("finalizer");

    for (let i = 0; i < node.namedChildCount; i++) {
      const ch = node.namedChild(i);
      if (ch.type === "catch_clause" || ch.type === "except_clause") {
        taintMap = mergeTaintMaps([tryScope, afterTry]);
        const cSid = pushScopeForNode(ch);
        for (let j = 0; j < ch.namedChildCount; j++) {
          walk(ch.namedChild(j), emitSinks);
        }
        branchOutputs.push(cloneTaintMap(taintMap));
        popScope(cSid);
      } else if (ch.type === "finally_clause") {
        finallyNode = ch;
      }
    }

    taintMap = mergeTaintMaps(branchOutputs);
    if (finallyNode) walk(finallyNode, emitSinks);
  }

  function walkLoop(node, emitSinks) {
    const loopScopeId = pushScopeForNode(node);

    const initNode = node.childForFieldName("initializer") || node.childForFieldName("init");
    if (initNode) walk(initNode, emitSinks);

    const leftLoopVar = node.childForFieldName("left") || node.childForFieldName("pattern");
    const rightLoopIter = node.childForFieldName("right") || node.childForFieldName("value") || node.childForFieldName("collection");
    if (leftLoopVar && rightLoopIter) {
      scanSinksInExpr(rightLoopIter, emitSinks);
      const iterEval = evaluateExpression(rightLoopIter);
      for (const name of extractBoundIdentifiers(leftLoopVar)) {
        const targetKey = bindDeclarationKey(name, false);
        recordBinding(name, targetKey, iterEval, "assignment", leftLoopVar);
      }
    }

    const condNode = node.childForFieldName("condition");
    const updateNode = node.childForFieldName("increment") || node.childForFieldName("update");
    const loopBody =
      node.childForFieldName("body") ||
      node.childForFieldName("consequence") ||
      (node.namedChildCount > 0 ? node.namedChild(node.namedChildCount - 1) : null);

    const preLoop = cloneTaintMap(taintMap);
    const isDoWhile = node.type === "do_statement" || node.type === "repeat_while_statement";

    let prevSig = taintMapSignature(taintMap);
    for (let pass = 0; pass < MAX_LOOP_PASSES; pass++) {
      if (condNode) scanSinksInExpr(condNode, false);
      if (loopBody) walk(loopBody, false);
      if (updateNode) walk(updateNode, false);

      const joined = isDoWhile ? cloneTaintMap(taintMap) : mergeTaintMaps([preLoop, taintMap]);
      taintMap = joined;
      const sig = taintMapSignature(taintMap);
      if (sig === prevSig) break;
      prevSig = sig;
    }

    if (emitSinks) {
      const stabilized = cloneTaintMap(taintMap);
      if (condNode) scanSinksInExpr(condNode, true);
      if (loopBody) walk(loopBody, true);
      if (updateNode) walk(updateNode, true);
      taintMap = isDoWhile ? cloneTaintMap(taintMap) : mergeTaintMaps([stabilized, taintMap]);
    }

    popScope(loopScopeId);
  }

  function walk(node, emitSinks = true) {
    if (!node) return;
    const type = node.type;

    if (type === "ERROR" || isNodeUnreachableByCfg(node)) return;

    // Nested functions/closures: snapshot captured outer variables cleanly without executing body here
    if (node !== functionNode && NESTED_FUNCTION_TYPES.has(type)) {
      capturedSnapshots.set(nodeSpanKey(node), cloneTaintMap(taintMap));
      return;
    }

    // In top-level module pass, skip class/import/export-wrapper definitions
    if (isTopLevelModule && node !== bodyNode && (type === "class_declaration" || type === "class_definition" || type === "import_statement")) {
      return;
    }

    if (node !== bodyNode && BLOCK_SCOPE_TYPES.has(type)) {
      const sid = pushScopeForNode(node);
      for (let i = 0; i < node.namedChildCount; i++) {
        walk(node.namedChild(i), emitSinks);
      }
      popScope(sid);
      return;
    }

    // JSX `dangerouslySetInnerHTML` attribute sink (M2/M4 React/TSX)
    if (type === "jsx_attribute") {
      const nameNode = node.namedChild(0);
      const valNode = node.namedChild(1);
      const attrName = nameNode ? nameNode.text : "";
      const jsxRules = registry.getRules(grammarId, "sink", activeFrameworks).filter(
        (r) => r.match.nodeKind === "jsx_attribute" && r.match.attributes.includes(attrName)
      );
      if (jsxRules.length > 0 && valNode) {
        const evalRes = evaluateExpression(valNode);
        const rule = jsxRules[0];
        const sink = {
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          owasp: rule.owasp,
          framework: rule.framework,
          remediation: rule.remediation,
          callee: attrName,
          receiver: "JSX",
          line: node.startPosition.row + 1,
          location: makeLocation(node),
        };
        if (evalRes.isTainted) emitFindingForSink({ sink, activeTaint: evalRes, emitSinks });
        else emitFindingForSink({ sink, activeTaint: null, emitSinks });
        recordParamFlowToSink(sink, evalRes, false);
      }
      return;
    }

    // PHP `include` / `require` LFI sinks
    if (lang === "php" && INCLUDE_EXPR_TYPES.has(type)) {
      const arg = node.namedChild(0);
      const includeRules = registry.getRules(grammarId, "sink", activeFrameworks).filter(
        (r) => r.match.nodeKind === "include_expr"
      );
      if (arg && includeRules.length > 0) {
        const evalRes = evaluateExpression(arg);
        const rule = includeRules[0];
        const sink = {
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          owasp: rule.owasp,
          framework: rule.framework,
          remediation: rule.remediation,
          callee: type.replace("_expression", ""),
          receiver: null,
          line: node.startPosition.row + 1,
          location: makeLocation(node),
        };
        if (evalRes.isTainted) emitFindingForSink({ sink, activeTaint: evalRes, emitSinks });
        else emitFindingForSink({ sink, activeTaint: null, emitSinks });
        recordParamFlowToSink(sink, evalRes, false);
      }
      return;
    }

    // A. Variable Declarations
    if (type === "variable_declarator") {
      const patternNode = node.childForFieldName("name") || node.namedChild(0);
      let initNode = node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(1) : null);
      if (initNode && initNode.type === "equals_value_clause") {
        initNode = initNode.namedChild(0);
      }
      if (initNode && NESTED_FUNCTION_TYPES.has(initNode.type)) {
        capturedSnapshots.set(nodeSpanKey(initNode), cloneTaintMap(taintMap));
        return;
      }
      const declParent = node.parent;
      const isVarHoisted = Boolean(declParent && declParent.type === "variable_declaration" && /^\s*var\b/.test(declParent.text));
      handleBindingStatement(patternNode, initNode, {
        isDeclaration: true,
        isVarHoisted,
        stepType: "assignment",
        emitSinks,
      });
      return;
    }

    if (type === "init_declarator") {
      const lhsNode = node.childForFieldName("declarator") || node.namedChild(0);
      const rhsNode = node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(1) : null);
      handleBindingStatement(lhsNode, rhsNode, {
        isDeclaration: true,
        isVarHoisted: false,
        stepType: "assignment",
        emitSinks,
      });
      return;
    }

    if (type === "let_declaration") {
      const lhsNode = node.childForFieldName("pattern") || node.namedChild(0);
      const rhsNode = node.childForFieldName("value");
      handleBindingStatement(lhsNode, rhsNode, {
        isDeclaration: true,
        isVarHoisted: false,
        stepType: "assignment",
        emitSinks,
      });
      return;
    }

    if (type === "short_var_declaration" || type === "var_spec") {
      const lhsNode = node.childForFieldName("left") || node.childForFieldName("name") || node.namedChild(0);
      const rhsNode = node.childForFieldName("right") || node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(node.namedChildCount - 1) : null);
      handleBindingStatement(lhsNode, rhsNode, {
        isDeclaration: true,
        isVarHoisted: false,
        stepType: "assignment",
        emitSinks,
      });
      return;
    }

    if (type === "property_declaration") {
      const lhsNode =
        node.childForFieldName("pattern") ||
        node.namedChildren?.find((c) => c.type === "variable_declaration" || c.type === "multi_variable_declaration" || c.type === "pattern") ||
        node.namedChild(0);
      const rhsNode = findInitializerAfterEquals(node);
      if (lhsNode && rhsNode) {
        handleBindingStatement(lhsNode, rhsNode, {
          isDeclaration: true,
          isVarHoisted: false,
          stepType: "assignment",
          emitSinks,
        });
      }
      return;
    }

    // B. Assignments & Reassignments
    if (type === "assignment_expression" || type === "assignment" || type === "assignment_statement") {
      const leftNode = node.childForFieldName("left") || node.namedChild(0);
      const rightNode = node.childForFieldName("right") || (node.namedChildCount > 1 ? node.namedChild(1) : null);
      handleBindingStatement(leftNode, rightNode, {
        isDeclaration: false,
        isVarHoisted: false,
        stepType: "reassignment",
        emitSinks,
      });
      return;
    }

    // C. Branching
    if (type === "if_statement" || type === "if" || type === "if_expression") {
      walkIfChain(node, emitSinks);
      return;
    }

    if (type === "switch_statement" || type === "switch_expression" || type === "match_expression") {
      walkSwitch(node, emitSinks);
      return;
    }

    if (type === "try_statement" || type === "try_expression") {
      walkTryCatch(node, emitSinks);
      return;
    }

    // D. Loops
    if (
      type === "for_statement" ||
      type === "for_in_statement" ||
      type === "while_statement" ||
      type === "while" ||
      type === "do_statement" ||
      type === "repeat_while_statement" ||
      type === "enhanced_for_statement" ||
      type === "foreach_statement" ||
      type === "for_range_loop" ||
      type === "loop_expression"
    ) {
      walkLoop(node, emitSinks);
      return;
    }

    // E. Returns (record return summary + potential HTML template return XSS + recurse sinks)
    if (type === "return_statement" || type === "return_expression") {
      if (!isTopLevelModule) {
        checkHtmlTemplateReturn(node, emitSinks);
        if (node.namedChildCount > 0) {
          const retExpr = node.namedChild(0);
          const retEval = evaluateExpression(retExpr);
          if (retEval.isTainted && !retEval.isUnresolvedSanitization && retEval.sanitizedFor.size === 0 && !returnsDirectSource) {
            returnsDirectSource = retEval.source;
          }
          if (retEval.paramDeps && retEval.paramDeps.length > 0) {
            for (const pd of retEval.paramDeps) {
              returnParamDeps.push({
                paramIndex: pd.paramIndex,
                paramName: pd.paramName,
                sanitizedFor: Array.from(pd.sanitizedFor),
                isUnresolvedSanitization: Boolean(pd.isUnresolvedSanitization),
                hasDirectParamFlow: Boolean(pd.hasDirectParamFlow),
                viaCallSiteKeys: Array.isArray(pd.viaCallSiteKeys) ? [...pd.viaCallSiteKeys] : [],
                steps: (pd.steps || []).slice(-MAX_PATH_STEPS),
              });
            }
          }
          if (retEval.callDeps && retEval.callDeps.length > 0) {
            for (const cd of retEval.callDeps) {
              returnCallDeps.push({
                callSiteKey: cd.callSiteKey,
                calleeName: cd.calleeName,
                sanitizedFor: Array.from(cd.sanitizedFor),
                isUnresolvedSanitization: Boolean(cd.isUnresolvedSanitization),
                steps: (cd.steps || []).slice(-MAX_PATH_STEPS),
              });
            }
          }
        }
      }
      for (let i = 0; i < node.namedChildCount; i++) {
        walk(node.namedChild(i), emitSinks);
      }
      return;
    }

    // F. Call & New Expressions (Sinks + Outbound Call Summaries)
    if (CALL_NODE_TYPES.has(type) || NEW_EXPR_TYPES.has(type)) {
      checkSinkCall(node, emitSinks);
      return;
    }

    for (let i = 0; i < node.namedChildCount; i++) {
      walk(node.namedChild(i), emitSinks);
    }
  }

  walk(bodyNode, true);

  // Also capture arrow expression bodies (`const f = (x) => escapeHtml(x)`)
  if (functionNode.type === "arrow_function" && bodyNode.type !== "statement_block") {
    const retEval = evaluateExpression(bodyNode);
    if (retEval.isTainted && !returnsDirectSource) returnsDirectSource = retEval.source;
    for (const pd of retEval.paramDeps || []) {
      returnParamDeps.push({
        paramIndex: pd.paramIndex,
        paramName: pd.paramName,
        sanitizedFor: Array.from(pd.sanitizedFor),
        isUnresolvedSanitization: Boolean(pd.isUnresolvedSanitization),
        hasDirectParamFlow: Boolean(pd.hasDirectParamFlow),
        viaCallSiteKeys: Array.isArray(pd.viaCallSiteKeys) ? [...pd.viaCallSiteKeys] : [],
        steps: (pd.steps || []).slice(-MAX_PATH_STEPS),
      });
    }
  }

  const findingsByStatus = { confirmed: 0, potential: 0, sanitized: 0, unresolved: 0 };
  const findingsBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  for (const f of findings) {
    findingsByStatus[f.status] = (findingsByStatus[f.status] || 0) + 1;
    findingsBySeverity[f.severity] = (findingsBySeverity[f.severity] || 0) + 1;
  }

  return {
    functionSymbolId,
    functionName,
    fileId,
    relativePath,
    stats: {
      sourcesCount: sourcesIdentified.length,
      sinksCount: sinksIdentified.length,
      findingsCount: findings.length,
      findingsByStatus,
      findingsBySeverity,
    },
    sources: sourcesIdentified,
    sinks: sinksIdentified,
    findings,
    taintSummary: {
      schemaVersion: "1.0.0",
      functionSymbolId,
      functionName,
      fileId,
      relativePath,
      paramNames,
      paramFlowsToSinks,
      callResultFlowsToSinks,
      returnSummary: {
        returnsDirectSource,
        paramDeps: returnParamDeps,
        callDeps: returnCallDeps,
      },
      outboundCalls,
    },
    capturedSnapshots,
  };
}

/**
 * Aggregates taint analysis results across all files in the repository,
 * applies inter-procedural solver findings & sanitizer overrides (M3),
 * enriches sources/sinks/findings with E1-E4 ecosystem provenance & API origin,
 * and evaluates inline suppressions & baseline fingerprints (M6).
 */
function buildRepositoryTaintAnalysis({
  files = [],
  interproceduralResult = null,
  baselineFingerprints = null,
  resolvedGraph = null,
  callGraph = null,
  ecosystem = null,
}) {
  const allRawFindings = [];
  const allSources = [];
  const allSinks = [];
  const diagnostics = [];

  let totalFunctionsAnalyzed = 0;

  const seenIds = new Set();
  const seenSourceKeys = new Set();
  const seenSinkKeys = new Set();
  const inlineSuppressionsByFile = new Map();
  const overrides = (interproceduralResult && interproceduralResult.resolvedIntraOverrides) || null;

  const frameworkById = new Map();
  for (const fw of (ecosystem && Array.isArray(ecosystem.frameworks) ? ecosystem.frameworks : [])) {
    if (fw && fw.id) frameworkById.set(fw.id, fw);
  }

  const depEdgesByFile = new Map();
  for (const edge of (resolvedGraph && Array.isArray(resolvedGraph.edges) ? resolvedGraph.edges : [])) {
    if (!edge || !edge.sourceFileId) continue;
    if (!depEdgesByFile.has(edge.sourceFileId)) depEdgesByFile.set(edge.sourceFileId, []);
    depEdgesByFile.get(edge.sourceFileId).push(edge);
  }

  const callEdgeByFileLineCallee = new Map();
  for (const edge of (callGraph && Array.isArray(callGraph.edges) ? callGraph.edges : [])) {
    if (!edge || !edge.sourceFileId || edge.line == null || !edge.calleeName) continue;
    callEdgeByFileLineCallee.set(`${edge.sourceFileId}::L${edge.line}::${edge.calleeName}`, edge);
  }

  const fileContextById = new Map();
  for (const fileEntry of files) {
    const rawEnvelope = fileEntry.envelope || {};
    const fId = fileEntry.fileId || (rawEnvelope.identity && rawEnvelope.identity.filename) || rawEnvelope.filename || "";
    const lang = normalizeLanguageKey(
      (fileEntry.classification && fileEntry.classification.language) ||
        (rawEnvelope.identity && rawEnvelope.identity.language) ||
        fileEntry.language ||
        ""
    );
    const rawImports =
      (rawEnvelope.structure && rawEnvelope.structure.imports) ||
      (rawEnvelope.code && rawEnvelope.code.structure && rawEnvelope.code.structure.imports) ||
      [];
    fileContextById.set(fId, { lang, rawImports });
  }

  const matchEcosystemMeta = ({
    fileId,
    receiver = null,
    callee = null,
    expression = "",
    line = 0,
    frameworkId = null,
    isEntrypoint = false,
  }) => {
    const fCtx = fileContextById.get(fileId) || { lang: "unknown", rawImports: [] };
    const lang = fCtx.lang;
    const callEdge = callee ? callEdgeByFileLineCallee.get(`${fileId}::L${line}::${callee}`) : null;

    let apiOrigin = null;
    let packageRef = null;
    const resolvedFwId = frameworkId || (callEdge && callEdge.framework) || null;
    const fwMeta = resolvedFwId ? frameworkById.get(resolvedFwId) || null : null;

    if (callEdge && callEdge.apiOrigin && callEdge.apiOrigin !== "unresolved" && callEdge.apiOrigin !== "ambiguous") {
      apiOrigin = callEdge.apiOrigin;
      if (callEdge.packageRef) packageRef = callEdge.packageRef;
    }

    const rootIdent = receiver || (typeof expression === "string" ? expression.split(/[.?:[\](]/)[0].trim() : "");
    if (!apiOrigin && (rootIdent || callee)) {
      const fDeps = depEdgesByFile.get(fileId) || [];
      const matchedDep = fDeps.find(
        (d) =>
          (rootIdent && d.targetModule === rootIdent) ||
          (Array.isArray(d.importedSymbols) && (d.importedSymbols.includes(rootIdent) || d.importedSymbols.includes(callee))) ||
          (Array.isArray(d.symbolBindings) && d.symbolBindings.some((b) => b.localName === rootIdent || b.localName === callee))
      );
      if (matchedDep) {
        apiOrigin = matchedDep.apiOrigin || (matchedDep.resolved ? "project" : "unknown");
        if (matchedDep.packageRef) packageRef = matchedDep.packageRef;
      } else if (Array.isArray(fCtx.rawImports)) {
        const matchedImp = fCtx.rawImports.find(
          (imp) =>
            (rootIdent && imp.source === rootIdent) ||
            (Array.isArray(imp.importedSymbols) && (imp.importedSymbols.includes(rootIdent) || imp.importedSymbols.includes(callee)))
        );
        if (matchedImp && matchedImp.source) {
          const pkg = ecosystem && ecosystem._helpers && ecosystem._helpers.matchExternalPackage
            ? ecosystem._helpers.matchExternalPackage(lang, matchedImp.source)
            : null;
          if (pkg) {
            packageRef = {
              name: pkg.name,
              declaredVersion: pkg.declaredVersion || null,
              lockedVersion: pkg.lockedVersion || null,
              manifestDeclared: Boolean(pkg.manifestDeclared),
              dependencyDepth: pkg.dependencyDepth || null,
            };
            apiOrigin = fwMeta ? "framework" : "third_party";
          } else if (isStdlibModule(lang, matchedImp.source, matchedImp.importType)) {
            apiOrigin = "stdlib";
          }
        }
      }
    }

    if (!apiOrigin) {
      if (fwMeta) {
        apiOrigin = "framework";
      } else if (isEntrypoint) {
        apiOrigin = "project";
      } else if (
        (receiver && (isLanguageBuiltinReceiver(lang, receiver) || isStdlibModule(lang, receiver))) ||
        (callee && isLanguageBuiltinCallee(lang, callee)) ||
        (rootIdent && (isLanguageBuiltinReceiver(lang, rootIdent) || isLanguageBuiltinCallee(lang, rootIdent)))
      ) {
        apiOrigin = lang !== "javascript" && lang !== "typescript" && receiver && isStdlibModule(lang, receiver)
          ? "stdlib"
          : "builtin";
      } else if (frameworkId) {
        apiOrigin = "framework";
      } else {
        apiOrigin = "unknown";
      }
    }

    const extra = { apiOrigin };
    if (packageRef) extra.packageRef = packageRef;
    if (fwMeta) {
      extra.ecosystemConfidence = fwMeta.confidence;
      extra.frameworkProvenance = {
        id: fwMeta.id,
        confidence: fwMeta.confidence,
        provenance: fwMeta.provenance,
        evidence: fwMeta.evidence || [],
      };
    }
    return extra;
  };

  const pushUniqueFinding = (f) => {
    if (!f || !f.id || seenIds.has(f.id)) return;
    seenIds.add(f.id);
    const override = overrides && overrides instanceof Map ? overrides.get(f.id) : null;
    const baseFinding = override ? { ...f, ...override } : f;
    const sinkObj = baseFinding.sink || {};
    const ecoMeta = matchEcosystemMeta({
      fileId: baseFinding.fileId || "",
      receiver: sinkObj.receiver || null,
      callee: sinkObj.callee || null,
      expression: sinkObj.callee || (baseFinding.source && baseFinding.source.expression) || "",
      line: sinkObj.line || 0,
      frameworkId: baseFinding.framework || null,
      isEntrypoint: baseFinding.scope === "interprocedural",
    });
    allRawFindings.push({
      ...baseFinding,
      apiOrigin: baseFinding.apiOrigin || ecoMeta.apiOrigin,
      ...(!baseFinding.packageRef && ecoMeta.packageRef ? { packageRef: ecoMeta.packageRef } : {}),
      ...(!baseFinding.ecosystemConfidence && ecoMeta.ecosystemConfidence
        ? { ecosystemConfidence: ecoMeta.ecosystemConfidence }
        : {}),
      ...(!baseFinding.frameworkProvenance && ecoMeta.frameworkProvenance
        ? { frameworkProvenance: ecoMeta.frameworkProvenance }
        : {}),
    });
  };

  for (const fileEntry of files) {
    const rawEnvelope = fileEntry.envelope || {};
    const taintResults = rawEnvelope.taintAnalysis || (rawEnvelope.code && rawEnvelope.code.taintAnalysis) || [];

    const entryFileId = fileEntry.fileId || (rawEnvelope.identity && rawEnvelope.identity.filename) || rawEnvelope.filename || "";
    const entryRelPath =
      (fileEntry.identity && fileEntry.identity.relativePath) ||
      (rawEnvelope.identity && rawEnvelope.identity.relativePath) ||
      rawEnvelope.relativePath ||
      entryFileId;

    const suppressions = rawEnvelope.code && rawEnvelope.code.metadata && rawEnvelope.code.metadata.inlineSuppressions;
    if (Array.isArray(suppressions) && suppressions.length > 0) {
      if (entryRelPath) inlineSuppressionsByFile.set(entryRelPath, suppressions);
      if (entryFileId) inlineSuppressionsByFile.set(entryFileId, suppressions);
    }

    for (const res of taintResults) {
      totalFunctionsAnalyzed++;
      const resFileId = entryFileId || res.fileId || "";
      const resRelPath = entryRelPath || res.relativePath || resFileId;
      const safeFile = (resFileId || "file").replace(/[^\w.-]/g, "_");
      const fnSymId = res.functionSymbolId || null;
      const fnName = res.functionName || null;

      for (const src of res.sources || []) {
        if (!src) continue;
        const line = src.line || (src.location && src.location.startLine) || 0;
        const col = src.column != null ? src.column : (src.location && src.location.startColumn != null ? src.location.startColumn : 0);
        const spanKey = src.location && src.location.byteOffsetStart != null
          ? `${src.location.byteOffsetStart}:${src.location.byteOffsetEnd}`
          : `expr:${src.expression || ""}`;
        const dedupKey = `${resFileId}::${src.ruleId || src.category || "src"}::L${line}:C${col}:${spanKey}`;
        if (seenSourceKeys.has(dedupKey)) continue;
        seenSourceKeys.add(dedupKey);

        const bytePart = src.location && src.location.byteOffsetStart != null ? src.location.byteOffsetStart : allSources.length;
        const srcEcoMeta = matchEcosystemMeta({
          fileId: resFileId,
          expression: src.expression || "",
          line,
          frameworkId: src.framework || null,
          isEntrypoint: (src.type || src.sourceType) === "entrypoint_param",
        });
        allSources.push({
          id: src.id || `taint_src_${safeFile}_${src.ruleId || src.category || "source"}_L${line}_C${col}_${bytePart}`,
          ruleId: src.ruleId || null,
          expression: src.expression || "",
          type: src.type || src.sourceType || "untrusted_input",
          sourceType: src.type || src.sourceType || "untrusted_input",
          category: src.category || "web_parameter",
          framework: src.framework || null,
          confidence: src.confidence || null,
          ...srcEcoMeta,
          fileId: resFileId,
          relativePath: resRelPath,
          functionSymbolId: fnSymId,
          functionName: fnName,
          line,
          column: col,
          location: src.location || null,
        });
      }

      for (const sk of res.sinks || []) {
        if (!sk) continue;
        const line = sk.line || (sk.location && sk.location.startLine) || 0;
        const col = sk.column != null ? sk.column : (sk.location && sk.location.startColumn != null ? sk.location.startColumn : 0);
        const spanKey = sk.location && sk.location.byteOffsetStart != null
          ? `${sk.location.byteOffsetStart}:${sk.location.byteOffsetEnd}`
          : `callee:${sk.receiver || ""}.${sk.callee || ""}`;
        const dedupKey = `${resFileId}::${sk.ruleId || sk.category || "sink"}::${sk.callee || ""}::L${line}:C${col}:${spanKey}`;
        if (seenSinkKeys.has(dedupKey)) continue;
        seenSinkKeys.add(dedupKey);

        const bytePart = sk.location && sk.location.byteOffsetStart != null ? sk.location.byteOffsetStart : allSinks.length;
        const sinkEcoMeta = matchEcosystemMeta({
          fileId: resFileId,
          receiver: sk.receiver || null,
          callee: sk.callee || null,
          expression: sk.expression || (sk.receiver ? `${sk.receiver}.${sk.callee}` : (sk.callee || "")),
          line,
          frameworkId: sk.framework || null,
        });
        allSinks.push({
          id: sk.id || `taint_sink_${safeFile}_${sk.ruleId || sk.category || "sink"}_L${line}_C${col}_${bytePart}`,
          ruleId: sk.ruleId || null,
          callee: sk.callee || "",
          receiver: sk.receiver || null,
          expression: sk.expression || (sk.receiver ? `${sk.receiver}.${sk.callee}` : (sk.callee || "")),
          category: sk.category || "sql_injection",
          severity: sk.severity || null,
          cwe: sk.cwe || null,
          owasp: sk.owasp || null,
          framework: sk.framework || null,
          confidence: sk.confidence || null,
          matchEvidence: sk.matchEvidence || null,
          ...sinkEcoMeta,
          fileId: resFileId,
          relativePath: resRelPath,
          functionSymbolId: fnSymId,
          functionName: fnName,
          line,
          column: col,
          location: sk.location || null,
        });
      }

      for (const f of res.findings) {
        pushUniqueFinding(f);
      }
    }
  }

  const totalSourcesIdentified = allSources.length;
  const totalSinksIdentified = allSinks.length;

  if (interproceduralResult && Array.isArray(interproceduralResult.findings)) {
    for (const f of interproceduralResult.findings) {
      pushUniqueFinding(f);
    }
    if (Array.isArray(interproceduralResult.diagnostics)) {
      diagnostics.push(...interproceduralResult.diagnostics);
    }
  }

  const { active, suppressed } = applySuppressionsAndBaselines({
    findings: allRawFindings,
    inlineSuppressionsByFile,
    baselineFingerprints,
  });

  const findingsBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const findingsByStatus = { confirmed: 0, potential: 0, sanitized: 0, unresolved: 0 };
  let interproceduralCount = 0;

  for (const f of active) {
    findingsBySeverity[f.severity] = (findingsBySeverity[f.severity] || 0) + 1;
    findingsByStatus[f.status] = (findingsByStatus[f.status] || 0) + 1;
    if (f.scope === "interprocedural") interproceduralCount++;
  }

  return {
    schemaVersion: TAINT_SCHEMA_VERSION,
    stats: {
      totalFunctionsAnalyzed,
      totalSourcesIdentified,
      totalSinksIdentified,
      totalFindings: active.length,
      suppressedCount: suppressed.length,
      interproceduralCount,
      findingsBySeverity,
      findingsByStatus,
    },
    sources: allSources,
    sinks: allSinks,
    findings: active,
    suppressedFindings: suppressed,
    interprocedural: interproceduralResult ? interproceduralResult.stats : null,
    diagnostics,
  };
}

module.exports = {
  TAINT_SCHEMA_VERSION,
  SOURCE_PATTERNS,
  SINK_PATTERNS,
  SANITIZER_PATTERNS,
  buildImportContext,
  identifySource,
  identifySink,
  identifySanitizer,
  analyzeFunctionTaint,
  buildRepositoryTaintAnalysis,
  nodeSpanKey,
};
