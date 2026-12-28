/**
 * @file dataFlowService.js
 * Repository Intelligence Engine - Step 10: Data Flow Analysis Foundation
 *
 * Implements intra-procedural Data Flow Analysis across all 12 supported languages:
 * 1. Multi-language variable event extraction: parameters, block/function-scoped
 *    declarations, assignments, compound writes, updates (`i++`), loop bindings,
 *    standalone expression reads, and member-chain root reads.
 * 2. Lexical scope isolation and nested function boundary enforcement.
 * 3. CFG-driven fixed-point reaching definitions supporting branches, unconditional
 *    kills, and loop back-edges (plus structured fallback when CFG is absent).
 * 4. Static audit diagnostics: UNUSED_VARIABLE, USED_BEFORE_DEFINITION, DEAD_ASSIGNMENT.
 */

const DFG_SCHEMA_VERSION = "1.0.0";

const FULL_SUPPORT_GRAMMARS = new Set([
  "javascript",
  "typescript",
  "tsx",
  "python",
  "java",
  "c",
  "cpp",
  "c_sharp",
  "go",
  "rust",
  "php",
  "kotlin",
  "swift",
]);

const SKIP_IDENTIFIER_PARENT_TYPES = new Set([
  "type_annotation",
  "type",
  "type_identifier",
  "user_type",
  "predefined_type",
  "primitive_type",
  "integral_type",
  "floating_point_type",
  "boolean_type",
  "type_descriptor",
  "generic_type",
  "type_arguments",
  "type_parameter",
  "type_parameters",
  "property_identifier",
  "field_identifier",
  "navigation_suffix",
  "namespace_identifier",
  "label",
  "statement_identifier",
]);

const NESTED_FUNCTION_TYPES = new Set([
  "function_declaration",
  "function_definition",
  "method_definition",
  "method_declaration",
  "constructor_declaration",
  "arrow_function",
  "function_expression",
  "function_item",
  "lambda_expression",
  "lambda",
  "closure_expression",
  "anonymous_function",
  "anonymous_function_creation_expression",
  "func_literal",
]);

const FUNCTION_SCOPED_GRAMMARS = new Set(["python", "php"]);

const BLOCK_SCOPE_CONTAINER_TYPES = new Set([
  "statement_block",
  "block",
  "compound_statement",
  "control_structure_body",
  "statements",
  "for_statement",
  "for_in_statement",
  "enhanced_for_statement",
  "for_range_loop",
  "for_each_statement",
  "foreach_statement",
  "for_expression",
]);

const FOR_LIKE_LOOP_TYPES = new Set([
  "for_statement",
  "for_in_statement",
  "enhanced_for_statement",
  "for_range_loop",
  "for_each_statement",
  "foreach_statement",
  "for_expression",
]);

const LOOP_STATEMENT_TYPES = new Set([
  ...FOR_LIKE_LOOP_TYPES,
  "while_statement",
  "while_expression",
  "while",
  "do_statement",
  "do_while_statement",
  "repeat_while_statement",
  "loop_expression",
]);

const CONDITIONAL_STATEMENT_TYPES = new Set([
  "if_statement",
  "if_expression",
  "if",
  "elif_clause",
  "else_if_clause",
]);

const SWITCH_STATEMENT_TYPES = new Set([
  "switch_statement",
  "switch_expression",
  "expression_switch_statement",
  "type_switch_statement",
  "match_statement",
  "match_expression",
  "when_expression",
]);

const UPDATE_EXPRESSION_TYPES = new Set([
  "update_expression",
  "inc_statement",
  "dec_statement",
  "postfix_unary_expression",
  "prefix_unary_expression",
  "postfix_expression",
]);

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

function isSameAstNode(a, b) {
  if (!a || !b) return false;
  if (a.id !== undefined && b.id !== undefined) return a.id === b.id;
  return a.startIndex === b.startIndex && a.endIndex === b.endIndex && a.type === b.type;
}

function findChildByTypes(node, types) {
  if (!node) return null;
  for (let i = 0; i < node.namedChildCount; i++) {
    const c = node.namedChild(i);
    if (types.includes(c.type)) return c;
  }
  return null;
}

/**
 * Determines whether a CST node represents an assignment operator other than plain "=".
 */
function isCompoundAssignmentNode(node, leftNode, rightNode) {
  const type = node.type;
  if (
    type === "augmented_assignment_expression" ||
    type === "augmented_assignment" ||
    type === "compound_assignment_expr"
  ) {
    return true;
  }

  for (let i = 0; i < node.childCount; i++) {
    const ch = node.child(i);
    if (ch.type === "assignment_operator" || (!ch.isNamed && /[+\-*/%&|^<>]=|\?\?=|\.=/.test(ch.text))) {
      return ch.text.trim() !== "=";
    }
  }

  if (leftNode && rightNode && typeof node.text === "string") {
    const startRel = leftNode.endIndex - node.startIndex;
    const endRel = rightNode.startIndex - node.startIndex;
    if (startRel >= 0 && endRel >= startRel) {
      const between = node.text.slice(startRel, endRel).trim();
      if (between && between !== "=" && between !== ":=") {
        return true;
      }
    }
  }
  return false;
}

/**
 * Checks whether a postfix/prefix unary/expression node represents mutating `++` or `--`.
 */
function isMutatingUpdateNode(node) {
  if (!node) return false;
  if (node.type === "update_expression" || node.type === "inc_statement" || node.type === "dec_statement") {
    return true;
  }
  const text = node.text || "";
  return text.includes("++") || text.includes("--");
}

/**
 * Extracts variable definitions, writes, and reads from a function/method CST node
 * across all 12 officially supported languages with lexical scope isolation.
 *
 * @param {import("web-tree-sitter").SyntaxNode} functionNode - AST node of function/method
 * @param {string} grammarId - Language grammar ID
 * @returns {{
 *   parameters: Array<object>,
 *   definitions: Array<object>,
 *   reads: Array<object>
 * }}
 */
function extractVariableEvents(functionNode, grammarId = "generic") {
  const parameters = [];
  const definitions = [];
  const reads = [];

  if (!functionNode) {
    return { parameters, definitions, reads };
  }

  let defIdCounter = 0;
  let readIdCounter = 0;
  let eventSeq = 0;
  let branchCounter = 0;
  let scopeCounter = 0;

  const rootScopeId = 0;
  const scopeStack = [rootScopeId];
  // Maps scopeId -> Map<varName, symbolKey>
  const scopeBindings = new Map([[rootScopeId, new Map()]]);

  function nextDefId(varName) {
    defIdCounter++;
    return `def_${varName}_${defIdCounter}`;
  }

  function nextReadId(varName) {
    readIdCounter++;
    return `use_${varName}_${readIdCounter}`;
  }

  function currentScopeId() {
    return scopeStack[scopeStack.length - 1];
  }

  function enterScope() {
    const sId = ++scopeCounter;
    scopeStack.push(sId);
    scopeBindings.set(sId, new Map());
    return sId;
  }

  function exitScope() {
    if (scopeStack.length > 1) {
      scopeStack.pop();
    }
  }

  function bindVariableInScope(varName, targetScopeId) {
    if (!scopeBindings.has(targetScopeId)) {
      scopeBindings.set(targetScopeId, new Map());
    }
    const map = scopeBindings.get(targetScopeId);
    const key = `${varName}#s${targetScopeId}`;
    map.set(varName, key);
    return key;
  }

  function resolveSymbolKey(varName) {
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      const sId = scopeStack[i];
      const map = scopeBindings.get(sId);
      if (map && map.has(varName)) {
        return { symbolKey: map.get(varName), scopeId: sId, isBound: true };
      }
    }
    return { symbolKey: `${varName}#s${rootScopeId}`, scopeId: rootScopeId, isBound: false };
  }

  function isSimpleVarIdNode(node) {
    if (!node) return false;
    if (grammarId === "php") {
      return node.type === "variable_name";
    }
    if (grammarId === "kotlin" || grammarId === "swift") {
      return node.type === "simple_identifier" || node.type === "bound_identifier" || node.type === "identifier";
    }
    return node.type === "identifier";
  }

  /**
   * Extracts variable identifier nodes from LHS patterns / declarators / parameters,
   * skipping type annotations and non-variable label tokens.
   */
  function extractVarIdentifiers(node) {
    const ids = [];
    if (!node) return ids;
    if (SKIP_IDENTIFIER_PARENT_TYPES.has(node.type)) return ids;

    if (isSimpleVarIdNode(node)) {
      ids.push(node);
      return ids;
    }

    // C/C++ declarators: skip function_declarator nested parameter lists when extracting variable names
    if (node.type === "function_declarator") {
      const innerDecl = node.childForFieldName("declarator");
      if (innerDecl) ids.push(...extractVarIdentifiers(innerDecl));
      return ids;
    }

    // C/C++ pointer/reference/array declarators
    if (node.type === "pointer_declarator" || node.type === "reference_declarator" || node.type === "array_declarator") {
      const inner = node.childForFieldName("declarator") || node.namedChild(0);
      if (inner) ids.push(...extractVarIdentifiers(inner));
      return ids;
    }

    // Swift `parameter`: take ONLY internal `name` (`simple_identifier`), skipping `external_name` and `user_type`
    if (grammarId === "swift" && node.type === "parameter") {
      const nameNode = node.childForFieldName("name");
      if (nameNode && isSimpleVarIdNode(nameNode)) {
        ids.push(nameNode);
      }
      return ids;
    }

    // Rust `parameter`: inspect only `pattern`
    if (grammarId === "rust" && node.type === "parameter") {
      const patNode = node.childForFieldName("pattern") || node.namedChild(0);
      if (patNode) ids.push(...extractVarIdentifiers(patNode));
      return ids;
    }

    // Go `parameter_declaration` / `var_spec`: exclude type field
    if (grammarId === "go" && (node.type === "parameter_declaration" || node.type === "var_spec")) {
      const typeNode = node.childForFieldName("type");
      const valNode = node.childForFieldName("value");
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (isSameAstNode(ch, typeNode) || isSameAstNode(ch, valNode)) continue;
        ids.push(...extractVarIdentifiers(ch));
      }
      return ids;
    }

    // Kotlin `parameter`: first child is variable `simple_identifier`, remaining child is `user_type`
    if (grammarId === "kotlin" && node.type === "parameter") {
      const first = node.namedChild(0);
      if (first && isSimpleVarIdNode(first)) {
        ids.push(first);
      }
      return ids;
    }

    // Java/C# `formal_parameter` / `parameter`: inspect `name` or identifier excluding type nodes
    if ((grammarId === "java" || grammarId === "c_sharp") && (node.type === "formal_parameter" || node.type === "parameter")) {
      const nameNode = node.childForFieldName("name");
      if (nameNode && isSimpleVarIdNode(nameNode)) {
        ids.push(nameNode);
        return ids;
      }
    }

    // Pair patterns in JS/Python destructuring (`{ a: alias }` -> `alias` is bound variable)
    if (node.type === "pair_pattern") {
      const valNode = node.childForFieldName("value") || node.namedChild(1);
      if (valNode) ids.push(...extractVarIdentifiers(valNode));
      return ids;
    }

    // Python default_parameter (`a=1`) / typed_parameter (`a: int`) / typed_default_parameter (`a: int = 1`)
    if (grammarId === "python") {
      if (node.type === "default_parameter" || node.type === "typed_default_parameter" || node.type === "typed_parameter") {
        const nameNode = node.childForFieldName("name") || node.namedChild(0);
        if (nameNode) ids.push(...extractVarIdentifiers(nameNode));
        return ids;
      }
    }

    for (let i = 0; i < node.namedChildCount; i++) {
      const child = node.namedChild(i);
      if (SKIP_IDENTIFIER_PARENT_TYPES.has(child.type)) continue;
      if (child.type === "equals_value_clause" || child.type === "default_value") continue;
      ids.push(...extractVarIdentifiers(child));
    }
    return ids;
  }

  function recordDefinition(idNode, { kind, defType, hasInitializer, targetScopeId, branch = null, loopRole = null }) {
    const varName = idNode.text;
    if (!varName || varName === "_") return null;

    let symbolKey;
    let scopeId;
    if (kind === "declaration" || kind === "parameter") {
      scopeId = targetScopeId;
      symbolKey = bindVariableInScope(varName, scopeId);
    } else {
      const resolved = resolveSymbolKey(varName);
      symbolKey = resolved.symbolKey;
      scopeId = resolved.scopeId;
      // Implicit declarations (Python/PHP assignments without separate var keyword) bind in root scope
      if (!resolved.isBound && FUNCTION_SCOPED_GRAMMARS.has(grammarId)) {
        scopeId = rootScopeId;
        symbolKey = bindVariableInScope(varName, rootScopeId);
      }
    }

    const defObj = {
      id: nextDefId(varName),
      seq: ++eventSeq,
      variable: varName,
      symbolKey,
      scopeId,
      kind,
      defType,
      hasInitializer: !!hasInitializer,
      line: idNode.startPosition.row + 1,
      location: makeLocation(idNode),
      branch,
      loopRole,
    };
    definitions.push(defObj);
    return defObj;
  }

  function recordRead(idNode, currentBranch = null, loopRole = null) {
    const varName = idNode.text;
    if (!varName || varName === "_") return null;

    const resolved = resolveSymbolKey(varName);
    const readObj = {
      id: nextReadId(varName),
      seq: ++eventSeq,
      variable: varName,
      symbolKey: resolved.symbolKey,
      scopeId: resolved.scopeId,
      line: idNode.startPosition.row + 1,
      location: makeLocation(idNode),
      branch: currentBranch,
      loopRole,
    };
    reads.push(readObj);
    return readObj;
  }

  // 1. Extract Function Parameters across all 12 languages
  const paramNodes = [];
  const directParams =
    functionNode.childForFieldName("parameters") ||
    functionNode.childForFieldName("params") ||
    functionNode.childForFieldName("parameter"); // JS/TS single-param arrow `x => ...`
  if (directParams) {
    paramNodes.push(directParams);
  } else if (grammarId === "c" || grammarId === "cpp") {
    const decl = functionNode.childForFieldName("declarator");
    const fnDecl = decl && (decl.type === "function_declarator" ? decl : decl.descendantsOfType("function_declarator")[0]);
    const paramList = fnDecl && (fnDecl.childForFieldName("parameters") || findChildByTypes(fnDecl, ["parameter_list"]));
    if (paramList) paramNodes.push(paramList);
  } else if (grammarId === "kotlin") {
    const ktParams = findChildByTypes(functionNode, ["function_value_parameters"]);
    if (ktParams) paramNodes.push(ktParams);
  } else if (grammarId === "swift") {
    for (let i = 0; i < functionNode.namedChildCount; i++) {
      const ch = functionNode.namedChild(i);
      if (ch.type === "parameter") paramNodes.push(ch);
    }
  }

  for (const pNode of paramNodes) {
    for (const idNode of extractVarIdentifiers(pNode)) {
      const defObj = recordDefinition(idNode, {
        kind: "parameter",
        defType: "parameter",
        hasInitializer: false,
        targetScopeId: rootScopeId,
        branch: null,
      });
      if (defObj) parameters.push(defObj);
    }
  }

  // 2. Locate Body Node across all 12 languages
  const bodyNode =
    functionNode.childForFieldName("body") ||
    findChildByTypes(functionNode, ["function_body", "statement_block", "block", "compound_statement"]) ||
    functionNode.namedChild(functionNode.namedChildCount - 1);

  if (!bodyNode) {
    return { parameters, definitions, reads };
  }

  /**
   * Collects local variable names declared inside a nested function/closure so
   * capture-read traversal only forwards outer-scope variables without leaking nested locals.
   */
  function collectClosureLocalNames(fnNode) {
    const localNames = new Set();
    const pNode =
      fnNode.childForFieldName("parameters") ||
      fnNode.childForFieldName("params") ||
      fnNode.childForFieldName("parameter") ||
      findChildByTypes(fnNode, ["function_value_parameters"]);
    if (pNode) {
      for (const id of extractVarIdentifiers(pNode)) localNames.add(id.text);
    }
    for (let i = 0; i < fnNode.namedChildCount; i++) {
      if (fnNode.namedChild(i).type === "parameter") {
        for (const id of extractVarIdentifiers(fnNode.namedChild(i))) localNames.add(id.text);
      }
    }
    const declTypes = [
      "variable_declarator",
      "init_declarator",
      "let_declaration",
      "var_spec",
      "short_var_declaration",
      "property_declaration",
    ];
    for (const dt of declTypes) {
      for (const dNode of fnNode.descendantsOfType(dt)) {
        const pat = dNode.childForFieldName("pattern") || dNode.childForFieldName("name") || dNode.namedChild(0);
        for (const id of extractVarIdentifiers(pat)) localNames.add(id.text);
      }
    }
    return localNames;
  }

  /**
   * Extracts variable read occurrences from an expression subtree while:
   * - Skipping non-variable identifiers (types, field/property names, argument labels)
   * - Skipping nested functions cleanly (forwarding only captured outer-scope reads for inline lambdas/arrows)
   */
  function collectReads(exprNode, currentBranch = null, loopRole = null, stopAtClosureLocals = null) {
    if (!exprNode) return;
    const type = exprNode.type;

    if (SKIP_IDENTIFIER_PARENT_TYPES.has(type)) return;

    if (NESTED_FUNCTION_TYPES.has(type) && !isSameAstNode(exprNode, functionNode)) {
      // Inline anonymous arrow/lambda/closure may capture already-bound outer variables
      const isAnonymousCallback = type === "arrow_function" || type === "closure_expression" || type === "lambda_expression" || type === "lambda";
      if (isAnonymousCallback) {
        const innerLocals = collectClosureLocalNames(exprNode);
        const combinedShadow = new Set(stopAtClosureLocals || []);
        for (const ln of innerLocals) combinedShadow.add(ln);
        const fnBody = exprNode.childForFieldName("body") || findChildByTypes(exprNode, ["function_body", "statement_block", "block"]);
        if (fnBody) {
          collectReads(fnBody, currentBranch, loopRole, combinedShadow);
        }
      }
      return;
    }

    if (isSimpleVarIdNode(exprNode)) {
      if (stopAtClosureLocals) {
        if (stopAtClosureLocals.has(exprNode.text)) return;
        // Only treat captured outer variable as read if it actually exists in enclosing scope
        const resolved = resolveSymbolKey(exprNode.text);
        if (!resolved.isBound) return;
      }
      recordRead(exprNode, currentBranch, loopRole);
      return;
    }

    // Member / field / navigation chains: collect reads ONLY from receiver/object, never property/field names
    if (
      type === "member_expression" ||
      type === "attribute" ||
      type === "field_access" ||
      type === "selector_expression" ||
      type === "field_expression" ||
      type === "member_access_expression" ||
      type === "navigation_expression"
    ) {
      const obj =
        exprNode.childForFieldName("object") ||
        exprNode.childForFieldName("value") ||
        exprNode.childForFieldName("operand") ||
        exprNode.childForFieldName("expression") ||
        exprNode.childForFieldName("target") ||
        exprNode.namedChild(0);
      collectReads(obj, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // Java `method_invocation`: read optional `object` and `arguments`, skip method `name`
    if (type === "method_invocation") {
      const obj = exprNode.childForFieldName("object");
      const args = exprNode.childForFieldName("arguments");
      if (obj) collectReads(obj, currentBranch, loopRole, stopAtClosureLocals);
      if (args) collectReads(args, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // PHP `member_call_expression`: read `object` and `arguments`, skip method `name`
    if (type === "member_call_expression" || type === "nullsafe_member_call_expression") {
      const obj = exprNode.childForFieldName("object");
      const args = exprNode.childForFieldName("arguments");
      if (obj) collectReads(obj, currentBranch, loopRole, stopAtClosureLocals);
      if (args) collectReads(args, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // Rust `scoped_identifier` (`Mod::func`): skip module/type namespace prefix reads
    if (type === "scoped_identifier" || type === "scoped_call_expression") {
      const args = exprNode.childForFieldName("arguments");
      if (args) collectReads(args, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // Swift `value_argument` (`label: expr`): skip named parameter label, read `value`
    if (grammarId === "swift" && type === "value_argument") {
      const val = exprNode.childForFieldName("value") || exprNode.namedChild(exprNode.namedChildCount - 1);
      collectReads(val, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // Kotlin `value_argument` (`label = expr`): read value expression only
    if (grammarId === "kotlin" && type === "value_argument") {
      const val = exprNode.namedChild(exprNode.namedChildCount - 1);
      collectReads(val, currentBranch, loopRole, stopAtClosureLocals);
      return;
    }

    // Inline assignment/update inside expressions
    if (
      type === "assignment_expression" ||
      type === "assignment" ||
      UPDATE_EXPRESSION_TYPES.has(type) && isMutatingUpdateNode(exprNode)
    ) {
      walk(exprNode, currentBranch, loopRole);
      return;
    }

    for (let i = 0; i < exprNode.namedChildCount; i++) {
      collectReads(exprNode.namedChild(i), currentBranch, loopRole, stopAtClosureLocals);
    }
  }

  /**
   * Handles declaration nodes uniformly across JS/TS, Java, C#, C/C++, Go, Rust, Kotlin, Swift.
   */
  function handleDeclarationNode(declNode, lhsNode, initNode, currentBranch, loopRole = null, isFuncScopedVar = false) {
    if (initNode) {
      // Unwrap C# `equals_value_clause` if present
      const rhs = initNode.type === "equals_value_clause" ? initNode.namedChild(0) : initNode;
      collectReads(rhs, currentBranch, loopRole);
    }

    const targetScopeId = isFuncScopedVar ? rootScopeId : currentScopeId();
    for (const idNode of extractVarIdentifiers(lhsNode)) {
      recordDefinition(idNode, {
        kind: "declaration",
        defType: "declaration",
        hasInitializer: !!initNode,
        targetScopeId,
        branch: currentBranch,
        loopRole,
      });
    }
  }

  /**
   * Walks the function body AST to extract definitions and reads in program order.
   */
  function walk(node, currentBranch = null, loopRole = null) {
    if (!node) return;
    const type = node.type;

    // 0. Nested function / lambda boundary guard (Error 2)
    if (NESTED_FUNCTION_TYPES.has(type) && !isSameAstNode(node, functionNode)) {
      if (type === "function_declaration" || type === "function_definition" || type === "function_item") {
        const fnNameNode = node.childForFieldName("name") || findChildByTypes(node, ["identifier", "simple_identifier", "name"]);
        if (fnNameNode && isSimpleVarIdNode(fnNameNode)) {
          recordDefinition(fnNameNode, {
            kind: "declaration",
            defType: "declaration",
            hasInitializer: true,
            targetScopeId: currentScopeId(),
            branch: currentBranch,
            loopRole,
          });
        }
      }
      // Forward only genuine outer-variable captures from inline callbacks without leaking nested locals/params
      if (type === "arrow_function" || type === "closure_expression" || type === "lambda_expression" || type === "lambda") {
        collectReads(node, currentBranch, loopRole);
      }
      return;
    }

    // Manage block lexical scopes
    const pushesScope = BLOCK_SCOPE_CONTAINER_TYPES.has(type) && !isSameAstNode(node, bodyNode);
    if (pushesScope) {
      enterScope();
    }

    try {
      // A. Variable Declarations
      // JS/TS (`let`/`const`/`var`), Java, C# `variable_declarator`
      if (type === "variable_declarator") {
        const patternNode = node.childForFieldName("name") || node.namedChild(0);
        const initNode =
          node.childForFieldName("value") ||
          findChildByTypes(node, ["equals_value_clause"]) ||
          (node.namedChildCount > 1 ? node.namedChild(node.namedChildCount - 1) : null);
        const declStmtText = node.parent?.text || "";
        const isJsVar = (grammarId === "javascript" || grammarId === "typescript" || grammarId === "tsx") && /^var\b/.test(declStmtText.trimStart());
        handleDeclarationNode(node, patternNode, initNode, currentBranch, loopRole, isJsVar);
        return;
      }

      // C / C++ `init_declarator` (`int a = x + 1;`) or uninitialized `declaration`
      if ((grammarId === "c" || grammarId === "cpp") && type === "init_declarator") {
        const declTarget = node.childForFieldName("declarator") || node.namedChild(0);
        const initVal = node.childForFieldName("value") || (node.namedChildCount > 1 ? node.namedChild(1) : null);
        handleDeclarationNode(node, declTarget, initVal, currentBranch, loopRole, false);
        return;
      }
      if ((grammarId === "c" || grammarId === "cpp") && type === "declaration") {
        const declarator = node.childForFieldName("declarator") || findChildByTypes(node, ["init_declarator", "identifier", "pointer_declarator"]);
        if (declarator && declarator.type !== "init_declarator" && declarator.type !== "function_declarator") {
          handleDeclarationNode(node, declarator, null, currentBranch, loopRole, false);
          return;
        }
        // Otherwise let children (`init_declarator`) handle initialized declarators
      }

      // Go `var_spec` (`var a int = x`)
      if (grammarId === "go" && type === "var_spec") {
        const valNode = node.childForFieldName("value");
        handleDeclarationNode(node, node, valNode, currentBranch, loopRole, false);
        return;
      }

      // Rust `let_declaration` (`let mut a = x + 1;`)
      if (grammarId === "rust" && type === "let_declaration") {
        const pat = node.childForFieldName("pattern") || findChildByTypes(node, ["identifier", "tuple_pattern", "struct_pattern"]);
        const val = node.childForFieldName("value");
        handleDeclarationNode(node, pat, val, currentBranch, loopRole, false);
        return;
      }

      // Kotlin & Swift `property_declaration` (`var a = x + 1`, `let a = 1`)
      if ((grammarId === "kotlin" || grammarId === "swift") && type === "property_declaration") {
        if (grammarId === "kotlin") {
          const varDecl = findChildByTypes(node, ["variable_declaration"]);
          const initIdx = node.namedChildren ? -1 : 0;
          void initIdx;
          let initNode = null;
          for (let i = node.namedChildCount - 1; i >= 0; i--) {
            const c = node.namedChild(i);
            if (!isSameAstNode(c, varDecl) && c.type !== "binding_pattern_kind" && c.type !== "modifiers" && c.type !== "type_annotation") {
              initNode = c;
              break;
            }
          }
          handleDeclarationNode(node, varDecl, initNode, currentBranch, loopRole, false);
          return;
        }
        // Swift property_declaration
        const pat = node.childForFieldName("name") || findChildByTypes(node, ["pattern"]);
        const val = node.childForFieldName("value");
        handleDeclarationNode(node, pat, val, currentBranch, loopRole, false);
        return;
      }

      // B. Assignments & Compound Assignments (`=`, `+=`, `:=`, `a = b = c`)
      if (
        type === "assignment_expression" ||
        type === "assignment" ||
        type === "assignment_statement" ||
        type === "short_var_declaration" ||
        type === "augmented_assignment_expression" ||
        type === "augmented_assignment" ||
        type === "compound_assignment_expr"
      ) {
        const leftNode =
          node.childForFieldName("left") ||
          node.childForFieldName("target") ||
          node.namedChild(0);
        const rightNode =
          node.childForFieldName("right") ||
          node.childForFieldName("result") ||
          (node.namedChildCount > 1 ? node.namedChild(node.namedChildCount - 1) : null);

        const isCompound = isCompoundAssignmentNode(node, leftNode, rightNode);
        const isGoShortDecl = type === "short_var_declaration";
        const targetIds = extractVarIdentifiers(leftNode);

        if (isCompound) {
          for (const idNode of targetIds) {
            recordRead(idNode, currentBranch, loopRole);
          }
        } else if (leftNode && !isSimpleVarIdNode(leftNode) && leftNode.type !== "expression_list" && leftNode.type !== "directly_assignable_expression") {
          // Member/subscript LHS (`obj.prop = val`, `arr[i] = val`): reads base object/index!
          collectReads(leftNode, currentBranch, loopRole);
        }

        if (rightNode) {
          collectReads(rightNode, currentBranch, loopRole);
        }

        // Write definition when LHS is local variable target(s)
        const isPlainVarLhs =
          !leftNode ||
          isSimpleVarIdNode(leftNode) ||
          leftNode.type === "expression_list" ||
          leftNode.type === "directly_assignable_expression" ||
          leftNode.type === "array_pattern" ||
          leftNode.type === "object_pattern" ||
          leftNode.type === "pattern_list" ||
          leftNode.type === "tuple_pattern";

        if (isPlainVarLhs) {
          for (const idNode of targetIds) {
            recordDefinition(idNode, {
              kind: isGoShortDecl ? "declaration" : (isCompound ? "reassignment" : "assignment"),
              defType: isGoShortDecl ? "declaration" : (isCompound ? "reassignment" : "assignment"),
              hasInitializer: true,
              targetScopeId: currentScopeId(),
              branch: currentBranch,
              loopRole,
            });
          }
        }
        return;
      }

      // C. Mutating Updates (`i++`, `i--`, `++i`, Kotlin `postfix_expression`, C# `postfix_unary_expression`, Go `inc_statement`)
      if (UPDATE_EXPRESSION_TYPES.has(type) && isMutatingUpdateNode(node)) {
        const argNode = node.childForFieldName("argument") || node.namedChild(0);
        if (argNode && isSimpleVarIdNode(argNode)) {
          recordRead(argNode, currentBranch, loopRole);
          recordDefinition(argNode, {
            kind: "reassignment",
            defType: "reassignment",
            hasInitializer: true,
            targetScopeId: currentScopeId(),
            branch: currentBranch,
            loopRole,
          });
          return;
        }
        if (argNode) {
          collectReads(argNode, currentBranch, loopRole);
          return;
        }
      }

      // D. Return & Throw Statements / Expressions
      if (
        type === "return_statement" ||
        type === "return_expression" ||
        type === "throw_statement" ||
        type === "throw_expression" ||
        type === "raise_statement" ||
        type === "jump_expression" ||
        type === "control_transfer_statement"
      ) {
        for (let i = 0; i < node.namedChildCount; i++) {
          collectReads(node.namedChild(i), currentBranch, loopRole);
        }
        return;
      }

      // E. Conditionals (`if`, `elif`, `elseif`, `if_expression`)
      if (CONDITIONAL_STATEMENT_TYPES.has(type)) {
        const ifId = ++branchCounter;
        const cond = node.childForFieldName("condition") || node.namedChild(0);
        if (cond) {
          collectReads(cond, currentBranch, loopRole);
        }

        const consequence =
          node.childForFieldName("consequence") ||
          node.childForFieldName("body") ||
          (node.namedChildCount > 1 ? node.namedChild(1) : null);

        // Process consequence under branch { ifId, branch: "consequent" }
        if (consequence) {
          walk(consequence, { ifId, branch: "consequent", parent: currentBranch }, loopRole);
        }

        // Collect ALL alternative clauses (`elif_clause`, `else_if_clause`, `else_clause`, etc.)
        for (let i = 1; i < node.namedChildCount; i++) {
          const ch = node.namedChild(i);
          if (isSameAstNode(ch, cond) || isSameAstNode(ch, consequence) || ch.type === "else") continue;
          walk(ch, { ifId, branch: "alternate", parent: currentBranch }, loopRole);
        }
        return;
      }

      // F. Loops (`for`, `for-in/of`, `enhanced_for`, `for_range`, `for_each`, `foreach`, `while`, `do-while`, `repeat-while`)
      if (LOOP_STATEMENT_TYPES.has(type)) {
        if (FOR_LIKE_LOOP_TYPES.has(type)) {
          const init = node.childForFieldName("initializer") || node.childForFieldName("init");
          const forClause = grammarId === "go" ? findChildByTypes(node, ["for_clause"]) : null;
          const rangeClause = grammarId === "go" ? findChildByTypes(node, ["range_clause"]) : null;
          const cond = node.childForFieldName("condition") || (forClause && forClause.childForFieldName("condition"));
          const update = node.childForFieldName("update") || node.childForFieldName("increment") || (forClause && forClause.childForFieldName("update"));
          const loopBody =
            node.childForFieldName("body") ||
            findChildByTypes(node, ["block", "statement_block", "compound_statement", "control_structure_body", "statements"]) ||
            node.namedChild(node.namedChildCount - 1);

          // C-style `for (init; cond; update) body`
          if (init || forClause) {
            const actualInit = init || (forClause && forClause.childForFieldName("initializer"));
            if (actualInit) walk(actualInit, currentBranch, "init");
            if (cond) collectReads(cond, currentBranch, null);
            if (loopBody) walk(loopBody, currentBranch, null);
            if (update) walk(update, currentBranch, "update");
            return;
          }

          // For-in / for-of / foreach / range loops
          const collectionNode =
            (rangeClause && rangeClause.childForFieldName("right")) ||
            node.childForFieldName("right") ||
            node.childForFieldName("value") ||
            node.childForFieldName("collection") ||
            findChildByTypes(node, ["range_expression"]) ||
            null;
          const itemTarget =
            (rangeClause && rangeClause.childForFieldName("left")) ||
            node.childForFieldName("left") ||
            node.childForFieldName("name") ||
            node.childForFieldName("declarator") ||
            node.childForFieldName("pattern") ||
            node.childForFieldName("item") ||
            null;

          if (grammarId === "kotlin" && type === "for_statement") {
            const ktVar = findChildByTypes(node, ["variable_declaration"]);
            for (let i = 0; i < node.namedChildCount; i++) {
              const c = node.namedChild(i);
              if (!isSameAstNode(c, ktVar) && !isSameAstNode(c, loopBody)) {
                collectReads(c, currentBranch, null);
              }
            }
            if (ktVar) handleDeclarationNode(node, ktVar, null, currentBranch, "init", false);
          } else if (collectionNode) {
            collectReads(collectionNode, currentBranch, null);
          } else if (grammarId === "php" && type === "foreach_statement") {
            // PHP `foreach ($items as $k => $v)` -> namedChild(0) is iterable, namedChild(1) is item/pair
            if (node.namedChild(0)) collectReads(node.namedChild(0), currentBranch, null);
            if (node.namedChild(1) && node.namedChild(1) !== loopBody) {
              handleDeclarationNode(node, node.namedChild(1), null, currentBranch, "init", false);
            }
          }

          if (itemTarget) {
            const isJsVar = (grammarId === "javascript" || grammarId === "typescript" || grammarId === "tsx") &&
              /\(\s*var\b/.test(node.text || "");
            handleDeclarationNode(node, itemTarget, null, currentBranch, "init", isJsVar);
          }

          if (loopBody) {
            walk(loopBody, currentBranch, null);
          }
          return;
        }

        // While / do-while / repeat-while / loop_expression
        const cond = node.childForFieldName("condition");
        const loopBody =
          node.childForFieldName("body") ||
          findChildByTypes(node, ["block", "statement_block", "compound_statement", "control_structure_body", "statements"]);
        const isPostTest = type === "do_statement" && grammarId !== "swift" || type === "do_while_statement" || type === "repeat_while_statement";

        if (isPostTest) {
          if (loopBody) walk(loopBody, currentBranch, null);
          if (cond) collectReads(cond, currentBranch, null);
        } else {
          if (cond) collectReads(cond, currentBranch, null);
          if (loopBody) walk(loopBody, currentBranch, null);
        }
        return;
      }

      // G. Switch / Match / When Expressions
      if (SWITCH_STATEMENT_TYPES.has(type)) {
        const subject =
          node.childForFieldName("value") ||
          node.childForFieldName("condition") ||
          node.childForFieldName("subject") ||
          node.childForFieldName("expr") ||
          findChildByTypes(node, ["when_subject"]) ||
          node.namedChild(0);
        if (subject) {
          collectReads(subject, currentBranch, loopRole);
        }
        for (let i = 0; i < node.namedChildCount; i++) {
          const ch = node.namedChild(i);
          if (!isSameAstNode(ch, subject)) walk(ch, currentBranch, loopRole);
        }
        return;
      }

      // H. Standalone Expression Statements & Unhandled Leaf Expressions (Error 3)
      if (type === "expression_statement") {
        if (node.namedChildCount === 1) {
          const inner = node.namedChild(0);
          if (
            inner.type === "assignment_expression" ||
            inner.type === "assignment" ||
            inner.type === "augmented_assignment_expression" ||
            inner.type === "compound_assignment_expr" ||
            (UPDATE_EXPRESSION_TYPES.has(inner.type) && isMutatingUpdateNode(inner)) ||
            NESTED_FUNCTION_TYPES.has(inner.type) ||
            CONDITIONAL_STATEMENT_TYPES.has(inner.type) ||
            LOOP_STATEMENT_TYPES.has(inner.type) ||
            SWITCH_STATEMENT_TYPES.has(inner.type) ||
            inner.type === "return_expression" ||
            inner.type === "throw_expression"
          ) {
            walk(inner, currentBranch, loopRole);
            return;
          }
        }
        collectReads(node, currentBranch, loopRole);
        return;
      }

      // Standalone expressions directly inside Kotlin `statements` / Swift `statements` / Rust `block` / `match_arm`
      if (
        type === "call_expression" ||
        type === "call" ||
        type === "invocation_expression" ||
        type === "method_invocation" ||
        type === "member_call_expression" ||
        type === "scoped_call_expression" ||
        type === "navigation_expression" ||
        type === "member_expression" ||
        type === "selector_expression" ||
        type === "field_expression" ||
        type === "member_access_expression" ||
        type === "binary_expression" ||
        type === "binary_operator" ||
        type === "additive_expression" ||
        type === "multiplicative_expression" ||
        type === "ternary_expression" ||
        type === "conditional_expression" ||
        type === "await_expression" ||
        (isSimpleVarIdNode(node) && node.parent && BLOCK_SCOPE_CONTAINER_TYPES.has(node.parent.type))
      ) {
        collectReads(node, currentBranch, loopRole);
        return;
      }

      for (let i = 0; i < node.namedChildCount; i++) {
        walk(node.namedChild(i), currentBranch, loopRole);
      }
    } finally {
      if (pushesScope) {
        exitScope();
      }
    }
  }

  walk(bodyNode, null, null);
  return { parameters, definitions, reads };
}

/**
 * CFG-driven fixed-point reaching definitions solver (Errors 4 & 5).
 * Returns Map<readId, reachingDefObj[]> when CFG is valid, or null to fall back cleanly.
 */
function solveReachingDefinitionsWithCfg(cfg, definitions, reads, defsByKey) {
  if (!cfg || !Array.isArray(cfg.nodes) || cfg.nodes.length === 0 || !Array.isArray(cfg.edges)) {
    return null;
  }

  const EXECUTABLE_NODE_TYPES = new Set([
    "entry",
    "basic_block",
    "condition",
    "loop_header",
    "return",
    "throw",
    "jump",
    "try",
    "catch",
  ]);

  const nodeMap = new Map();
  const preds = new Map(); // nodeId -> Array<{ source, type }>
  const succs = new Map(); // nodeId -> Array<{ target, type }>

  for (const n of cfg.nodes) {
    nodeMap.set(n.id, n);
    preds.set(n.id, []);
    succs.set(n.id, []);
  }
  for (const e of cfg.edges) {
    if (succs.has(e.source) && preds.has(e.target)) {
      succs.get(e.source).push(e);
      preds.get(e.target).push(e);
    }
  }

  // Locate innermost enclosing executable CFG node for any byte-offset event
  const locatedNodes = cfg.nodes.filter(
    (n) =>
      EXECUTABLE_NODE_TYPES.has(n.type) &&
      n.id !== "entry" &&
      n.location &&
      Number.isInteger(n.location.byteOffsetStart) &&
      Number.isInteger(n.location.byteOffsetEnd)
  );

  function findOwningCfgNodeId(loc) {
    if (!loc || !Number.isInteger(loc.byteOffsetStart)) return null;
    const evStart = loc.byteOffsetStart;
    const evEnd = Number.isInteger(loc.byteOffsetEnd) ? loc.byteOffsetEnd : evStart;

    let bestNode = null;
    let bestSpan = Infinity;
    for (const n of locatedNodes) {
      const nStart = n.location.byteOffsetStart;
      const nEnd = n.location.byteOffsetEnd;
      if (evStart >= nStart && evEnd <= nEnd) {
        const span = nEnd - nStart;
        if (span < bestSpan) {
          bestSpan = span;
          bestNode = n;
        }
      }
    }
    return bestNode ? bestNode.id : null;
  }

  // Partition events per CFG node
  const nodeEvents = new Map(); // nodeId -> { normal: Event[], init: Event[], update: Event[] }
  for (const n of cfg.nodes) {
    nodeEvents.set(n.id, { normal: [], init: [], update: [] });
  }

  const allEvents = [];
  for (const d of definitions) allEvents.push({ kind: "def", event: d });
  for (const r of reads) allEvents.push({ kind: "read", event: r });
  allEvents.sort((a, b) => a.event.seq - b.event.seq);

  let mappedCount = 0;
  for (const item of allEvents) {
    const ev = item.event;
    let ownerId = ev.defType === "parameter" ? "entry" : findOwningCfgNodeId(ev.location);
    if (!ownerId || !nodeEvents.has(ownerId)) {
      // If event wasn't covered by any located node, abort CFG solver only if CFG lacks locations
      continue;
    }
    mappedCount++;
    const bucket = nodeEvents.get(ownerId);
    if (ev.loopRole === "init" && nodeMap.get(ownerId)?.type === "loop_header") {
      bucket.init.push(item);
    } else if (ev.loopRole === "update" && nodeMap.get(ownerId)?.type === "loop_header") {
      bucket.update.push(item);
    } else {
      bucket.normal.push(item);
    }
  }

  // If no non-parameter events could be mapped onto CFG nodes (e.g. minimal mock without byteOffsets), fall back
  const nonParamTotal = allEvents.filter((item) => item.event.defType !== "parameter").length;
  if (nonParamTotal > 0 && mappedCount === definitions.filter((d) => d.defType === "parameter").length) {
    return null;
  }

  // Clone and union helpers for State = Map<symbolKey, Set<defId>>
  function cloneState(st) {
    const next = new Map();
    for (const [k, set] of st.entries()) {
      next.set(k, new Set(set));
    }
    return next;
  }

  function mergeStates(stateList) {
    const out = new Map();
    for (const st of stateList) {
      for (const [k, set] of st.entries()) {
        if (!out.has(k)) out.set(k, new Set());
        const targetSet = out.get(k);
        for (const id of set) targetSet.add(id);
      }
    }
    return out;
  }

  function statesEqual(a, b) {
    if (a.size !== b.size) return false;
    for (const [k, setA] of a.entries()) {
      const setB = b.get(k);
      if (!setB || setA.size !== setB.size) return false;
      for (const v of setA) {
        if (!setB.has(v)) return false;
      }
    }
    return true;
  }

  function applyTransferList(initialState, evItems, recordReachingReads = null) {
    const state = cloneState(initialState);
    for (const item of evItems) {
      if (item.kind === "read") {
        if (recordReachingReads) {
          const symDefs = state.get(item.event.symbolKey);
          recordReachingReads.set(item.event.id, symDefs ? new Set(symDefs) : new Set());
        }
      } else {
        const d = item.event;
        // Strong update (unconditional kill of previous reaching definitions for d.symbolKey)
        state.set(d.symbolKey, new Set([d.id]));
      }
    }
    return state;
  }

  // Build reachable traversal order from "entry"
  const reachableOrder = [];
  const visitedR = new Set(["entry"]);
  const bfsQueue = ["entry"];
  while (bfsQueue.length > 0) {
    const cur = bfsQueue.shift();
    reachableOrder.push(cur);
    for (const edge of succs.get(cur) || []) {
      if (!visitedR.has(edge.target)) {
        visitedR.add(edge.target);
        bfsQueue.push(edge.target);
      }
    }
  }

  const mappedReachableDefIds = new Set();
  for (const item of allEvents) {
    if (item.kind !== "def") continue;
    const ev = item.event;
    const ownerId = ev.defType === "parameter" ? "entry" : findOwningCfgNodeId(ev.location);
    if (ownerId && visitedR.has(ownerId)) {
      mappedReachableDefIds.add(ev.id);
    }
  }

  const outState = new Map(); // normal outgoing state per node
  const loopBackOutState = new Map(); // post-update state for loop_header loop_back edges
  for (const id of nodeMap.keys()) {
    outState.set(id, new Map());
  }

  // Fixed-point worklist iteration over reachable CFG nodes (bounded for safety)
  let changed = true;
  let iterations = 0;
  const maxIterations = Math.max(20, cfg.nodes.length * 10);

  while (changed && iterations < maxIterations) {
    changed = false;
    iterations++;

    for (const nodeId of reachableOrder) {
      const nodeObj = nodeMap.get(nodeId);
      const events = nodeEvents.get(nodeId);
      const incomingEdges = preds.get(nodeId) || [];

      let nextOut;
      if (nodeObj.type === "loop_header" && (events.init.length > 0 || events.update.length > 0)) {
        const forwardStates = [];
        const backStates = [];
        for (const pe of incomingEdges) {
          if (pe.type === "loop_back") {
            const predOut = outState.get(pe.source) || new Map();
            const postUpdate = applyTransferList(predOut, events.update);
            backStates.push(postUpdate);
          } else {
            forwardStates.push(outState.get(pe.source) || new Map());
          }
        }
        const postInit = applyTransferList(mergeStates(forwardStates), events.init);
        const headerIn = mergeStates([postInit, ...backStates]);
        loopBackOutState.set(nodeId, mergeStates(backStates));
        nextOut = applyTransferList(headerIn, events.normal);
      } else {
        const predStates = incomingEdges.map((pe) => outState.get(pe.source) || new Map());
        const mergedIn = mergeStates(predStates);
        nextOut = applyTransferList(mergedIn, events.normal);
      }

      if (!statesEqual(outState.get(nodeId), nextOut)) {
        outState.set(nodeId, nextOut);
        changed = true;
      }
    }
  }

  // Final pass after fixpoint to record exact reaching def IDs for every read
  const readToDefIds = new Map();
  for (const nodeId of reachableOrder) {
    const nodeObj = nodeMap.get(nodeId);
    const events = nodeEvents.get(nodeId);
    const incomingEdges = preds.get(nodeId) || [];

    if (nodeObj.type === "loop_header" && (events.init.length > 0 || events.update.length > 0)) {
      const forwardStates = [];
      const backStates = [];
      for (const pe of incomingEdges) {
        if (pe.type === "loop_back") {
          backStates.push(applyTransferList(outState.get(pe.source) || new Map(), events.update, readToDefIds));
        } else {
          forwardStates.push(outState.get(pe.source) || new Map());
        }
      }
      const postInit = applyTransferList(mergeStates(forwardStates), events.init, readToDefIds);
      const headerIn = mergeStates([postInit, ...backStates]);
      applyTransferList(headerIn, events.normal, readToDefIds);
    } else {
      const mergedIn = mergeStates(incomingEdges.map((pe) => outState.get(pe.source) || new Map()));
      applyTransferList(mergedIn, events.normal, readToDefIds);
    }
  }

  // Convert Set<defId> to ordered Array<defObj>
  const defById = new Map();
  for (const d of definitions) defById.set(d.id, d);

  const resolvedMap = new Map();
  for (const read of reads) {
    if (!defsByKey.has(read.symbolKey)) continue;
    const defIdSet = readToDefIds.get(read.id);
    if (!defIdSet) {
      resolvedMap.set(read.id, []);
      continue;
    }
    const list = Array.from(defIdSet)
      .map((id) => defById.get(id))
      .filter(Boolean)
      .sort((a, b) => a.seq - b.seq);
    resolvedMap.set(read.id, list);
  }

  const exitKilledUnreadDefIds = new Set();
  if (visitedR.has("exit")) {
    const exitState = outState.get("exit") || new Map();
    const exitLiveDefIds = new Set();
    for (const defSet of exitState.values()) {
      for (const id of defSet) {
        exitLiveDefIds.add(id);
      }
    }
    for (const d of definitions) {
      if (mappedReachableDefIds.has(d.id) && !exitLiveDefIds.has(d.id)) {
        exitKilledUnreadDefIds.add(d.id);
      }
    }
  }

  return { resolvedMap, exitKilledUnreadDefIds };
}

/**
 * Fallback sequential/branch reaching-definition resolver when CFG is unavailable.
 */
function resolveReachingDefsSequentialFallback(varDefs, read) {
  const priorDefs = varDefs.filter((d) => d.seq < read.seq);
  if (priorDefs.length === 0) return [];

  // Identify latest non-branch (unconditional) kill before read
  let latestUncond = null;
  for (const d of priorDefs) {
    if (!d.branch) latestUncond = d;
  }
  const minSeq = latestUncond ? latestUncond.seq : -1;

  // Consider only branch defs strictly AFTER latest unconditional kill
  const activeBranchDefs = priorDefs.filter(
    (d) => d.seq > minSeq && d.branch && (!read.branch || d.branch.ifId !== read.branch.ifId)
  );

  if (activeBranchDefs.length === 0) {
    return [priorDefs[priorDefs.length - 1]];
  }

  const ifGroups = new Map();
  for (const bd of activeBranchDefs) {
    const ifId = bd.branch.ifId;
    if (!ifGroups.has(ifId)) ifGroups.set(ifId, { consequent: [], alternate: [] });
    ifGroups.get(ifId)[bd.branch.branch].push(bd);
  }

  const result = new Set();
  let handled = false;
  for (const [ifId, group] of ifGroups.entries()) {
    const lastConseq = group.consequent.length > 0 ? group.consequent[group.consequent.length - 1] : null;
    const lastAlt = group.alternate.length > 0 ? group.alternate[group.alternate.length - 1] : null;

    if (lastConseq && lastAlt) {
      result.add(lastConseq);
      result.add(lastAlt);
      handled = true;
    } else if (lastConseq || lastAlt) {
      if (lastConseq) result.add(lastConseq);
      if (lastAlt) result.add(lastAlt);
      // Only include pre-if definition if not already inside another branch group
      const nonGroupPrior = priorDefs.filter((d) => !d.branch && d.seq < (lastConseq || lastAlt).seq);
      if (nonGroupPrior.length > 0) {
        result.add(nonGroupPrior[nonGroupPrior.length - 1]);
      }
      handled = true;
    }
  }

  if (!handled) {
    result.add(priorDefs[priorDefs.length - 1]);
  }
  return Array.from(result);
}

/**
 * Builds the intra-procedural Data Flow Graph and computes reaching definitions.
 *
 * @param {object} params
 * @param {string} params.functionSymbolId - Owning function symbol ID
 * @param {string} params.functionName - Name of the function
 * @param {string} params.fileId - File identifier
 * @param {string} params.relativePath - Repository-relative file path
 * @param {import("web-tree-sitter").SyntaxNode} params.functionNode - AST node of the function
 * @param {object} [params.cfg] - Optional CFG of the function from Step 9
 * @param {string} params.grammarId - Language grammar ID
 * @returns {object} Data Flow Graph structure for this function
 */
function buildFunctionDataFlowGraph({
  functionSymbolId,
  functionName,
  fileId,
  relativePath,
  functionNode,
  cfg = null,
  grammarId = "generic",
}) {
  const { parameters, definitions, reads } = extractVariableEvents(functionNode, grammarId);

  const defUseEdges = [];
  const findings = [];

  // Group definitions and reads by scoped symbolKey (`name#sN`) so shadowed variables stay isolated
  const defsByKey = new Map();
  for (const def of definitions) {
    const k = def.symbolKey || def.variable;
    if (!defsByKey.has(k)) defsByKey.set(k, []);
    defsByKey.get(k).push(def);
  }

  const readsByKey = new Map();
  for (const read of reads) {
    const k = read.symbolKey || read.variable;
    if (!readsByKey.has(k)) readsByKey.set(k, []);
    readsByKey.get(k).push(read);
  }

  const localVariables = [];
  const seenVarNames = new Set();
  for (const def of definitions) {
    if (!seenVarNames.has(def.variable)) {
      seenVarNames.add(def.variable);
      localVariables.push(def.variable);
    }
  }

  // Solve reaching definitions using CFG fixed-point propagation when CFG is available
  const cfgSolverResult = solveReachingDefinitionsWithCfg(cfg, definitions, reads, defsByKey);
  const cfgReachingMap = cfgSolverResult ? cfgSolverResult.resolvedMap : null;
  const exitKilledUnreadDefIds = cfgSolverResult ? cfgSolverResult.exitKilledUnreadDefIds : null;

  for (const [symKey, varDefs] of defsByKey.entries()) {
    const varReads = readsByKey.get(symKey) || [];
    const varName = varDefs[0].variable;

    const defReadCounts = new Map();
    varDefs.forEach((d) => defReadCounts.set(d.id, 0));

    for (const read of varReads) {
      const reachingDefs = cfgReachingMap
        ? (cfgReachingMap.get(read.id) || [])
        : resolveReachingDefsSequentialFallback(varDefs, read);

      if (reachingDefs.length === 0) {
        findings.push({
          severity: "warning",
          code: "USED_BEFORE_DEFINITION",
          kind: "USED_BEFORE_DEFINITION",
          confidence: "confirmed",
          variable: varName,
          message: `Variable '${varName}' is read at line ${read.line} before being defined.`,
          line: read.line,
          location: read.location,
        });
        continue;
      }

      const seenEdgeDefIds = new Set();
      for (const reachingDef of reachingDefs) {
        if (seenEdgeDefIds.has(reachingDef.id)) continue;
        seenEdgeDefIds.add(reachingDef.id);

        defReadCounts.set(reachingDef.id, (defReadCounts.get(reachingDef.id) || 0) + 1);
        defUseEdges.push({
          sourceDefId: reachingDef.id,
          defId: reachingDef.id,
          targetUseId: read.id,
          useId: read.id,
          variable: varName,
          status: "resolved",
          relationship: "reaching_def",
          defLine: reachingDef.line,
          useLine: read.line,
          useLocation: read.location,
        });
      }
    }

    // Detect Unused Variables and Dead Assignments per scoped binding
    if (varReads.length === 0) {
      const primaryDef = varDefs[0];
      if (primaryDef) {
        findings.push({
          severity: "warning",
          code: "UNUSED_VARIABLE",
          kind: "UNUSED_VARIABLE",
          confidence: "confirmed",
          variable: varName,
          message: `Variable '${varName}' declared at line ${primaryDef.line} is never used in this function.`,
          line: primaryDef.line,
          location: primaryDef.location,
        });
      }
      if (exitKilledUnreadDefIds && exitKilledUnreadDefIds.size > 0) {
        for (const def of varDefs) {
          if (
            exitKilledUnreadDefIds.has(def.id) &&
            (def.hasInitializer || def.kind === "assignment" || def.kind === "reassignment")
          ) {
            findings.push({
              severity: "info",
              code: "DEAD_ASSIGNMENT",
              kind: "DEAD_ASSIGNMENT",
              confidence: "confirmed",
              variable: varName,
              message: `Value assigned to '${varName}' at line ${def.line} is overwritten before any read.`,
              line: def.line,
              location: def.location,
            });
          }
        }
      }
    } else {
      for (const def of varDefs) {
        const readCount = defReadCounts.get(def.id) || 0;
        if (readCount === 0 && (def.hasInitializer || def.kind === "assignment" || def.kind === "reassignment")) {
          findings.push({
            severity: "info",
            code: "DEAD_ASSIGNMENT",
            kind: "DEAD_ASSIGNMENT",
            confidence: "confirmed",
            variable: varName,
            message: `Value assigned to '${varName}' at line ${def.line} is overwritten or never read.`,
            line: def.line,
            location: def.location,
          });
        }
      }
    }
  }

  const languageSupportStatus = FULL_SUPPORT_GRAMMARS.has(grammarId) ? "full" : "partial";

  return {
    schemaVersion: DFG_SCHEMA_VERSION,
    functionSymbolId,
    functionName,
    fileId,
    relativePath,
    languageSupportStatus,
    stats: {
      totalVariables: localVariables.length,
      parametersCount: parameters.length,
      definitionsCount: definitions.length,
      readsCount: reads.length,
      defUseEdgesCount: defUseEdges.length,
      findingsCount: findings.length,
    },
    variables: localVariables,
    parameters,
    definitions,
    reads,
    defUseEdges,
    findings,
  };
}

/**
 * Builds data-flow graphs for all functions in the repository.
 *
 * @param {object} params
 * @param {Array<object>} params.files - Inventory files array
 * @returns {object} Repository Data Flow Collection
 */
function buildRepositoryDataFlow({ files = [] }) {
  const functionDataFlows = [];
  const diagnostics = [];

  let totalFunctionsAnalyzed = 0;
  let totalDefinitions = 0;
  let totalReads = 0;
  let totalDefUseEdges = 0;
  let totalFindings = 0;

  for (const fileEntry of files) {
    const rawEnvelope = fileEntry.envelope || {};
    const extractedDfgs = rawEnvelope.dataFlowGraphs || (rawEnvelope.code && rawEnvelope.code.dataFlowGraphs) || [];

    for (const dfg of extractedDfgs) {
      totalFunctionsAnalyzed++;
      totalDefinitions += dfg.stats.definitionsCount;
      totalReads += dfg.stats.readsCount;
      totalDefUseEdges += dfg.stats.defUseEdgesCount;
      totalFindings += dfg.stats.findingsCount;
      functionDataFlows.push(dfg);
    }
  }

  return {
    schemaVersion: DFG_SCHEMA_VERSION,
    stats: {
      totalFunctionsAnalyzed,
      totalDefinitions,
      totalReads,
      totalDefUseEdges,
      totalFindings,
    },
    functions: functionDataFlows,
    diagnostics,
  };
}

module.exports = {
  DFG_SCHEMA_VERSION,
  extractVariableEvents,
  buildFunctionDataFlowGraph,
  buildRepositoryDataFlow,
};
