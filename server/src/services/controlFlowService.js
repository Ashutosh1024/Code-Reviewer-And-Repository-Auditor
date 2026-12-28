/**
 * @file controlFlowService.js
 * Repository Intelligence Engine - Step 9: Control Flow Graph (CFG) Foundation
 *
 * Constructs intra-procedural Control Flow Graphs (CFGs) for functions and methods
 * across all 12 officially supported languages:
 * JavaScript, TypeScript, Python, Java, C, C++, Go, C#, Rust, PHP, Kotlin, Swift.
 *
 * Capabilities:
 * 1. Entry and Exit nodes with 1-based source locations when AST provides them.
 * 2. Normalized block/statement unwrapping across all 12 language CSTs.
 * 3. Conditional branching (if/else-if/else, elif/elseif, if_expression, empty branches).
 * 4. Switch / match / when constructs (including fallthrough, wildcard, and non-fallthrough rules).
 * 5. Pre-test and post-test loops (for, for-in/of/range/foreach, while, do-while/repeat-while, Rust loop).
 * 6. Jump statements (break, continue, return, throw/raise across all language jump AST forms).
 * 7. Exception handling (try/catch/except/else/finally, multi-handler & terminating-finally routing).
 * 8. Unreachable block detection and owning symbol ID linkage.
 */

const CFG_SCHEMA_VERSION = "1.0.0";

const BLOCK_CONTAINER_TYPES = new Set([
  "statement_block",
  "block",
  "compound_statement",
  "function_body",
  "control_structure_body",
  "statements",
]);

const NON_EXECUTABLE_STATEMENT_TYPES = new Set([
  "comment",
  "line_comment",
  "block_comment",
  "multiline_comment",
  "empty_statement",
]);

function isExecutableStatementNode(node) {
  return Boolean(node && !NON_EXECUTABLE_STATEMENT_TYPES.has(node.type));
}

const UNWRAPPABLE_EXPRESSION_TYPES = new Set([
  "if_expression",
  "loop_expression",
  "for_expression",
  "while_expression",
  "match_expression",
  "return_expression",
  "break_expression",
  "continue_expression",
  "throw_expression",
]);

const FUNCTION_PARENT_TYPES = new Set([
  "function_declaration",
  "function_definition",
  "method_definition",
  "method_declaration",
  "constructor_declaration",
  "arrow_function",
  "function_expression",
  "function_item",
]);

const LOOP_STATEMENT_TYPES = new Set([
  "while_statement",
  "for_statement",
  "for_in_statement",
  "enhanced_for_statement",
  "for_range_loop",
  "for_each_statement",
  "foreach_statement",
  "while_expression",
  "for_expression",
  "loop_expression",
]);

const POST_TEST_LOOP_TYPES = new Set([
  "do_statement", // C-family & JS/TS/Java/C#/PHP; Swift `do_statement` is handled as try/catch
  "do_while_statement", // Kotlin
  "repeat_while_statement", // Swift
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

/**
 * Creates a unique node identifier within a function CFG.
 * @param {string} prefix
 * @param {number} idCounter
 * @returns {string}
 */
function createNodeId(prefix, idCounter) {
  return `${prefix}_${idCounter}`;
}

/**
 * Converts a Tree-sitter CST node into standardized 1-based SourceLocation, or null if absent.
 */
function nodeToLocation(node) {
  if (!node || !node.startPosition || !node.endPosition) return null;
  return {
    startLine: node.startPosition.row + 1,
    startColumn: node.startPosition.column,
    endLine: node.endPosition.row + 1,
    endColumn: node.endPosition.column,
    byteOffsetStart: Number.isInteger(node.startIndex) ? node.startIndex : null,
    byteOffsetEnd: Number.isInteger(node.endIndex) ? node.endIndex : null,
  };
}

/**
 * Creates a zero-width point location anchored at either the start or end of a CST node.
 */
function nodeBoundaryLocation(node, atEnd = false) {
  if (!node || !node.startPosition || !node.endPosition) return null;
  const pos = atEnd ? node.endPosition : node.startPosition;
  const offset = atEnd ? node.endIndex : node.startIndex;
  return {
    startLine: pos.row + 1,
    startColumn: pos.column,
    endLine: pos.row + 1,
    endColumn: pos.column,
    byteOffsetStart: Number.isInteger(offset) ? offset : null,
    byteOffsetEnd: Number.isInteger(offset) ? offset : null,
  };
}

/**
 * Compares two Tree-sitter CST nodes safely across separate JS wrapper instances.
 */
function isSameAstNode(a, b) {
  if (!a || !b) return false;
  if (a.id !== undefined && b.id !== undefined) return a.id === b.id;
  return a.startIndex === b.startIndex && a.endIndex === b.endIndex && a.type === b.type;
}

/**
 * Extracts direct named children of a CST node.
 * @param {import("web-tree-sitter").SyntaxNode} node
 * @returns {Array<import("web-tree-sitter").SyntaxNode>}
 */
function getNamedChildren(node) {
  if (!node) return [];
  const children = [];
  for (let i = 0; i < node.namedChildCount; i++) {
    children.push(node.namedChild(i));
  }
  return children;
}

/**
 * Unwraps single-child `expression_statement` nodes when they contain
 * Rust control-flow expressions or PHP `throw_expression`.
 * @param {import("web-tree-sitter").SyntaxNode} stmt
 * @returns {import("web-tree-sitter").SyntaxNode}
 */
function unwrapStatement(stmt) {
  if (!stmt) return stmt;
  if (stmt.type === "expression_statement" && stmt.namedChildCount === 1) {
    const inner = stmt.namedChild(0);
    if (inner && UNWRAPPABLE_EXPRESSION_TYPES.has(inner.type)) {
      return inner;
    }
  }
  return stmt;
}

/**
 * Normalizes language-specific function/block containers (`statement_block`,
 * `block`, `compound_statement`, `function_body`, `control_structure_body`,
 * and `statements` wrappers) into a flat statement list.
 * @param {import("web-tree-sitter").SyntaxNode} node
 * @returns {Array<import("web-tree-sitter").SyntaxNode>}
 */
function unwrapStatements(node) {
  if (!node || !isExecutableStatementNode(node)) return [];
  const type = node.type;

  if (type === "function_body" || type === "control_structure_body") {
    const children = getNamedChildren(node).filter(isExecutableStatementNode);
    if (children.length === 1 && children[0].type === "statements") {
      return getNamedChildren(children[0]).filter(isExecutableStatementNode).map(unwrapStatement);
    }
    return children.map(unwrapStatement);
  }

  if (BLOCK_CONTAINER_TYPES.has(type)) {
    return getNamedChildren(node).filter(isExecutableStatementNode).map(unwrapStatement);
  }

  return [unwrapStatement(node)];
}

/**
 * Identifies normalized jump kind ("break" | "continue" | "return" | "throw" | null)
 * across all 12 languages' statement/expression jump CST representations.
 */
function classifyJumpStatement(stmt) {
  if (!stmt) return null;
  const type = stmt.type;

  if (type === "break_statement" || type === "break_expression") return "break";
  if (type === "continue_statement" || type === "continue_expression") return "continue";
  if (type === "return_statement" || type === "return_expression") return "return";
  if (type === "throw_statement" || type === "raise_statement" || type === "throw_expression") return "throw";

  // Kotlin `jump_expression` and Swift `control_transfer_statement` encode kind by leading keyword
  if (type === "jump_expression" || type === "control_transfer_statement") {
    const firstTok = stmt.child(0)?.text || "";
    const trimmed = stmt.text.trimStart();
    if (firstTok === "return" || /^return\b|@/.test(trimmed) && trimmed.startsWith("return")) return "return";
    if (firstTok === "throw" || /^throw\b/.test(trimmed)) return "throw";
    if (firstTok === "break" || /^break\b/.test(trimmed)) return "break";
    if (firstTok === "continue" || /^continue\b/.test(trimmed)) return "continue";
  }

  return null;
}

/**
 * Builds an intra-procedural CFG from a Tree-sitter function/method body node.
 *
 * @param {object} params
 * @param {string} params.functionSymbolId - Stable symbol ID of owning function
 * @param {string} params.functionName - Function or method name
 * @param {string} params.fileId - Stored file identity
 * @param {string} params.relativePath - Repository-relative file path
 * @param {import("web-tree-sitter").SyntaxNode} params.bodyNode - AST body node
 * @param {import("web-tree-sitter").SyntaxNode} [params.functionNode] - Optional enclosing function AST node
 * @param {string} params.grammarId - Language grammar ID
 * @returns {object} CFG graph structure for this function
 */
function buildFunctionCfg({
  functionSymbolId,
  functionName,
  fileId,
  relativePath,
  bodyNode,
  functionNode = null,
  grammarId,
}) {
  let nodeIdCounter = 0;
  const nodes = [];
  const edges = [];
  const diagnostics = [];

  function nextId(kind) {
    nodeIdCounter++;
    return createNodeId(kind, nodeIdCounter);
  }

  function addNode(id, type, label, location = null, metadata = {}) {
    const nodeObj = {
      id,
      type,
      label,
      location,
      metadata,
    };
    nodes.push(nodeObj);
    return nodeObj;
  }

  function addEdge(source, target, type = "sequential", condition = null) {
    if (!source || !target) return;
    edges.push({
      source,
      target,
      type, // "sequential", "conditional_true", "conditional_false", "loop_back", "loop_exit", "jump", "exception"
      condition,
    });
  }

  // Derive entry/exit source locations strictly from real AST nodes when present (never fabricate)
  const inferredFnNode = functionNode ||
    (bodyNode && bodyNode.parent && FUNCTION_PARENT_TYPES.has(bodyNode.parent.type) ? bodyNode.parent : bodyNode);
  const entryLocation = nodeBoundaryLocation(inferredFnNode, false);
  const exitLocation = nodeBoundaryLocation(bodyNode || inferredFnNode, true);

  addNode("entry", "entry", `Entry: ${functionName}`, entryLocation);
  addNode("exit", "exit", `Exit: ${functionName}`, exitLocation);

  let branchCount = 0;
  let loopCount = 0;

  const topStmts = unwrapStatements(bodyNode);

  if (!bodyNode || topStmts.length === 0) {
    addEdge("entry", "exit", "sequential");
    return {
      functionSymbolId,
      functionName,
      fileId,
      relativePath,
      status: "completed",
      metrics: {
        totalNodes: nodes.length,
        totalEdges: edges.length,
        branchCount: 0,
        loopCount: 0,
        unreachableBlocksCount: 0,
      },
      entryNodeId: "entry",
      exitNodeId: "exit",
      nodes,
      edges,
      diagnostics,
    };
  }

  /**
   * Extracts condition, consequence statements, and alternative clauses
   * uniformly across all 12 languages' if / elif / elseif / if_expression CSTs.
   */
  function extractConditionalParts(branchStmt) {
    const condNode = branchStmt.childForFieldName("condition") || branchStmt.namedChild(0);
    const condText = condNode ? condNode.text : "condition";

    if (branchStmt.type === "if_statement" && grammarId === "swift") {
      let elseIdx = -1;
      for (let i = 1; i < branchStmt.namedChildCount; i++) {
        if (branchStmt.namedChild(i).type === "else") {
          elseIdx = i;
          break;
        }
      }
      const endConseqIdx = elseIdx !== -1 ? elseIdx : branchStmt.namedChildCount;
      const trueStmts = [];
      for (let i = 1; i < endConseqIdx; i++) {
        const c = branchStmt.namedChild(i);
        if (isSameAstNode(c, condNode)) continue;
        trueStmts.push(...unwrapStatements(c));
      }
      const altClauses = [];
      if (elseIdx !== -1) {
        for (let i = elseIdx + 1; i < branchStmt.namedChildCount; i++) {
          const ch = branchStmt.namedChild(i);
          if (isExecutableStatementNode(ch)) altClauses.push(ch);
        }
      }
      return { condText, trueStmts, altClauses };
    }

    const consequenceNode =
      branchStmt.childForFieldName("consequence") ||
      branchStmt.childForFieldName("body") ||
      (branchStmt.namedChildCount > 1 ? branchStmt.namedChild(1) : null);

    const trueStmts = consequenceNode ? unwrapStatements(consequenceNode) : [];

    const altClauses = [];
    for (let i = 1; i < branchStmt.namedChildCount; i++) {
      const child = branchStmt.namedChild(i);
      if (
        isSameAstNode(child, condNode) ||
        isSameAstNode(child, consequenceNode) ||
        !isExecutableStatementNode(child)
      ) {
        continue;
      }
      altClauses.push(child);
    }

    return { condText, trueStmts, altClauses };
  }

  /**
   * Processes one or more chained alternative clauses (`elif_clause`, `else_if_clause`, `else_clause`, or block).
   */
  function processAlternativeChain(altClauses, startIdx, incomingId, loopContext, catchTargetId) {
    if (!altClauses || startIdx >= altClauses.length) {
      return incomingId;
    }

    const clause = altClauses[startIdx];
    const remaining = altClauses.slice(startIdx + 1);

    if (clause.type === "elif_clause" || clause.type === "else_if_clause") {
      return processConditionalBranch(clause, incomingId, loopContext, catchTargetId, remaining);
    }

    if (clause.type === "else_clause") {
      const inner = getNamedChildren(clause).find(isExecutableStatementNode) || null;
      if (!inner) return incomingId;
      const elseStmts = (inner.type === "if_statement" || inner.type === "if_expression")
        ? [inner]
        : unwrapStatements(inner);
      return processStatements(elseStmts, incomingId, loopContext, catchTargetId);
    }

    const unwrapped = (clause.type === "if_statement" || clause.type === "if_expression")
      ? [clause]
      : unwrapStatements(clause);
    return processStatements(unwrapped, incomingId, loopContext, catchTargetId);
  }

  /**
   * Builds CFG subgraph for `if_statement`, `if_expression`, `elif_clause`, or `else_if_clause`.
   */
  function processConditionalBranch(branchStmt, incomingNodeId, loopContext, catchTargetId, extraAltClauses = []) {
    branchCount++;
    const stmtLoc = nodeToLocation(branchStmt);
    const { condText, trueStmts, altClauses } = extractConditionalParts(branchStmt);
    const effectiveAlts = extraAltClauses.length > 0 ? [...altClauses, ...extraAltClauses] : altClauses;

    const condId = nextId("branch_cond");
    const labelPrefix = branchStmt.type === "elif_clause"
      ? "elif"
      : (branchStmt.type === "else_if_clause" ? "elseif" : "if");
    addNode(condId, "condition", `${labelPrefix} (${condText})`, stmtLoc, { condition: condText });
    addEdge(incomingNodeId, condId, "sequential");

    const edgeStartTrue = edges.length;
    const trueExit = processStatements(trueStmts, condId, loopContext, catchTargetId);
    const firstTrueEdge = edges.slice(edgeStartTrue).find((e) => e.source === condId && e.type === "sequential");
    if (firstTrueEdge) {
      firstTrueEdge.type = "conditional_true";
    }

    let falseExit = condId;
    let firstFalseEdge = null;
    if (effectiveAlts.length > 0) {
      const edgeStartFalse = edges.length;
      falseExit = processAlternativeChain(effectiveAlts, 0, condId, loopContext, catchTargetId);
      firstFalseEdge = edges.slice(edgeStartFalse).find((e) => e.source === condId && e.type === "sequential");
      if (firstFalseEdge) {
        firstFalseEdge.type = "conditional_false";
      }
    }

    const mergeId = nextId("merge");
    addNode(mergeId, "merge", "Merge point");

    let hasFlow = false;
    if (trueExit !== null) {
      addEdge(trueExit, mergeId, firstTrueEdge ? "sequential" : "conditional_true");
      hasFlow = true;
    }
    if (falseExit !== null) {
      addEdge(falseExit, mergeId, firstFalseEdge ? "sequential" : "conditional_false");
      hasFlow = true;
    }

    return hasFlow ? mergeId : null;
  }

  /**
   * Extracts normalized { condText, cases: [{ label, isDefault, stmts, location }], implicitFallthrough }
   * across all switch/match/when language constructs.
   */
  function extractSwitchSpec(switchStmt) {
    const type = switchStmt.type;
    const valNode =
      switchStmt.childForFieldName("value") ||
      switchStmt.childForFieldName("condition") ||
      switchStmt.childForFieldName("subject") ||
      switchStmt.childForFieldName("expr") ||
      switchStmt.namedChild(0);
    const condText = valNode ? valNode.text : "switch_val";
    const cases = [];

    // 1. Go expression_switch_statement / type_switch_statement
    if (type === "expression_switch_statement" || type === "type_switch_statement") {
      for (let i = 0; i < switchStmt.namedChildCount; i++) {
        const c = switchStmt.namedChild(i);
        if (c.type === "expression_case" || c.type === "type_case") {
          const valOrType = c.childForFieldName("value") || c.childForFieldName("type") || c.namedChild(0);
          const caseStmts = [];
          for (let j = 0; j < c.namedChildCount; j++) {
            const child = c.namedChild(j);
            if (!isSameAstNode(child, valOrType)) caseStmts.push(child);
          }
          cases.push({
            label: valOrType ? `case ${valOrType.text}:` : "case:",
            isDefault: false,
            stmts: caseStmts,
            location: nodeToLocation(c),
          });
        } else if (c.type === "default_case") {
          cases.push({
            label: "default:",
            isDefault: true,
            stmts: getNamedChildren(c).filter(isExecutableStatementNode),
            location: nodeToLocation(c),
          });
        }
      }
      return { condText, cases, implicitFallthrough: false };
    }

    // 2. Kotlin when_expression
    if (type === "when_expression") {
      let subjectText = "when";
      for (let i = 0; i < switchStmt.namedChildCount; i++) {
        const c = switchStmt.namedChild(i);
        if (c.type === "when_subject") {
          subjectText = c.text.replace(/^\(|\)$/g, "");
        } else if (c.type === "when_entry") {
          const entryConds = [];
          const entryStmts = [];
          for (let j = 0; j < c.namedChildCount; j++) {
            const child = c.namedChild(j);
            if (child.type === "when_condition") {
              entryConds.push(child.text);
            } else {
              entryStmts.push(...unwrapStatements(child));
            }
          }
          const isDefault = entryConds.length === 0;
          cases.push({
            label: isDefault ? "else ->" : `${entryConds.join(", ")} ->`,
            isDefault,
            stmts: entryStmts,
            location: nodeToLocation(c),
          });
        }
      }
      return { condText: subjectText, cases, implicitFallthrough: false };
    }

    // 3. Swift switch_statement
    if (type === "switch_statement" && grammarId === "swift") {
      for (let i = 0; i < switchStmt.namedChildCount; i++) {
        const c = switchStmt.namedChild(i);
        if (c.type === "switch_entry") {
          let isDefault = false;
          let patText = "";
          const entryStmts = [];
          for (let j = 0; j < c.namedChildCount; j++) {
            const child = c.namedChild(j);
            if (child.type === "default_keyword") {
              isDefault = true;
            } else if (child.type === "switch_pattern") {
              patText = child.text;
            } else {
              entryStmts.push(...unwrapStatements(child));
            }
          }
          cases.push({
            label: isDefault ? "default:" : `case ${patText}:`,
            isDefault,
            stmts: entryStmts,
            location: nodeToLocation(c),
          });
        }
      }
      return { condText, cases, implicitFallthrough: false };
    }

    const bodyNode = switchStmt.childForFieldName("body") || switchStmt.namedChild(switchStmt.namedChildCount - 1);
    const bodyItems = bodyNode ? getNamedChildren(bodyNode) : [];

    // 4. Python match_statement (`case_clause`)
    if (type === "match_statement") {
      for (const c of bodyItems) {
        if (c.type === "case_clause") {
          const patNode = c.namedChild(0);
          const conseq = c.childForFieldName("consequence") || c.namedChild(c.namedChildCount - 1);
          const patText = patNode ? patNode.text.trim() : "_";
          const isDefault = patText === "_";
          cases.push({
            label: isDefault ? "case _:" : `case ${patText}:`,
            isDefault,
            stmts: conseq ? unwrapStatements(conseq) : [],
            location: nodeToLocation(c),
          });
        }
      }
      return { condText, cases, implicitFallthrough: false };
    }

    // 5. Rust match_expression (`match_arm`)
    if (type === "match_expression") {
      for (const arm of bodyItems) {
        if (arm.type === "match_arm") {
          const patNode = arm.childForFieldName("pattern") || arm.namedChild(0);
          const valArmNode = arm.childForFieldName("value") || arm.namedChild(arm.namedChildCount - 1);
          const patText = patNode ? patNode.text.trim() : "_";
          const isDefault = patText === "_";
          cases.push({
            label: isDefault ? "_ =>" : `${patText} =>`,
            isDefault,
            stmts: valArmNode ? unwrapStatements(valArmNode) : [],
            location: nodeToLocation(arm),
          });
        }
      }
      return { condText, cases, implicitFallthrough: false };
    }

    // 6. JS/TS, Java, C#, C/C++, PHP switch statements
    let hasRuleStyle = false;
    for (const c of bodyItems) {
      if (c.type === "switch_default" || c.type === "default_statement") {
        cases.push({
          label: "default:",
          isDefault: true,
          stmts: getNamedChildren(c).filter(isExecutableStatementNode).map(unwrapStatement),
          location: nodeToLocation(c),
        });
      } else if (c.type === "switch_case") {
        const val = c.childForFieldName("value");
        const stmts = [];
        for (let j = 0; j < c.namedChildCount; j++) {
          const child = c.namedChild(j);
          if (!isSameAstNode(child, val) && child.type !== "switch_case_pattern") {
            stmts.push(...unwrapStatements(child));
          }
        }
        cases.push({
          label: val ? `case ${val.text}:` : c.text.slice(0, 20),
          isDefault: false,
          stmts,
          location: nodeToLocation(c),
        });
      } else if (c.type === "case_statement") {
        // C, C++, PHP `case_statement`: C/C++ default is `case_statement` with no `value` field
        const val = c.childForFieldName("value");
        const isDefault = !val && grammarId !== "php";
        const stmts = [];
        for (let j = 0; j < c.namedChildCount; j++) {
          const child = c.namedChild(j);
          if (!isSameAstNode(child, val)) {
            stmts.push(...unwrapStatements(child));
          }
        }
        cases.push({
          label: isDefault ? "default:" : (val ? `case ${val.text}:` : c.text.slice(0, 20)),
          isDefault,
          stmts,
          location: nodeToLocation(c),
        });
      } else if (c.type === "switch_block_statement_group" || c.type === "switch_section") {
        // Java `switch_block_statement_group` & C# `switch_section`
        let isDefault = false;
        const labels = [];
        const stmts = [];
        for (let j = 0; j < c.namedChildCount; j++) {
          const child = c.namedChild(j);
          if (child.type === "switch_label" || child.type === "case_switch_label" || child.type === "default_switch_label") {
            if (child.type === "default_switch_label" || child.text.trim() === "default") {
              isDefault = true;
            } else {
              labels.push(child.text.trim());
            }
          } else {
            stmts.push(...unwrapStatements(child));
          }
        }
        cases.push({
          label: isDefault ? "default:" : (labels[0] || c.text.slice(0, 20)),
          isDefault,
          stmts,
          location: nodeToLocation(c),
        });
      } else if (c.type === "switch_rule") {
        // Java `switch (x) { case 1 -> ...; default -> ...; }` (no implicit fallthrough)
        hasRuleStyle = true;
        const labelNode = c.namedChild(0);
        const isDefault = labelNode ? labelNode.text.trim() === "default" : false;
        const stmts = [];
        for (let j = 1; j < c.namedChildCount; j++) {
          stmts.push(...unwrapStatements(c.namedChild(j)));
        }
        cases.push({
          label: labelNode ? `${labelNode.text.trim()} ->` : "rule ->",
          isDefault,
          stmts,
          location: nodeToLocation(c),
        });
      }
    }

    return { condText, cases, implicitFallthrough: !hasRuleStyle };
  }

  /**
   * Builds CFG subgraph for switch / match / when constructs.
   */
  function processSwitchConstruct(switchStmt, incomingNodeId, loopContext, catchTargetId) {
    branchCount++;
    const stmtLoc = nodeToLocation(switchStmt);
    const { condText, cases, implicitFallthrough } = extractSwitchSpec(switchStmt);

    const switchId = nextId("switch_header");
    const switchExitId = nextId("switch_exit");
    addNode(switchId, "condition", `${switchStmt.type.startsWith("when") ? "when" : (switchStmt.type.startsWith("match") ? "match" : "switch")} (${condText})`, stmtLoc);
    addNode(switchExitId, "merge", "Switch exit");
    addEdge(incomingNodeId, switchId, "sequential");

    const hasDefault = cases.some((c) => c.isDefault);
    let prevFallthroughExit = null;
    const pendingEmptyFallthroughs = [];
    let hasExitToSwitch = false;

    const switchBodyLoopCtx = {
      loopHeaderId: loopContext ? loopContext.loopHeaderId : null,
      continueTargetId: loopContext ? (loopContext.continueTargetId || loopContext.loopHeaderId) : null,
      loopExitId: switchExitId,
      breakTargetId: switchExitId,
    };

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i];
      const caseId = nextId("case_block");
      addNode(caseId, "basic_block", c.label, c.location);
      addEdge(switchId, caseId, c.isDefault ? "conditional_false" : "conditional_true");

      if (prevFallthroughExit !== null) {
        addEdge(prevFallthroughExit, caseId, "sequential");
        prevFallthroughExit = null;
      }
      while (pendingEmptyFallthroughs.length > 0) {
        addEdge(pendingEmptyFallthroughs.shift(), caseId, "sequential");
      }

      if (implicitFallthrough && c.stmts.length === 0 && i < cases.length - 1) {
        // Empty fallthrough case label flows directly into the next case block
        pendingEmptyFallthroughs.push(caseId);
        continue;
      }

      const edgesBeforeCase = edges.length;
      const caseExit = processStatements(c.stmts, caseId, switchBodyLoopCtx, catchTargetId);
      if (edges.slice(edgesBeforeCase).some((e) => e.target === switchExitId)) {
        hasExitToSwitch = true;
      }

      if (caseExit !== null) {
        if (implicitFallthrough && i < cases.length - 1) {
          prevFallthroughExit = caseExit;
        } else {
          addEdge(caseExit, switchExitId, "sequential");
          hasExitToSwitch = true;
        }
      }
    }

    if (prevFallthroughExit !== null) {
      addEdge(prevFallthroughExit, switchExitId, "sequential");
      hasExitToSwitch = true;
    }
    while (pendingEmptyFallthroughs.length > 0) {
      addEdge(pendingEmptyFallthroughs.shift(), switchExitId, "sequential");
      hasExitToSwitch = true;
    }

    if (!hasDefault) {
      addEdge(switchId, switchExitId, "conditional_false");
      hasExitToSwitch = true;
    }

    return hasExitToSwitch ? switchExitId : null;
  }

  /**
   * Builds CFG subgraph for pre-test loops (for/while/foreach/range/Rust loop)
   * and post-test loops (do-while / Kotlin do_while / Swift repeat-while).
   */
  function processLoopConstruct(loopStmt, incomingNodeId, loopContext, catchTargetId) {
    loopCount++;
    const type = loopStmt.type;
    const stmtLoc = nodeToLocation(loopStmt);
    const isPostTest = POST_TEST_LOOP_TYPES.has(type);

    let bodyBlock = loopStmt.childForFieldName("body");
    let condNode = loopStmt.childForFieldName("condition");
    let pythonElseClause = loopStmt.childForFieldName("alternative");

    if (!bodyBlock) {
      // Locate block/statements/control_structure_body for Kotlin, Swift, Go, C#
      for (let i = loopStmt.namedChildCount - 1; i >= 0; i--) {
        const c = loopStmt.namedChild(i);
        if (c.type === "else_clause") {
          pythonElseClause = c;
          continue;
        }
        if (BLOCK_CONTAINER_TYPES.has(c.type) || c.type === "block") {
          bodyBlock = c;
          break;
        }
      }
      if (!bodyBlock && loopStmt.namedChildCount > 0) {
        bodyBlock = isPostTest ? loopStmt.namedChild(0) : loopStmt.namedChild(loopStmt.namedChildCount - 1);
      }
    }

    if (!condNode) {
      if (type === "loop_expression") {
        condNode = null;
      } else if (isPostTest) {
        for (let i = loopStmt.namedChildCount - 1; i >= 0; i--) {
          const c = loopStmt.namedChild(i);
          if (!isSameAstNode(c, bodyBlock)) {
            condNode = c;
            break;
          }
        }
      } else {
        // Construct condition summary excluding body & python else
        const headerParts = [];
        for (let i = 0; i < loopStmt.namedChildCount; i++) {
          const c = loopStmt.namedChild(i);
          if (isSameAstNode(c, bodyBlock) || c.type === "else_clause") continue;
          headerParts.push(c.text);
        }
        condNode = headerParts.length > 0 ? { text: headerParts.join(" ").slice(0, 50) } : null;
      }
    }

    const condText = type === "loop_expression" ? "loop" : (condNode ? condNode.text : "loop_cond");
    const headerId = nextId("loop_header");
    const loopExitId = nextId("loop_exit");

    addNode(headerId, "loop_header", `Loop: ${type} (${condText})`, stmtLoc, { condition: condText, isPostTest });
    addNode(loopExitId, "loop_exit", "Loop exit");

    const loopStmts = bodyBlock ? unwrapStatements(bodyBlock) : [];
    const innerLoopContext = {
      loopHeaderId: headerId,
      continueTargetId: headerId,
      loopExitId,
      breakTargetId: loopExitId,
    };

    if (isPostTest) {
      // Execute body at least once before evaluating condition
      const edgesBeforeBody = edges.length;
      const bodyExit = processStatements(loopStmts, incomingNodeId, innerLoopContext, catchTargetId);
      const firstBodyEdge = edges.slice(edgesBeforeBody).find((e) => e.source === incomingNodeId);
      const bodyStartId = firstBodyEdge ? firstBodyEdge.target : headerId;

      if (bodyExit !== null) {
        addEdge(bodyExit, headerId, "sequential");
      }
      if (bodyStartId !== headerId) {
        addEdge(headerId, bodyStartId, "loop_back");
      }
      addEdge(headerId, loopExitId, "loop_exit");
      return loopExitId;
    }

    // Pre-test loop
    addEdge(incomingNodeId, headerId, "sequential");

    const edgesBeforeBody = edges.length;
    const bodyExit = processStatements(loopStmts, headerId, innerLoopContext, catchTargetId);

    const headerToBodyEdge = edges.slice(edgesBeforeBody).find((e) => e.source === headerId && e.type === "sequential");
    if (headerToBodyEdge) {
      headerToBodyEdge.type = "conditional_true";
    }

    if (bodyExit !== null) {
      addEdge(bodyExit, headerId, "loop_back");
    }

    // Handle Python while..else / for..else on normal loop exit
    if (pythonElseClause) {
      const elseInner = pythonElseClause.namedChild(0) || pythonElseClause;
      const elseStmts = unwrapStatements(elseInner);
      const edgeStartElse = edges.length;
      const elseExit = processStatements(elseStmts, headerId, loopContext, catchTargetId);
      const headerToElse = edges.slice(edgeStartElse).find((e) => e.source === headerId && e.type === "sequential");
      if (headerToElse) {
        headerToElse.type = "loop_exit";
      }
      if (elseExit !== null) {
        addEdge(elseExit, loopExitId, "sequential");
      }
      return loopExitId;
    }

    if (type === "loop_expression") {
      // Unconditional Rust `loop`: exits only via `break` jumps targeting `loopExitId`
      const hasBreakOut = edges.slice(edgesBeforeBody).some((e) => e.target === loopExitId);
      return hasBreakOut ? loopExitId : null;
    }

    addEdge(headerId, loopExitId, "loop_exit");
    return loopExitId;
  }

  /**
   * Builds CFG subgraph for `try_statement`, Kotlin `try_expression`, and Swift `do_statement` + `catch_block`,
   * supporting multiple catch/except handlers, Python `else`, and `finally` interception of terminating paths.
   */
  function processTryConstruct(tryStmt, incomingNodeId, loopContext, catchTargetId) {
    const stmtLoc = nodeToLocation(tryStmt);
    const tryHeaderId = nextId("try_header");
    addNode(tryHeaderId, "try", tryStmt.type === "do_statement" ? "do/try" : "try", stmtLoc);
    addEdge(incomingNodeId, tryHeaderId, "sequential");

    let tryBody = tryStmt.childForFieldName("body");
    const catchClauses = [];
    let elseClause = null;
    let finallyClause = tryStmt.childForFieldName("finalizer");

    for (let i = 0; i < tryStmt.namedChildCount; i++) {
      const child = tryStmt.namedChild(i);
      const cType = child.type;
      if (
        cType === "catch_clause" ||
        cType === "except_clause" ||
        cType === "except_group_clause" ||
        cType === "catch_block"
      ) {
        catchClauses.push(child);
      } else if (cType === "finally_clause" || cType === "finally_block") {
        finallyClause = child;
      } else if (cType === "else_clause") {
        elseClause = child;
      } else if (!tryBody && (BLOCK_CONTAINER_TYPES.has(cType) || cType === "statements")) {
        tryBody = child;
      }
    }

    // Create catch/except handler nodes BEFORE traversing try body so throw statements connect immediately
    const catchNodeIds = catchClauses.map((clause) => {
      const cId = nextId("catch");
      addNode(cId, "catch", clause.text.slice(0, 25).replace(/\n/g, " "), nodeToLocation(clause));
      return cId;
    });

    const primaryCatchId = catchNodeIds[0] || catchTargetId;
    const edgesStartAll = edges.length;

    // 1. Traverse try body
    const tryStmts = tryBody ? unwrapStatements(tryBody) : [];
    const edgesStartTry = edges.length;
    const tryExit = processStatements(tryStmts, tryHeaderId, loopContext, primaryCatchId);

    // Ensure every catch/except handler has at least one incoming exception edge when try body can run
    // (covers implicit throws in calls & multi-catch handlers, without dropping explicit throw -> catch edges)
    if (tryStmts.length > 0) {
      const tryEdges = edges.slice(edgesStartTry);
      for (let k = 0; k < catchNodeIds.length; k++) {
        const cId = catchNodeIds[k];
        const alreadyTargeted = tryEdges.some((e) => e.target === cId && e.type === "exception");
        if (!alreadyTargeted) {
          addEdge(tryHeaderId, cId, "exception");
        }
      }
    }

    // 2. Python optional `else:` runs only on normal completion of `try`
    let tryNormalExit = tryExit;
    if (elseClause && tryNormalExit !== null) {
      const elseBody = elseClause.childForFieldName("body") || elseClause.namedChild(0) || elseClause;
      const elseStmts = unwrapStatements(elseBody);
      tryNormalExit = processStatements(elseStmts, tryNormalExit, loopContext, catchTargetId);
    }

    // 3. Traverse every catch / except handler in source order
    const catchExits = [];
    for (let k = 0; k < catchClauses.length; k++) {
      const clause = catchClauses[k];
      const cId = catchNodeIds[k];
      let catchBody = clause.childForFieldName("body");
      if (!catchBody) {
        for (let j = clause.namedChildCount - 1; j >= 0; j--) {
          const ch = clause.namedChild(j);
          if (BLOCK_CONTAINER_TYPES.has(ch.type)) {
            catchBody = ch;
            break;
          }
        }
      }
      const catchStmts = catchBody ? unwrapStatements(catchBody) : [];
      const cExit = processStatements(catchStmts, cId, loopContext, catchTargetId);
      if (cExit !== null) {
        catchExits.push(cExit);
      }
    }

    const survivingExits = [];
    if (tryNormalExit !== null) survivingExits.push(tryNormalExit);
    survivingExits.push(...catchExits);

    if (!finallyClause) {
      if (survivingExits.length === 0) {
        return null;
      }
      const tryMergeId = nextId("try_merge");
      addNode(tryMergeId, "merge", "Try merge");
      for (const exitId of survivingExits) {
        addEdge(exitId, tryMergeId, "sequential");
      }
      return tryMergeId;
    }

    // 4. With `finally`, intercept abnormal return/unhandled-throw edges created inside try/catch
    //    so `finally` is guaranteed to execute even when all branches return/throw.
    const finallyEntryId = nextId("try_merge");
    addNode(finallyEntryId, "merge", survivingExits.length > 0 ? "Try/Finally merge" : "Finally entry");

    for (const ex of survivingExits) {
      addEdge(ex, finallyEntryId, "sequential");
    }

    let hadAbnormalExit = false;
    let abnormalEdgeType = "jump";
    let abnormalTargetId = "exit";
    for (let eIdx = edgesStartAll; eIdx < edges.length; eIdx++) {
      const e = edges[eIdx];
      if ((e.target === "exit" || (catchTargetId && e.target === catchTargetId)) && (e.type === "jump" || e.type === "exception")) {
        abnormalEdgeType = e.type;
        abnormalTargetId = e.target;
        e.target = finallyEntryId;
        hadAbnormalExit = true;
      }
    }

    const finallyBody =
      finallyClause.childForFieldName("body") ||
      getNamedChildren(finallyClause).find(isExecutableStatementNode) ||
      finallyClause.namedChild(0);
    const finallyStmts = finallyBody ? unwrapStatements(finallyBody) : [];
    const finallyExit = processStatements(finallyStmts, finallyEntryId, loopContext, catchTargetId);

    if (finallyExit === null) {
      return null;
    }

    if (survivingExits.length === 0 && hadAbnormalExit) {
      addEdge(finallyExit, abnormalTargetId, abnormalEdgeType);
      return null;
    }

    return finallyExit;
  }

  /**
   * Recursively traverses statement AST nodes and links CFG basic blocks.
   *
   * @param {Array<import("web-tree-sitter").SyntaxNode>} stmtNodes - Sequence of statements
   * @param {string} incomingNodeId - Current tail node ID to connect from
   * @param {object} loopContext - { loopHeaderId, loopExitId, continueTargetId, breakTargetId }
   * @param {string} catchTargetId - Node ID for throw/raise destination
   * @returns {string | null} Exit node ID of the block, or null if execution terminated (e.g. return)
   */
  function processStatements(stmtNodes, incomingNodeId, loopContext = null, catchTargetId = null) {
    let currentIn = incomingNodeId;

    for (let idx = 0; idx < stmtNodes.length; idx++) {
      const stmt = unwrapStatement(stmtNodes[idx]);
      if (!isExecutableStatementNode(stmt)) continue;

      if (currentIn === null) {
        const unreachableId = nextId("unreachable");
        addNode(unreachableId, "unreachable", `Unreachable: ${stmt.text.slice(0, 30).replace(/\n/g, " ")}`, nodeToLocation(stmt));
        diagnostics.push({
          severity: "info",
          code: "UNREACHABLE_CODE",
          message: `Unreachable statement at line ${stmt.startPosition.row + 1} following early exit.`,
          line: stmt.startPosition.row + 1,
        });
        continue;
      }

      const stmtType = stmt.type;
      const stmtLoc = nodeToLocation(stmt);

      // 1. IF / ELSE-IF / ELSE CONDITIONAL BRANCHES (all 12 languages)
      if (
        stmtType === "if_statement" ||
        stmtType === "if_expression" ||
        stmtType === "elif_clause" ||
        stmtType === "else_if_clause"
      ) {
        currentIn = processConditionalBranch(stmt, currentIn, loopContext, catchTargetId);
        continue;
      }

      // 2. SWITCH / MATCH / WHEN STATEMENTS (all supported languages)
      if (SWITCH_STATEMENT_TYPES.has(stmtType)) {
        currentIn = processSwitchConstruct(stmt, currentIn, loopContext, catchTargetId);
        continue;
      }

      // 3. TRY / CATCH / EXCEPT / FINALLY (note Swift `do_statement` is try/catch, NOT a loop!)
      if (
        stmtType === "try_statement" ||
        stmtType === "try_expression" ||
        (stmtType === "do_statement" && grammarId === "swift")
      ) {
        currentIn = processTryConstruct(stmt, currentIn, loopContext, catchTargetId);
        continue;
      }

      // 4. PRE-TEST & POST-TEST LOOPS (all supported languages)
      if (LOOP_STATEMENT_TYPES.has(stmtType) || POST_TEST_LOOP_TYPES.has(stmtType)) {
        currentIn = processLoopConstruct(stmt, currentIn, loopContext, catchTargetId);
        continue;
      }

      // 5. JUMP STATEMENTS (break, continue, return, throw/raise across all 12 languages)
      const jumpKind = classifyJumpStatement(stmt);
      if (jumpKind === "break") {
        const breakId = nextId("break");
        addNode(breakId, "jump", "break", stmtLoc);
        addEdge(currentIn, breakId, "sequential");

        const targetExitId = loopContext ? (loopContext.breakTargetId || loopContext.loopExitId) : null;
        if (targetExitId) {
          addEdge(breakId, targetExitId, "jump");
        }
        currentIn = null;
        continue;
      }

      if (jumpKind === "continue") {
        const contId = nextId("continue");
        addNode(contId, "jump", "continue", stmtLoc);
        addEdge(currentIn, contId, "sequential");

        const targetHeaderId = loopContext ? (loopContext.continueTargetId || loopContext.loopHeaderId) : null;
        if (targetHeaderId) {
          addEdge(contId, targetHeaderId, "loop_back");
        }
        currentIn = null;
        continue;
      }

      if (jumpKind === "return") {
        const retId = nextId("return");
        addNode(retId, "return", stmt.text.slice(0, 40).replace(/\n/g, " "), stmtLoc);
        addEdge(currentIn, retId, "sequential");
        addEdge(retId, "exit", "jump");
        currentIn = null;
        continue;
      }

      if (jumpKind === "throw") {
        const throwId = nextId("throw");
        addNode(throwId, "throw", stmt.text.slice(0, 40).replace(/\n/g, " "), stmtLoc);
        addEdge(currentIn, throwId, "sequential");
        addEdge(throwId, catchTargetId || "exit", "exception");
        currentIn = null;
        continue;
      }

      // 6. DEFAULT: LINEAR BASIC BLOCK STATEMENT
      const blockId = nextId("stmt");
      addNode(blockId, "basic_block", stmt.text.slice(0, 50).replace(/\n/g, " "), stmtLoc);
      addEdge(currentIn, blockId, "sequential");
      currentIn = blockId;
    }

    return currentIn;
  }

  const finalExit = processStatements(topStmts, "entry");
  if (finalExit !== null) {
    addEdge(finalExit, "exit", "sequential");
  }

  const unreachableBlocksCount = nodes.filter((n) => n.type === "unreachable").length;

  return {
    functionSymbolId,
    functionName,
    fileId,
    relativePath,
    status: "completed",
    metrics: {
      totalNodes: nodes.length,
      totalEdges: edges.length,
      branchCount,
      loopCount,
      unreachableBlocksCount,
    },
    entryNodeId: "entry",
    exitNodeId: "exit",
    nodes,
    edges,
    diagnostics,
  };
}

/**
 * Extracts and builds CFGs for all functions in the repository.
 *
 * @param {object} params
 * @param {Array<object>} params.files - Inventory files array
 * @param {Array<object>} params.symbolInventory - Complete symbol inventory items
 * @returns {object} Repository CFG Collection Structure
 */
function buildRepositoryControlFlowGraphs({ files = [], symbolInventory = [] }) {
  const functionGraphs = [];
  const diagnostics = [];

  let totalFunctionsCount = 0;
  let successfullyGeneratedCount = 0;
  let emptyFunctionsCount = 0;
  let totalBranches = 0;
  let totalLoops = 0;

  for (const fileEntry of files) {
    const rawEnvelope = fileEntry.envelope || {};
    const extractedCfgs = rawEnvelope.controlFlowGraphs || [];

    for (const cfg of extractedCfgs) {
      totalFunctionsCount++;
      successfullyGeneratedCount++;
      totalBranches += cfg.metrics.branchCount || 0;
      totalLoops += cfg.metrics.loopCount || 0;
      if (cfg.metrics.totalNodes <= 2) {
        emptyFunctionsCount++;
      }
      functionGraphs.push(cfg);
    }
  }

  return {
    schemaVersion: CFG_SCHEMA_VERSION,
    stats: {
      totalFunctionsAnalyzed: totalFunctionsCount,
      successfullyGeneratedCount,
      emptyFunctionsCount,
      totalBranches,
      totalLoops,
    },
    functions: functionGraphs,
    diagnostics,
  };
}

module.exports = {
  CFG_SCHEMA_VERSION,
  unwrapStatement,
  unwrapStatements,
  classifyJumpStatement,
  buildFunctionCfg,
  buildRepositoryControlFlowGraphs,
};
