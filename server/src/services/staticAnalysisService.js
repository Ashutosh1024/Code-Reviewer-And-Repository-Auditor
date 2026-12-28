/**
 * @file staticAnalysisService.js
 * Repository Intelligence Engine - Step 12: Static Analysis Foundation
 *
 * Provides unified static analysis across analyzed source files:
 * 1. Rule-Based Bug & Code Quality Detection: self-assignments, identical branches, empty catch blocks, complexity, length, and parameter limits.
 * 2. CFG & DFG Integration: incorporates unreachable code, dead assignments, unused variables, and uninitialized reads.
 * 3. Taint Analysis Integration: aggregates and synchronizes intra-procedural, top-level, and inter-procedural security findings into a unified model.
 * 4. Unified Finding Model: standardized structure with ruleId, category, severity, confidence, coordinates, evidence, and remediation.
 * 5. Repository-Level Aggregation: groupable and filterable by category, severity, file, and language.
 */

const STATIC_ANALYSIS_SCHEMA_VERSION = "1.0.0";

/**
 * Default Configurable Thresholds
 */
const DEFAULT_THRESHOLDS = {
  maxFunctionLines: 60,
  maxParameters: 5,
  maxCyclomaticComplexity: 10,
};

/**
 * Static Analysis Rule Registry
 */
const RULE_REGISTRY = {
  // --- BUG RULES ---
  "BUG-UNREACHABLE-CODE": {
    id: "BUG-UNREACHABLE-CODE",
    category: "bug",
    severity: "warning",
    title: "Unreachable Code Detected",
    description: "Code appears after an unconditional jump (return, throw, break) and can never be reached.",
    remediation: "Remove the unreachable code or adjust earlier control flow statements.",
  },
  "BUG-SELF-ASSIGNMENT": {
    id: "BUG-SELF-ASSIGNMENT",
    category: "bug",
    severity: "warning",
    title: "Suspicious Self-Assignment",
    description: "Variable is assigned to itself without altering value.",
    remediation: "Remove the redundant self-assignment or check if another variable was intended.",
  },
  "BUG-IDENTICAL-BRANCHES": {
    id: "BUG-IDENTICAL-BRANCHES",
    category: "bug",
    severity: "warning",
    title: "Identical Conditional Branches",
    description: "Both consequent and alternative branches execute identical logic.",
    remediation: "Verify logic in each branch or eliminate redundant conditional branching.",
  },
  "BUG-UNUSED-VARIABLE": {
    id: "BUG-UNUSED-VARIABLE",
    category: "bug",
    severity: "warning",
    title: "Unused Local Variable",
    description: "Local variable is declared but never read or referenced in the function scope.",
    remediation: "Remove the unused variable declaration or reference it in the implementation.",
  },
  "BUG-USED-BEFORE-DEFINITION": {
    id: "BUG-USED-BEFORE-DEFINITION",
    category: "bug",
    severity: "warning",
    title: "Variable Used Before Definition",
    description: "Variable is read in an expression prior to its declaration or definition in source order.",
    remediation: "Declare and initialize variable before reading its value.",
  },
  "BUG-DEAD-ASSIGNMENT": {
    id: "BUG-DEAD-ASSIGNMENT",
    category: "bug",
    severity: "info",
    title: "Dead / Overwritten Assignment",
    description: "Assigned value is overwritten by a subsequent reassignment before ever being read.",
    remediation: "Remove redundant intermediate assignment.",
  },

  // --- QUALITY RULES ---
  "QUAL-HIGH-COMPLEXITY": {
    id: "QUAL-HIGH-COMPLEXITY",
    category: "quality",
    severity: "medium",
    title: "High Cyclomatic Complexity",
    description: "Function has an excessively high number of independent decision paths.",
    remediation: "Refactor function by extracting smaller helper functions or simplifying nested conditions.",
  },
  "QUAL-EXCESSIVE-LENGTH": {
    id: "QUAL-EXCESSIVE-LENGTH",
    category: "quality",
    severity: "low",
    title: "Excessively Long Function",
    description: "Function exceeds recommended line count threshold.",
    remediation: "Decompose long function into focused single-responsibility procedures.",
  },
  "QUAL-EXCESSIVE-PARAMETERS": {
    id: "QUAL-EXCESSIVE-PARAMETERS",
    category: "quality",
    severity: "low",
    title: "Excessive Parameter Count",
    description: "Function accepts too many arguments, harming readability and maintainability.",
    remediation: "Bundle related parameters into a configuration object or data class.",
  },
  "QUAL-EMPTY-BLOCK": {
    id: "QUAL-EMPTY-BLOCK",
    category: "quality",
    severity: "info",
    title: "Empty Code Block",
    description: "Block statement contains no executable code or comments.",
    remediation: "Add implementation or an explanatory comment why the block is intentionally empty.",
  },

  // --- SECURITY RULES (Mapped from Taint Engine) ---
  "SEC-SQL-INJECTION": {
    id: "SEC-SQL-INJECTION",
    category: "security",
    severity: "high",
    title: "SQL Injection Vulnerability",
    description: "Untrusted external input reaches a database query sink without parameterization.",
    remediation: "Use parameterized queries or prepared statements instead of string concatenation.",
  },
  "SEC-COMMAND-INJECTION": {
    id: "SEC-COMMAND-INJECTION",
    category: "security",
    severity: "critical",
    title: "OS Command Injection Vulnerability",
    description: "Untrusted external input reaches an operating system command execution sink.",
    remediation: "Avoid passing user input to system shell commands or use strict argument arrays with allowlisting.",
  },
  "SEC-PATH-TRAVERSAL": {
    id: "SEC-PATH-TRAVERSAL",
    category: "security",
    severity: "high",
    title: "Path Traversal / Arbitrary File Access",
    description: "Untrusted external input reaches a file system access sink without path validation.",
    remediation: "Sanitize filenames using path.basename() and validate resolved paths against a strict root folder.",
  },
  "SEC-CODE-INJECTION": {
    id: "SEC-CODE-INJECTION",
    category: "security",
    severity: "critical",
    title: "Dynamic Code Evaluation Vulnerability",
    description: "Untrusted external input reaches an eval or dynamic code execution sink.",
    remediation: "Avoid eval() or dynamic code execution functions with untrusted input.",
  },
  "SEC-XSS": {
    id: "SEC-XSS",
    category: "security",
    severity: "medium",
    title: "Cross-Site Scripting (XSS) Vulnerability",
    description: "Untrusted external input is sent directly to response or DOM output sink without HTML escaping.",
    remediation: "Sanitize user input before outputting to HTML/DOM using a robust escaping utility.",
  },
};

const NESTED_FUNCTION_TYPES = new Set([
  "function_declaration",
  "function_definition",
  "arrow_function",
  "function_expression",
  "method_declaration",
  "method_definition",
  "constructor_declaration",
  "lambda_expression",
  "lambda",
  "closure_expression",
  "anonymous_function",
  "anonymous_function_creation_expression",
  "func_literal",
  "function_item",
  "lambda_literal",
]);

const COMMENT_NODE_TYPES = new Set([
  "comment",
  "line_comment",
  "block_comment",
  "multiline_comment",
]);

const INLINE_CONDITIONAL_EXPR_TYPES = new Set([
  "ternary_expression",
  "conditional_expression",
]);

const BRANCH_DECISION_TYPES = new Set([
  "if_statement",
  "if",
  "if_expression",
  "elif_clause",
  "else_if_clause",
  "case_clause",
  "switch_case",
  "switch_expression_arm",
  "match_arm",
  "when_entry",
  "catch_clause",
  "except_clause",
  "catch_block",
  "ternary_expression",
  "conditional_expression",
]);

const LOOP_DECISION_TYPES = new Set([
  "while_statement",
  "while_expression",
  "while",
  "for_statement",
  "for",
  "for_in_statement",
  "enhanced_for_statement",
  "foreach_statement",
  "for_range_loop",
  "do_statement",
  "do_while_statement",
  "repeat_while_statement",
  "loop_expression",
]);

function sameNode(a, b) {
  return Boolean(a && b && a.startIndex === b.startIndex && a.endIndex === b.endIndex && a.type === b.type);
}

function normalizeGrammarId(grammarId) {
  if (!grammarId) return "generic";
  const g = String(grammarId).toLowerCase();
  if (g === "tsx" || g === "jsx" || g === "mjs" || g === "cjs") return "javascript";
  if (g === "csharp" || g === "cs") return "c_sharp";
  if (g === "c++" || g === "cc" || g === "cxx" || g === "hpp") return "cpp";
  return g;
}

function shortSymbolHash(str) {
  if (!str) return "";
  let hash = 5381;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) + hash + str.charCodeAt(i)) >>> 0;
  }
  return hash.toString(16);
}

/**
 * Creates a unique finding ID. Preserves the base prefix for file identity remapping
 * while appending a symbol hash suffix when functionSymbolId is supplied.
 */
function createFindingId(fileId, ruleId, line, col = 0, functionSymbolId = null) {
  const safeFile = (fileId || "file").replace(/[^\w.-]/g, "_");
  const base = `finding_${safeFile}_${ruleId}_L${line}_C${col}`;
  return functionSymbolId ? `${base}_${shortSymbolHash(functionSymbolId)}` : base;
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

function buildFinding(rule, context, overrides) {
  const base = {
    id: overrides.id,
    ruleId: overrides.ruleId || rule.id,
    category: overrides.category || rule.category,
    severity: overrides.severity || rule.severity,
    confidence: overrides.confidence || "confirmed",
    fileId: context.fileId,
    relativePath: context.relativePath,
    functionSymbolId: context.functionSymbolId,
    functionName: context.functionName,
    language: context.language || null,
    grammarId: context.grammarId || null,
    title: overrides.title || rule.title,
    description: overrides.description || rule.description,
    evidence: overrides.evidence,
    location: overrides.location,
    remediation: overrides.remediation || rule.remediation,
    metadata: overrides.metadata || {},
  };
  if (overrides.cwe) base.cwe = overrides.cwe;
  if (overrides.owasp) base.owasp = overrides.owasp;
  if (overrides.scope) base.scope = overrides.scope;
  if (overrides.framework) base.framework = overrides.framework;
  if (overrides.fingerprint) base.fingerprint = overrides.fingerprint;
  if (overrides.apiOrigin) base.apiOrigin = overrides.apiOrigin;
  if (overrides.packageRef) base.packageRef = overrides.packageRef;
  if (overrides.ecosystemConfidence) base.ecosystemConfidence = overrides.ecosystemConfidence;
  if (overrides.frameworkProvenance) base.frameworkProvenance = overrides.frameworkProvenance;
  return base;
}

function isPlainAssignmentOperator(assignNode, leftNode, rightNode) {
  if (!assignNode || !leftNode || !rightNode) return false;
  const opField = assignNode.childForFieldName("operator");
  if (opField) {
    return opField.text.trim() === "=";
  }
  if (rightNode.startIndex >= leftNode.endIndex && leftNode.endIndex >= assignNode.startIndex) {
    const slice = assignNode.text.slice(
      leftNode.endIndex - assignNode.startIndex,
      rightNode.startIndex - assignNode.startIndex
    );
    const cleaned = slice.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "").trim();
    return cleaned === "=";
  }
  return false;
}

function normalizeBranchText(bodyNode) {
  if (!bodyNode) return "";
  return bodyNode.text
    .trim()
    .replace(/^\{\s*|\s*\}$/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function unwrapKotlinElseBody(ctrlBody) {
  if (!ctrlBody) return null;
  if (ctrlBody.type === "control_structure_body" && ctrlBody.namedChildCount === 1) {
    const only = ctrlBody.namedChild(0);
    if (only.type === "if_expression") return only;
  }
  return ctrlBody;
}

/**
 * Collects ordered conditional branch arms across `if / else if / elif / else` chains
 * across all 12 supported languages, marking continuation nodes in `visitedIfStarts`.
 */
function collectIfChainArms(ifNode, visitedIfStarts) {
  const arms = [];
  let current = ifNode;

  while (current) {
    visitedIfStarts.add(current.startIndex);

    const cond = current.childForFieldName("condition");
    let cons = current.childForFieldName("consequence") || current.childForFieldName("body");

    if (!cons) {
      // Kotlin `if_expression` and Swift `if_statement` positional children
      for (let i = 0; i < current.namedChildCount; i++) {
        const ch = current.namedChild(i);
        if (sameNode(ch, cond)) continue;
        if (ch.type === "control_structure_body" || ch.type === "statements" || ch.type === "block" || ch.type === "statement_block") {
          cons = ch;
          break;
        }
      }
      if (!cons && current.namedChildCount > 1) {
        cons = current.namedChild(1);
      }
    }

    if (cons) arms.push(cons);

    // Handle Python `elif_clause` / `else_clause` and PHP `else_if_clause` / `else_clause` siblings
    let hasInlineClauses = false;
    let nextIf = null;
    for (let i = 0; i < current.namedChildCount; i++) {
      const ch = current.namedChild(i);
      if (ch.type === "elif_clause" || ch.type === "else_if_clause") {
        hasInlineClauses = true;
        const cBody = ch.childForFieldName("consequence") || ch.childForFieldName("body") || ch.namedChild(ch.namedChildCount - 1);
        if (cBody) arms.push(cBody);
      } else if (ch.type === "else_clause") {
        hasInlineClauses = true;
        const eBody = ch.childForFieldName("body") || (ch.namedChildCount > 0 ? ch.namedChild(0) : null);
        if (eBody) {
          if (eBody.type === "if_statement" || eBody.type === "if_expression") {
            nextIf = eBody;
          } else {
            arms.push(eBody);
          }
        }
      }
    }
    if (hasInlineClauses) {
      current = nextIf;
      continue;
    }

    // Handle explicit `alternative` field (JS, TS, Java, C, C++, C#, Go, Rust)
    let alt = current.childForFieldName("alternative");
    if (!alt) {
      // Kotlin (second control_structure_body) or Swift (`else` marker followed by `statements`/`if_statement`)
      let seenCons = false;
      let seenElseMarker = false;
      for (let i = 0; i < current.namedChildCount; i++) {
        const ch = current.namedChild(i);
        if (sameNode(ch, cons)) {
          seenCons = true;
          continue;
        }
        if (seenCons) {
          if (ch.type === "else") {
            seenElseMarker = true;
            continue;
          }
          if (seenElseMarker || ch.type === "control_structure_body" || ch.type === "else_clause" || ch.type === "if_statement" || ch.type === "if_expression") {
            alt = ch;
            break;
          }
        }
      }
    }

    if (!alt) {
      current = null;
      break;
    }

    if (alt.type === "else_clause") {
      const inner = alt.childForFieldName("body") || (alt.namedChildCount > 0 ? alt.namedChild(0) : null);
      if (inner && (inner.type === "if_statement" || inner.type === "if_expression")) {
        current = inner;
        continue;
      }
      if (inner) arms.push(inner);
      current = null;
    } else if (alt.type === "control_structure_body") {
      const unwrapped = unwrapKotlinElseBody(alt);
      if (unwrapped && unwrapped.type === "if_expression") {
        current = unwrapped;
        continue;
      }
      arms.push(alt);
      current = null;
    } else if (alt.type === "if_statement" || alt.type === "if_expression") {
      current = alt;
    } else {
      arms.push(alt);
      current = null;
    }
  }

  return arms;
}

function hasCommentChild(node) {
  if (!node) return false;
  for (let i = 0; i < node.namedChildCount; i++) {
    if (COMMENT_NODE_TYPES.has(node.namedChild(i).type)) return true;
  }
  return false;
}

/**
 * Inspects AST for bug patterns (self-assignment, identical branches) and empty catch handlers,
 * strictly isolated to the current function body without descending into nested callables.
 */
function inspectAstBugPatterns(node, context, findings, state = { visitedIfStarts: new Set(), rootNode: node }) {
  if (!node) return;
  const type = node.type;

  // Boundary guard: never cross into nested functions, methods, closures, or lambdas
  if (node !== state.rootNode && NESTED_FUNCTION_TYPES.has(type)) {
    return;
  }

  // 1. Plain Self-Assignment (`x = x`, Go `a, b = a, b`) excluding compound assignments (`x += x`)
  if (type === "assignment_expression" || type === "assignment" || type === "assignment_statement") {
    const leftNode = node.childForFieldName("left") || node.childForFieldName("target") || node.namedChild(0);
    const rightNode =
      node.childForFieldName("right") ||
      node.childForFieldName("result") ||
      (node.namedChildCount > 1 ? node.namedChild(node.namedChildCount - 1) : null);

    if (leftNode && rightNode && isPlainAssignmentOperator(node, leftNode, rightNode)) {
      const pairs = [];
      if (
        leftNode.type === "expression_list" &&
        rightNode.type === "expression_list" &&
        leftNode.namedChildCount === rightNode.namedChildCount
      ) {
        for (let i = 0; i < leftNode.namedChildCount; i++) {
          pairs.push([leftNode.namedChild(i), rightNode.namedChild(i)]);
        }
      } else {
        pairs.push([leftNode, rightNode]);
      }

      for (const [lExpr, rExpr] of pairs) {
        if (lExpr && rExpr && lExpr.text.trim() === rExpr.text.trim()) {
          const line = lExpr.startPosition.row + 1;
          const rule = RULE_REGISTRY["BUG-SELF-ASSIGNMENT"];
          findings.push(
            buildFinding(rule, context, {
              id: createFindingId(context.fileId, rule.id, line, lExpr.startPosition.column, context.functionSymbolId),
              description: `Variable '${lExpr.text.trim()}' is redundantly assigned to itself.`,
              evidence: node.text,
              location: makeLocation(node),
              metadata: { variable: lExpr.text.trim() },
            })
          );
        }
      }
    }
  }

  // 2. Identical Conditional Branches (`if / else if / elif / else`)
  if ((type === "if_statement" || type === "if" || type === "if_expression") && !state.visitedIfStarts.has(node.startIndex)) {
    const arms = collectIfChainArms(node, state.visitedIfStarts);
    const matchedTargets = new Set();

    for (let i = 0; i < arms.length; i++) {
      const normI = normalizeBranchText(arms[i]);
      if (normI.length === 0) continue;

      for (let j = i + 1; j < arms.length; j++) {
        if (matchedTargets.has(j)) continue;
        const normJ = normalizeBranchText(arms[j]);
        if (normJ.length > 0 && normI === normJ) {
          matchedTargets.add(j);
          const line = node.startPosition.row + 1;
          const rule = RULE_REGISTRY["BUG-IDENTICAL-BRANCHES"];
          findings.push(
            buildFinding(rule, context, {
              id: createFindingId(context.fileId, rule.id, line, node.startPosition.column, context.functionSymbolId),
              description: "Both branches of conditional statement execute identical code blocks.",
              evidence: arms[i].text.trim(),
              location: makeLocation(node),
              metadata: {},
            })
          );
        }
      }
    }
  }

  // 3. Empty Catch / Exception Handler Block (`catch (e) {}`, C++/PHP `compound_statement`, Kotlin/Swift `catch_block`)
  if (type === "catch_clause" || type === "except_clause" || type === "catch_block") {
    let isEmptyCatch = false;

    if (type === "catch_block") {
      // Kotlin and Swift `catch_block` may omit `statements` entirely when empty, or hold `multiline_comment`
      let stmtsChild = null;
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch.type === "statements" || ch.type === "block") {
          stmtsChild = ch;
          break;
        }
      }
      if (!hasCommentChild(node) && !hasCommentChild(stmtsChild)) {
        if (!stmtsChild || stmtsChild.namedChildCount === 0 || stmtsChild.text.replace(/[{}]/g, "").trim().length === 0) {
          isEmptyCatch = true;
        }
      }
    } else {
      const body = node.childForFieldName("body") || node.namedChild(node.namedChildCount - 1);
      if (
        body &&
        (body.type === "statement_block" || body.type === "block" || body.type === "compound_statement")
      ) {
        if (!hasCommentChild(body) && (body.namedChildCount === 0 || body.text.replace(/[{}]/g, "").trim().length === 0)) {
          isEmptyCatch = true;
        }
      }
    }

    if (isEmptyCatch) {
      const line = node.startPosition.row + 1;
      const rule = RULE_REGISTRY["QUAL-EMPTY-BLOCK"];
      findings.push(
        buildFinding(rule, context, {
          id: createFindingId(context.fileId, rule.id, line, node.startPosition.column, context.functionSymbolId),
          title: "Empty Exception Handler Block",
          description: "Exception catch clause contains no error handling or logging logic.",
          evidence: node.text.slice(0, 40),
          location: makeLocation(node),
          metadata: {},
        })
      );
    }
  }

  for (let i = 0; i < node.namedChildCount; i++) {
    inspectAstBugPatterns(node.namedChild(i), context, findings, state);
  }
}

function extractPythonParamName(paramNode) {
  if (!paramNode) return null;
  if (paramNode.type === "identifier") return paramNode.text;
  if (paramNode.type === "typed_parameter" || paramNode.type === "default_parameter" || paramNode.type === "typed_default_parameter") {
    const nameChild = paramNode.childForFieldName("name") || paramNode.namedChild(0);
    return nameChild && nameChild.type === "identifier" ? nameChild.text : null;
  }
  return null;
}

/**
 * Counts function parameters accurately across all 12 supported languages.
 */
function countFunctionParameters(functionNode, grammarId = "generic") {
  if (!functionNode) return null;
  const lang = normalizeGrammarId(grammarId);

  // Swift places `parameter` children directly on `function_declaration` without a container
  const directSwiftParams = [];
  for (let i = 0; i < functionNode.namedChildCount; i++) {
    const ch = functionNode.namedChild(i);
    if (ch.type === "parameter") directSwiftParams.push(ch);
  }
  if (lang === "swift" || (directSwiftParams.length > 0 && !functionNode.childForFieldName("parameters"))) {
    if (directSwiftParams.length === 0) return { paramCount: 0, paramsNode: null, evidence: "", location: null };
    const first = directSwiftParams[0];
    const last = directSwiftParams[directSwiftParams.length - 1];
    return {
      paramCount: directSwiftParams.length,
      paramsNode: first,
      evidence: `(${directSwiftParams.map((p) => p.text).join(", ")})`,
      location: {
        startLine: first.startPosition.row + 1,
        startColumn: first.startPosition.column,
        endLine: last.endPosition.row + 1,
        endColumn: last.endPosition.column,
        byteOffsetStart: first.startIndex,
        byteOffsetEnd: last.endIndex,
      },
    };
  }

  let paramsNode = functionNode.childForFieldName("parameters") || functionNode.childForFieldName("params");

  // C / C++ store `parameter_list` inside `declarator` chain (`function_declarator` possibly wrapped by `pointer_declarator` / `reference_declarator`)
  if (!paramsNode) {
    let decl = functionNode.childForFieldName("declarator");
    while (decl && !paramsNode) {
      paramsNode = decl.childForFieldName("parameters");
      if (!paramsNode) {
        for (let i = 0; i < decl.namedChildCount; i++) {
          if (decl.namedChild(i).type === "parameter_list") {
            paramsNode = decl.namedChild(i);
            break;
          }
        }
      }
      decl = decl.childForFieldName("declarator");
    }
  }

  // Kotlin uses `function_value_parameters` without a field name
  if (!paramsNode) {
    for (let i = 0; i < functionNode.namedChildCount; i++) {
      const ch = functionNode.namedChild(i);
      if (ch.type === "function_value_parameters") {
        paramsNode = ch;
        break;
      }
    }
  }

  if (!paramsNode) return null;

  let count = 0;
  let logicalIndex = 0;

  for (let i = 0; i < paramsNode.namedChildCount; i++) {
    const ch = paramsNode.namedChild(i);
    if (COMMENT_NODE_TYPES.has(ch.type)) continue;

    // Exclude Python `/` and `*` parameter-kind separators
    if (ch.type === "positional_separator" || ch.type === "keyword_separator") continue;

    // Exclude implicit Rust `&self` / Java `this` receiver parameters
    if (ch.type === "self_parameter" || ch.type === "receiver_parameter") continue;

    // Exclude C / C++ `f(void)` empty parameter marker
    if (ch.type === "parameter_declaration" && ch.text.trim() === "void") continue;

    // Exclude Python implicit `self` / `cls` first parameter
    if (lang === "python" && logicalIndex === 0) {
      const firstName = extractPythonParamName(ch);
      if (firstName === "self" || firstName === "cls") {
        logicalIndex++;
        continue;
      }
    }

    // Go grouped parameter declarations (e.g. `a, b, c int`) hold multiple `name` identifiers + trailing `type`
    if (ch.type === "parameter_declaration" && (lang === "go" || (!grammarId && ch.namedChildCount > 1))) {
      const typeNode = ch.childForFieldName("type");
      let goNames = 0;
      for (let j = 0; j < ch.namedChildCount; j++) {
        const sub = ch.namedChild(j);
        if (sameNode(sub, typeNode)) continue;
        if (!COMMENT_NODE_TYPES.has(sub.type)) goNames++;
      }
      count += goNames > 0 ? goNames : 1;
      logicalIndex++;
      continue;
    }

    count++;
    logicalIndex++;
  }

  return {
    paramCount: count,
    paramsNode,
    evidence: paramsNode.text,
    location: makeLocation(paramsNode),
  };
}

/**
 * Analyzes code quality metrics (cyclomatic complexity, function length, parameter count).
 * 
 * @param {object} params
 * @param {object} [params.cfg] - CFG of the function
 * @param {object} [params.dfg] - DFG of the function
 * @param {import("web-tree-sitter").SyntaxNode} [params.functionNode] - Function AST
 * @param {string} [params.grammarId] - Language grammar ID
 * @param {object} context
 * @param {object} thresholds
 * @param {Array<object>} findings
 */
function analyzeCodeQuality(params, context, thresholds, findings) {
  const { cfg, functionNode, grammarId } = params;

  // 1. Cyclomatic Complexity
  let cyclomaticComplexity = 1;
  let branchCount = 0;
  let loopCount = 0;

  if (cfg && (cfg.metrics || cfg.stats)) {
    branchCount = (cfg.metrics && cfg.metrics.branchCount != null) ? cfg.metrics.branchCount : (cfg.stats ? cfg.stats.branchCount : 0);
    loopCount = (cfg.metrics && cfg.metrics.loopCount != null) ? cfg.metrics.loopCount : (cfg.stats ? cfg.stats.loopCount : 0);
    if (functionNode) {
      function countInlineConditionals(n) {
        if (!n) return;
        if (n !== functionNode && NESTED_FUNCTION_TYPES.has(n.type)) return;
        if (INLINE_CONDITIONAL_EXPR_TYPES.has(n.type)) {
          branchCount++;
        }
        for (let i = 0; i < n.namedChildCount; i++) countInlineConditionals(n.namedChild(i));
      }
      countInlineConditionals(functionNode);
    }
    cyclomaticComplexity = (branchCount || 0) + (loopCount || 0) + 1;
  } else if (functionNode) {
    function countDecisions(n) {
      if (!n) return;
      if (n !== functionNode && NESTED_FUNCTION_TYPES.has(n.type)) return;
      const t = n.type;
      if (BRANCH_DECISION_TYPES.has(t)) {
        branchCount++;
      } else if (LOOP_DECISION_TYPES.has(t)) {
        loopCount++;
      }
      for (let i = 0; i < n.namedChildCount; i++) countDecisions(n.namedChild(i));
    }
    countDecisions(functionNode);
    cyclomaticComplexity = branchCount + loopCount + 1;
  }

  if (cyclomaticComplexity > thresholds.maxCyclomaticComplexity) {
    const rule = RULE_REGISTRY["QUAL-HIGH-COMPLEXITY"];
    const loc =
      (cfg && cfg.nodes && cfg.nodes[0]?.location) ||
      (functionNode ? makeLocation(functionNode) : { startLine: 1, startColumn: 0, endLine: 1, endColumn: 0 });
    const startLine = loc.startLine;
    findings.push(
      buildFinding(rule, context, {
        id: createFindingId(context.fileId, rule.id, startLine, loc.startColumn || 0, context.functionSymbolId),
        title: `${rule.title} (${cyclomaticComplexity})`,
        description: `Function '${context.functionName}' has cyclomatic complexity of ${cyclomaticComplexity}, exceeding threshold of ${thresholds.maxCyclomaticComplexity}.`,
        evidence: `Complexity = ${cyclomaticComplexity} (branches: ${branchCount || 0}, loops: ${loopCount || 0})`,
        location: loc,
        metadata: { complexity: cyclomaticComplexity, threshold: thresholds.maxCyclomaticComplexity, branchCount, loopCount },
      })
    );
  }

  // 2. Function Length (Line Count)
  if (functionNode) {
    const lineSpan = functionNode.endPosition.row - functionNode.startPosition.row + 1;
    if (lineSpan > thresholds.maxFunctionLines) {
      const rule = RULE_REGISTRY["QUAL-EXCESSIVE-LENGTH"];
      const startLine = functionNode.startPosition.row + 1;
      findings.push(
        buildFinding(rule, context, {
          id: createFindingId(context.fileId, rule.id, startLine, functionNode.startPosition.column, context.functionSymbolId),
          title: `${rule.title} (${lineSpan} lines)`,
          description: `Function '${context.functionName}' is ${lineSpan} lines long, exceeding recommended threshold of ${thresholds.maxFunctionLines} lines.`,
          evidence: `${lineSpan} total lines from line ${startLine} to line ${functionNode.endPosition.row + 1}`,
          location: makeLocation(functionNode),
          metadata: { lineCount: lineSpan, threshold: thresholds.maxFunctionLines },
        })
      );
    }

    // 3. Excessive Parameters
    const paramInfo = countFunctionParameters(functionNode, grammarId || context.grammarId);
    if (paramInfo && paramInfo.paramCount > thresholds.maxParameters) {
      const rule = RULE_REGISTRY["QUAL-EXCESSIVE-PARAMETERS"];
      const startLine = paramInfo.location.startLine;
      findings.push(
        buildFinding(rule, context, {
          id: createFindingId(context.fileId, rule.id, startLine, paramInfo.location.startColumn, context.functionSymbolId),
          title: `${rule.title} (${paramInfo.paramCount} parameters)`,
          description: `Function '${context.functionName}' accepts ${paramInfo.paramCount} parameters, exceeding threshold of ${thresholds.maxParameters}.`,
          evidence: paramInfo.evidence,
          location: paramInfo.location,
          metadata: { parameterCount: paramInfo.paramCount, threshold: thresholds.maxParameters },
        })
      );
    }
  }

  return { cyclomaticComplexity };
}

/**
 * Aggregates CFG unreachable statements into unified findings without duplicating.
 */
function integrateCfgFindings(cfg, context, findings, existingFindingIds) {
  if (!cfg || !cfg.nodes) return;

  for (const node of cfg.nodes) {
    if (node.type === "unreachable" && node.location) {
      const rule = RULE_REGISTRY["BUG-UNREACHABLE-CODE"];
      const line = node.location.startLine;
      const findingId = createFindingId(context.fileId, rule.id, line, node.location.startColumn, context.functionSymbolId);

      if (!existingFindingIds.has(findingId)) {
        existingFindingIds.add(findingId);
        findings.push(
          buildFinding(rule, context, {
            id: findingId,
            description: `Statement at line ${line} cannot be executed because it follows an early exit.`,
            evidence: node.label,
            location: node.location,
            metadata: {},
          })
        );
      }
    }
  }
}

/**
 * Aggregates DFG data flow findings into unified findings without duplicating.
 */
function integrateDfgFindings(dfg, context, findings, existingFindingIds) {
  if (!dfg || !dfg.findings) return;

  const codeToRuleId = {
    "UNUSED_VARIABLE": "BUG-UNUSED-VARIABLE",
    "USED_BEFORE_DEFINITION": "BUG-USED-BEFORE-DEFINITION",
    "DEAD_ASSIGNMENT": "BUG-DEAD-ASSIGNMENT",
  };

  for (const dfgFinding of dfg.findings) {
    const ruleId = codeToRuleId[dfgFinding.code] || codeToRuleId[dfgFinding.kind];
    if (!ruleId || !RULE_REGISTRY[ruleId]) continue;

    const rule = RULE_REGISTRY[ruleId];
    const line = dfgFinding.line || (dfgFinding.location && dfgFinding.location.startLine) || 1;
    const col = (dfgFinding.location && dfgFinding.location.startColumn) || 0;
    const findingId = createFindingId(context.fileId, rule.id, line, col, context.functionSymbolId);

    if (!existingFindingIds.has(findingId)) {
      existingFindingIds.add(findingId);
      findings.push(
        buildFinding(rule, context, {
          id: findingId,
          severity: dfgFinding.severity || rule.severity,
          confidence: dfgFinding.confidence || "confirmed",
          title: `${rule.title} ('${dfgFinding.variable}')`,
          description: dfgFinding.message,
          evidence: `Variable '${dfgFinding.variable}' at line ${line}`,
          location: dfgFinding.location || { startLine: line, startColumn: col, endLine: line, endColumn: col + 1 },
          metadata: { variable: dfgFinding.variable },
        })
      );
    }
  }
}

/**
 * Aggregates Step 11 Taint Analysis findings into unified findings, strictly distinguishing
 * confirmed vulnerabilities, potential issues, and sanitized safe flows.
 */
function integrateTaintFindings(taintResult, context, findings, existingFindingIds) {
  if (!taintResult || !taintResult.findings) return;

  const categoryToRuleId = {
    "sql_injection": "SEC-SQL-INJECTION",
    "command_injection": "SEC-COMMAND-INJECTION",
    "path_traversal": "SEC-PATH-TRAVERSAL",
    "code_injection": "SEC-CODE-INJECTION",
    "xss": "SEC-XSS",
  };

  for (const tf of taintResult.findings) {
    const baseRuleId = categoryToRuleId[tf.sinkCategory] || "SEC-SQL-INJECTION";
    const rule = RULE_REGISTRY[baseRuleId] || RULE_REGISTRY["SEC-SQL-INJECTION"];
    const line = (tf.sink && tf.sink.line) || 1;

    const srcExpr = (tf.source && tf.source.expression) || "unknown_source";
    const srcLine = (tf.source && tf.source.line != null) ? tf.source.line : "?";
    const sinkCallee = (tf.sink && tf.sink.callee) || "unknown_sink";
    const sinkLine = (tf.sink && tf.sink.line != null) ? tf.sink.line : line;

    const isSanitizedFlow = Boolean(tf.isSanitized || tf.status === "sanitized");
    const isConfirmedVuln = !isSanitizedFlow && tf.status === "confirmed";

    const mappedRuleId = isSanitizedFlow ? `${rule.id}-SANITIZED` : rule.id;
    const confidence = isSanitizedFlow ? "sanitized" : (isConfirmedVuln ? "confirmed" : "potential");
    const severity = isSanitizedFlow ? "info" : tf.severity;
    const title = isSanitizedFlow
      ? `Sanitized Data Flow ('${sinkCallee}')`
      : `${rule.title} ('${sinkCallee}')`;

    const findingId = tf.id || createFindingId(context.fileId, mappedRuleId, line, 0, context.functionSymbolId);

    if (!existingFindingIds.has(findingId)) {
      existingFindingIds.add(findingId);
      findings.push(
        buildFinding(rule, context, {
          id: findingId,
          ruleId: mappedRuleId,
          category: "security",
          severity,
          confidence,
          cwe: tf.cwe || null,
          owasp: tf.owasp || null,
          scope: tf.scope || "intra",
          framework: tf.framework || null,
          fingerprint: tf.fingerprint || null,
          apiOrigin: tf.apiOrigin || null,
          packageRef: tf.packageRef || null,
          ecosystemConfidence: tf.ecosystemConfidence || null,
          frameworkProvenance: tf.frameworkProvenance || null,
          remediation: tf.remediation || rule.remediation,
          title,
          description: tf.message,
          evidence: `Source '${srcExpr}' at line ${srcLine} -> Sink '${sinkCallee}' at line ${sinkLine}`,
          location: (tf.sink && tf.sink.location) || { startLine: line, startColumn: 0, endLine: line, endColumn: 0 },
          metadata: {
            taintRuleId: tf.ruleId || null,
            sinkCategory: tf.sinkCategory,
            status: tf.status,
            isSanitized: Boolean(tf.isSanitized),
            cwe: tf.cwe || null,
            owasp: tf.owasp || null,
            scope: tf.scope || "intra",
            framework: tf.framework || null,
            fingerprint: tf.fingerprint || null,
            source: tf.source || null,
            sink: tf.sink || null,
            propagationPath: tf.propagationPath || [],
          },
        })
      );
    }
  }
}

/**
 * Analyzes static findings for a single function or method.
 * 
 * @param {object} params
 * @param {string} params.functionSymbolId
 * @param {string} params.functionName
 * @param {string} params.fileId
 * @param {string} params.relativePath
 * @param {import("web-tree-sitter").SyntaxNode} [params.functionNode]
 * @param {object} [params.cfg]
 * @param {object} [params.dfg]
 * @param {object} [params.taintResult]
 * @param {string} [params.grammarId]
 * @param {string} [params.language]
 * @param {object} [params.thresholds]
 * @returns {object} Static Analysis Result for this function
 */
function analyzeFunctionStatic({
  functionSymbolId,
  functionName,
  fileId,
  relativePath,
  functionNode = null,
  cfg = null,
  dfg = null,
  taintResult = null,
  grammarId = null,
  language = null,
  thresholds = DEFAULT_THRESHOLDS,
}) {
  const mergedThresholds = { ...DEFAULT_THRESHOLDS, ...thresholds };
  const findings = [];
  const existingFindingIds = new Set();

  const normalizedGrammar = grammarId ? normalizeGrammarId(grammarId) : null;
  const resolvedLanguage = language || normalizedGrammar || null;

  const context = {
    fileId,
    relativePath,
    functionSymbolId,
    functionName,
    language: resolvedLanguage,
    grammarId: normalizedGrammar,
  };

  // 1. AST-level Bug Patterns (Self-assignment, identical branches, empty catch blocks)
  if (functionNode) {
    const body = functionNode.childForFieldName("body") || functionNode.namedChild(functionNode.namedChildCount - 1);
    if (body) {
      inspectAstBugPatterns(body, context, findings, { visitedIfStarts: new Set(), rootNode: body });
      findings.forEach((f) => existingFindingIds.add(f.id));
    }
  }

  // 2. Code Quality Metrics
  const qualityStats = analyzeCodeQuality(
    { cfg, dfg, functionNode, grammarId: normalizedGrammar },
    context,
    mergedThresholds,
    findings
  );
  findings.forEach((f) => existingFindingIds.add(f.id));

  // 3. Integrate CFG Unreachable Code (without duplicates)
  integrateCfgFindings(cfg, context, findings, existingFindingIds);

  // 4. Integrate DFG Data Flow Findings (without duplicates)
  integrateDfgFindings(dfg, context, findings, existingFindingIds);

  // 5. Integrate Taint Analysis Security Findings
  integrateTaintFindings(taintResult, context, findings, existingFindingIds);

  // Stats summary
  const byCategory = { bug: 0, quality: 0, security: 0 };
  const bySeverity = { critical: 0, high: 0, medium: 0, warning: 0, low: 0, info: 0 };
  const byConfidence = { confirmed: 0, potential: 0, sanitized: 0, low: 0 };

  for (const f of findings) {
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byConfidence[f.confidence] = (byConfidence[f.confidence] || 0) + 1;
  }

  return {
    functionSymbolId,
    functionName,
    fileId,
    relativePath,
    language: resolvedLanguage,
    grammarId: normalizedGrammar,
    stats: {
      totalFindings: findings.length,
      cyclomaticComplexity: qualityStats.cyclomaticComplexity,
      byCategory,
      bySeverity,
      byConfidence,
    },
    findings,
  };
}

/**
 * Filter utility for findings.
 */
function filterFindings(findings = [], filter = {}) {
  const filterLangLower = filter.language ? String(filter.language).toLowerCase() : null;
  const filterGrammarNorm = filter.grammarId ? normalizeGrammarId(filter.grammarId) : null;

  return findings.filter((f) => {
    if (filter.category && f.category !== filter.category) return false;
    if (filter.severity && f.severity !== filter.severity) return false;
    if (filter.confidence && f.confidence !== filter.confidence) return false;
    if (filter.fileId && f.fileId !== filter.fileId) return false;
    if (filter.ruleId && f.ruleId !== filter.ruleId) return false;
    if (filterLangLower) {
      const fLang = f.language ? String(f.language).toLowerCase() : null;
      const fGrammar = f.grammarId ? String(f.grammarId).toLowerCase() : null;
      if (fLang !== filterLangLower && fGrammar !== filterLangLower && normalizeGrammarId(fGrammar) !== normalizeGrammarId(filterLangLower)) {
        return false;
      }
    }
    if (filterGrammarNorm && normalizeGrammarId(f.grammarId) !== filterGrammarNorm) return false;
    return true;
  });
}

/**
 * Group findings by Category.
 */
function groupFindingsByCategory(findings = []) {
  const groups = { bug: [], quality: [], security: [] };
  for (const f of findings) {
    if (!groups[f.category]) groups[f.category] = [];
    groups[f.category].push(f);
  }
  return groups;
}

/**
 * Group findings by Severity.
 */
function groupFindingsBySeverity(findings = []) {
  const groups = { critical: [], high: [], medium: [], warning: [], low: [], info: [] };
  for (const f of findings) {
    if (!groups[f.severity]) groups[f.severity] = [];
    groups[f.severity].push(f);
  }
  return groups;
}

/**
 * Group findings by File.
 */
function groupFindingsByFile(findings = []) {
  const groups = new Map();
  for (const f of findings) {
    const key = f.relativePath || f.fileId || "unknown";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  return Object.fromEntries(groups);
}

/**
 * Group findings by Language.
 */
function groupFindingsByLanguage(findings = []) {
  const groups = new Map();
  for (const f of findings) {
    const key = f.language || f.grammarId || "unknown";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  return Object.fromEntries(groups);
}

/**
 * Builds the repository-level static analysis section for RepositoryIndex.
 * 
 * @param {object} params
 * @param {Array<object>} params.files - Inventory files array
 * @param {object} [params.thresholds] - Custom thresholds
 * @returns {object} Repository Static Analysis Section
 */
function buildRepositoryStaticAnalysis({ files = [], thresholds = DEFAULT_THRESHOLDS, taintAnalysisReport = null, ecosystem = null }) {
  const allFindings = [];
  const diagnostics = [];
  const existingFindingIds = new Set();

  const suppressedSecIds = new Set(
    ((taintAnalysisReport && taintAnalysisReport.suppressedFindings) || []).map((f) => f.id)
  );
  const activeTaintById = new Map();
  for (const tf of (taintAnalysisReport && taintAnalysisReport.findings) || []) {
    if (tf && tf.id) activeTaintById.set(tf.id, tf);
  }

  let totalFunctionsAnalyzed = 0;
  const byCategory = { bug: 0, quality: 0, security: 0 };
  const bySeverity = { critical: 0, high: 0, medium: 0, warning: 0, low: 0, info: 0 };
  const byConfidence = { confirmed: 0, potential: 0, sanitized: 0, low: 0 };

  const recordFinding = (enrichedFinding) => {
    if (!enrichedFinding || !enrichedFinding.id || existingFindingIds.has(enrichedFinding.id)) return;
    existingFindingIds.add(enrichedFinding.id);
    allFindings.push(enrichedFinding);

    byCategory[enrichedFinding.category] = (byCategory[enrichedFinding.category] || 0) + 1;
    bySeverity[enrichedFinding.severity] = (bySeverity[enrichedFinding.severity] || 0) + 1;
    byConfidence[enrichedFinding.confidence] = (byConfidence[enrichedFinding.confidence] || 0) + 1;
  };

  const fileMetaById = new Map();
  const fileMetaByPath = new Map();

  for (const fileEntry of files) {
    if (!fileEntry || typeof fileEntry !== "object") continue;
    const rawEnvelope = fileEntry.envelope || fileEntry || {};
    const fId = fileEntry.fileId || rawEnvelope.identity?.filename || fileEntry.filename || null;
    const fPath = fileEntry.relativePath || rawEnvelope.identity?.relativePath || null;
    const staticArr = rawEnvelope.staticAnalysis || (rawEnvelope.code && rawEnvelope.code.staticAnalysis) || [];
    const taintArr = rawEnvelope.taintAnalysis || (rawEnvelope.code && rawEnvelope.code.taintAnalysis) || [];
    const fLanguage =
      fileEntry.language ||
      rawEnvelope.classification?.language ||
      rawEnvelope.language ||
      rawEnvelope.identity?.language ||
      (staticArr[0] && staticArr[0].language) ||
      null;
    const fGrammarId =
      fileEntry.grammarId ||
      (staticArr[0] && staticArr[0].grammarId) ||
      (taintArr[0] && taintArr[0].grammarId) ||
      null;
    const meta = { language: fLanguage, grammarId: fGrammarId };
    if (fId) fileMetaById.set(fId, meta);
    if (fPath) fileMetaByPath.set(fPath, meta);
  }

  for (const fileEntry of files) {
    const rawEnvelope = fileEntry.envelope || fileEntry || {};
    const fileLanguage =
      fileEntry.language ||
      rawEnvelope.classification?.language ||
      rawEnvelope.language ||
      rawEnvelope.identity?.language ||
      null;
    const staticResults = rawEnvelope.staticAnalysis || (rawEnvelope.code && rawEnvelope.code.staticAnalysis) || [];

    for (const res of staticResults) {
      totalFunctionsAnalyzed++;
      const resLanguage = res.language || fileLanguage || res.grammarId || null;

      for (const finding of res.findings || []) {
        if (finding.category === "security" && suppressedSecIds.has(finding.id)) {
          continue; // Suppressed by inline directive or baseline
        }

        let finalFinding = finding;
        if (finding.category === "security" && activeTaintById.has(finding.id)) {
          const updatedTaint = activeTaintById.get(finding.id);
          const tempList = [];
          integrateTaintFindings(
            { findings: [updatedTaint] },
            {
              fileId: updatedTaint.fileId || finding.fileId,
              relativePath: updatedTaint.relativePath || finding.relativePath,
              functionSymbolId: updatedTaint.functionSymbolId || finding.functionSymbolId,
              functionName: updatedTaint.functionName || finding.functionName,
              language: finding.language || resLanguage,
              grammarId: finding.grammarId,
            },
            tempList,
            new Set()
          );
          if (tempList.length === 1) finalFinding = tempList[0];
        }

        const enrichedFinding = finalFinding.language || !resLanguage
          ? finalFinding
          : { ...finalFinding, language: resLanguage };

        recordFinding(enrichedFinding);
      }
    }
  }

  // Integrate any M3 inter-procedural or top-level module taint findings not yet present in staticResults
  if (taintAnalysisReport && Array.isArray(taintAnalysisReport.findings)) {
    for (const tf of taintAnalysisReport.findings) {
      if (!tf || !tf.id || existingFindingIds.has(tf.id)) continue;
      const fileMeta =
        (tf.fileId && fileMetaById.get(tf.fileId)) ||
        (tf.relativePath && fileMetaByPath.get(tf.relativePath)) ||
        null;
      const resolvedLanguage = tf.language || (fileMeta && fileMeta.language) || null;
      const resolvedGrammarId = tf.grammarId || (fileMeta && fileMeta.grammarId) || null;
      const integrated = [];
      integrateTaintFindings(
        { findings: [tf] },
        {
          fileId: tf.fileId || "",
          relativePath: tf.relativePath || "",
          functionSymbolId: tf.functionSymbolId || "",
          functionName: tf.functionName || "",
          language: resolvedLanguage,
          grammarId: resolvedGrammarId,
        },
        integrated,
        new Set()
      );
      if (integrated.length === 1) {
        recordFinding(integrated[0]);
      }
    }
  }

  return {
    schemaVersion: STATIC_ANALYSIS_SCHEMA_VERSION,
    stats: {
      totalFunctionsAnalyzed,
      totalFindings: allFindings.length,
      byCategory,
      bySeverity,
      byConfidence,
    },
    findings: allFindings,
    diagnostics,
    // Grouping utilities
    byCategoryGroups: groupFindingsByCategory(allFindings),
    bySeverityGroups: groupFindingsBySeverity(allFindings),
    byFileGroups: groupFindingsByFile(allFindings),
    byLanguageGroups: groupFindingsByLanguage(allFindings),
  };
}

module.exports = {
  STATIC_ANALYSIS_SCHEMA_VERSION,
  DEFAULT_THRESHOLDS,
  RULE_REGISTRY,
  createFindingId,
  analyzeFunctionStatic,
  filterFindings,
  groupFindingsByCategory,
  groupFindingsBySeverity,
  groupFindingsByFile,
  groupFindingsByLanguage,
  buildRepositoryStaticAnalysis,
};
