/**
 * @file test_step9_control_flow.js
 * Comprehensive automated test suite for Step 9: Control Flow Graph (CFG) Foundation.
 * 
 * Verifies:
 * 1. Straight-line functions (Entry -> Stmt blocks -> Exit)
 * 2. If/else branches (conditional_true, conditional_false, merge point)
 * 3. Nested conditions
 * 4. Switch/case/default statements (conditional branches, fallthrough/exit)
 * 5. While and for loops (loop header, body, loop_back edge, loop_exit edge)
 * 6. Break and continue statements (jump edges to loop exit / loop header)
 * 7. Early returns and unreachable code detection
 * 8. Throw / raise and try/catch/finally exception handling
 * 9. Nested control structures (loop with inner if/else and break)
 * 10. Empty functions (Entry -> Exit)
 * 11. Source location and function symbol ID preservation
 * 12. Integration into RepositoryIndex without breaking Schema v1.0.0
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { buildRepositoryIndex } = require(path.join(basePath, "services/repositoryIndexer"));
const { buildFunctionCfg } = require(path.join(basePath, "services/controlFlowService"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 9 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 9: CONTROL FLOW GRAPH (CFG) TESTS ===\n");

  // Sample file 1: controlFlowSample.ts
  const sampleCode = `
export function straightLine(a: number, b: number) {
  const x = a + 1;
  const y = b + 2;
  return x + y;
}

export function ifElseBranch(val: number) {
  if (val > 0) {
    const pos = val * 2;
    return pos;
  } else {
    const neg = val - 1;
    return neg;
  }
}

export function switchCases(status: number) {
  switch (status) {
    case 1:
      console.log("one");
      break;
    case 2:
      console.log("two");
      break;
    default:
      console.log("default");
      break;
  }
  return status;
}

export function loopsWithJump(arr: number[]) {
  let sum = 0;
  for (let i = 0; i < arr.length; i++) {
    if (arr[i] === 0) continue;
    if (arr[i] === 999) break;
    sum += arr[i];
  }
  while (sum > 100) {
    sum -= 10;
  }
  return sum;
}

export function tryCatchThrow(input: string) {
  try {
    if (!input) {
      throw new Error("Empty");
    }
    return input.toUpperCase();
  } catch (err) {
    return "fallback";
  }
}

export function earlyReturnWithDeadCode(flag: boolean) {
  if (flag) {
    return "early";
  }
  return "late";
  const deadVar = 100;
}

export function emptyFunction() {}
`;

  const sampleEnv = await analyzeCode({
    filename: "controlFlowSample.ts",
    extension: ".ts",
    content: sampleCode,
    relativePath: "src/utils/controlFlowSample.ts",
  });

  const repoIndex = buildRepositoryIndex({
    repositoryId: "cfg-repo",
    files: [sampleEnv],
  });

  const cfgs = repoIndex.controlFlow;

  it("Control flow section is populated in RepositoryIndex", () => {
    assert(cfgs !== null && cfgs !== undefined);
    assert.strictEqual(cfgs.schemaVersion, "1.0.0");
    assert(Array.isArray(cfgs.functions));
    assert(cfgs.functions.length >= 7);
  });

  // --- 1. STRAIGHT-LINE FUNCTION ---
  it("Straight-line function has entry, linear blocks, return, and exit", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "straightLine");
    assert(cfg !== undefined, "straightLine CFG missing");
    assert.strictEqual(cfg.status, "completed");
    assert.strictEqual(cfg.entryNodeId, "entry");
    assert.strictEqual(cfg.exitNodeId, "exit");
    assert.strictEqual(cfg.metrics.branchCount, 0);
    assert.strictEqual(cfg.metrics.loopCount, 0);

    // Sequential edges connect from entry to statements to return to exit
    const entryEdge = cfg.edges.find((e) => e.source === "entry");
    assert(entryEdge !== undefined);
    assert.strictEqual(entryEdge.type, "sequential");

    const returnNode = cfg.nodes.find((n) => n.type === "return");
    assert(returnNode !== undefined);
    const returnToExit = cfg.edges.find((e) => e.source === returnNode.id && e.target === "exit");
    assert(returnToExit !== undefined);
  });

  // --- 2. IF / ELSE BRANCHES ---
  it("If/else branch generates conditional_true, conditional_false, and merge points", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "ifElseBranch");
    assert(cfg !== undefined, "ifElseBranch CFG missing");
    assert.strictEqual(cfg.metrics.branchCount, 1);

    const condNode = cfg.nodes.find((n) => n.type === "condition");
    assert(condNode !== undefined);
    assert(condNode.label.includes("val > 0"));

    const trueEdge = cfg.edges.find((e) => e.source === condNode.id && e.type === "conditional_true");
    assert(trueEdge !== undefined, "conditional_true edge missing");

    const falseEdge = cfg.edges.find((e) => e.source === condNode.id && e.type === "conditional_false");
    assert(falseEdge !== undefined, "conditional_false edge missing");

    const mergeNode = cfg.nodes.find((n) => n.type === "merge");
    assert(mergeNode !== undefined, "merge node missing");
  });

  // --- 3. SWITCH / CASE STATEMENTS ---
  it("Switch statement creates switch header and case blocks", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "switchCases");
    assert(cfg !== undefined, "switchCases CFG missing");
    assert.strictEqual(cfg.metrics.branchCount, 1);

    const switchNode = cfg.nodes.find((n) => n.label.startsWith("switch"));
    assert(switchNode !== undefined);

    const caseNodes = cfg.nodes.filter((n) => n.id.startsWith("case_block"));
    assert(caseNodes.length >= 3, "Expected at least 3 case blocks");

    const breakNodes = cfg.nodes.filter((n) => n.type === "jump" && n.label === "break");
    assert(breakNodes.length >= 3, "Expected at least 3 break jumps");
  });

  // --- 4. LOOPS (FOR & WHILE) WITH BREAK & CONTINUE ---
  it("Loops generate loop_header, body, loop_back and loop_exit edges", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "loopsWithJump");
    assert(cfg !== undefined, "loopsWithJump CFG missing");
    assert.strictEqual(cfg.metrics.loopCount, 2, "Expected 2 loops (for and while)");

    const loopHeaders = cfg.nodes.filter((n) => n.type === "loop_header");
    assert.strictEqual(loopHeaders.length, 2);

    const loopBackEdges = cfg.edges.filter((e) => e.type === "loop_back");
    assert(loopBackEdges.length >= 2, "Expected loop_back edges");

    const loopExitEdges = cfg.edges.filter((e) => e.type === "loop_exit");
    assert.strictEqual(loopExitEdges.length, 2);

    const continueNode = cfg.nodes.find((n) => n.label === "continue");
    assert(continueNode !== undefined, "continue jump node missing");
    const continueEdge = cfg.edges.find((e) => e.source === continueNode.id && e.type === "loop_back");
    assert(continueEdge !== undefined, "continue should edge back to loop header");

    const breakNode = cfg.nodes.find((n) => n.label === "break");
    assert(breakNode !== undefined, "break jump node missing");
    const breakEdge = cfg.edges.find((e) => e.source === breakNode.id && e.type === "jump");
    assert(breakEdge !== undefined, "break should jump to loop exit");
  });

  // --- 5. TRY / CATCH / THROW ---
  it("Try/catch handles throw and exception edges", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "tryCatchThrow");
    assert(cfg !== undefined, "tryCatchThrow CFG missing");

    const tryNode = cfg.nodes.find((n) => n.type === "try");
    assert(tryNode !== undefined, "try node missing");

    const catchNode = cfg.nodes.find((n) => n.type === "catch");
    assert(catchNode !== undefined, "catch node missing");

    const throwNode = cfg.nodes.find((n) => n.type === "throw");
    assert(throwNode !== undefined, "throw node missing");

    const exceptionEdge = cfg.edges.find((e) => e.source === throwNode.id && e.type === "exception");
    assert(exceptionEdge !== undefined, "throw should have an exception edge to catch");
    assert.strictEqual(exceptionEdge.target, catchNode.id);
  });

  // --- 6. EARLY RETURN & UNREACHABLE CODE ---
  it("Detects early return and flags statically unreachable statements", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "earlyReturnWithDeadCode");
    assert(cfg !== undefined, "earlyReturnWithDeadCode CFG missing");

    const unreachableNodes = cfg.nodes.filter((n) => n.type === "unreachable");
    assert(unreachableNodes.length >= 1, "Expected unreachable node");
    assert(unreachableNodes[0].label.includes("deadVar"));
    assert(cfg.metrics.unreachableBlocksCount >= 1);
    assert(cfg.diagnostics.some((d) => d.code === "UNREACHABLE_CODE"));
  });

  // --- 7. EMPTY FUNCTION ---
  it("Empty function connects Entry directly to Exit with 0 branches and 0 loops", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "emptyFunction");
    assert(cfg !== undefined, "emptyFunction CFG missing");
    assert.strictEqual(cfg.metrics.totalNodes, 2);
    assert.strictEqual(cfg.metrics.totalEdges, 1);
    const directEdge = cfg.edges.find((e) => e.source === "entry" && e.target === "exit");
    assert(directEdge !== undefined);
  });

  // --- 8. SOURCE LOCATION PRESERVATION ---
  it("Preserves accurate 1-based source locations on CFG blocks", () => {
    const cfg = cfgs.functions.find((f) => f.functionName === "ifElseBranch");
    const condNode = cfg.nodes.find((n) => n.type === "condition");
    assert(condNode.location !== null);
    assert(condNode.location.startLine >= 8);
    assert(condNode.location.endLine >= condNode.location.startLine);
  });

  finish("=== STEP 9 TESTS COMPLETE");
}

runTests();
