/**
 * @file test_step10_data_flow.js
 * Verification test suite for Step 10: Data Flow Analysis Foundation.
 */

const assert = require("assert");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  DFG_SCHEMA_VERSION,
  extractVariableEvents,
  buildFunctionDataFlowGraph,
  buildRepositoryDataFlow
} = require("../../../src/services/dataFlowService");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("Step 10 Tests");

async function main() {
  console.log("=== Step 10: Data Flow Analysis Foundation Tests ===");

  // 1. Basic Variable Declarations, Assignments, and Reads
  await runAsyncTest("Variable declarations, assignments, and reads extraction", async () => {
    const code = `
function calculate() {
  let a = 10;
  const b = a + 5;
  return b;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "test.js",
      originalName: "test.js"
    });

    assert.ok(result.dataFlowGraphs, "dataFlowGraphs array should exist");
    assert.strictEqual(result.dataFlowGraphs.length, 1, "Should have 1 function DFG");

    const dfg = result.dataFlowGraphs[0];
    assert.strictEqual(dfg.functionName, "calculate");
    assert.strictEqual(dfg.schemaVersion, DFG_SCHEMA_VERSION);
    assert.strictEqual(dfg.languageSupportStatus, "full");

    // Definitions
    assert.strictEqual(dfg.definitions.length, 2, "Should have 2 definitions (a and b)");
    const varNames = dfg.definitions.map(d => d.variable);
    assert.ok(varNames.includes("a"), "Should have definition for a");
    assert.ok(varNames.includes("b"), "Should have definition for b");

    // Reads
    const readNames = dfg.reads.map(r => r.variable);
    assert.ok(readNames.includes("a"), "Should have read of a");
    assert.ok(readNames.includes("b"), "Should have read of b");

    // Def-use edges
    assert.ok(dfg.defUseEdges.length >= 2, "Should have def-use edges connecting a and b");
    const edgeA = dfg.defUseEdges.find(e => e.variable === "a");
    assert.ok(edgeA, "Should connect def of a to read of a");
    assert.strictEqual(edgeA.relationship, "reaching_def");

    // No unused variables
    assert.strictEqual(dfg.findings.length, 0, "Should have no audit findings");
  });

  // 2. Function Parameters Def-Use
  await runAsyncTest("Function parameters as initial definitions", async () => {
    const code = `
function add(x, y) {
  return x + y;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "params.js",
      originalName: "params.js"
    });

    const dfg = result.dataFlowGraphs[0];
    assert.strictEqual(dfg.parameters.length, 2, "Should capture 2 parameters");
    assert.strictEqual(dfg.definitions.length, 2, "Parameters are definitions");
    assert.strictEqual(dfg.definitions[0].defType, "parameter");
    assert.strictEqual(dfg.definitions[1].defType, "parameter");

    const edgeX = dfg.defUseEdges.find(e => e.variable === "x");
    const edgeY = dfg.defUseEdges.find(e => e.variable === "y");
    assert.ok(edgeX, "Parameter x should reach its read in return");
    assert.ok(edgeY, "Parameter y should reach its read in return");
    assert.strictEqual(dfg.findings.length, 0);
  });

  // 3. Static Audit Finding: Unused Local Variable
  await runAsyncTest("Static Audit: UNUSED_VARIABLE detection", async () => {
    const code = `
function checkUnused() {
  const secretKey = "12345";
  let active = true;
  return active;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "unused.js",
      originalName: "unused.js"
    });

    const dfg = result.dataFlowGraphs[0];
    const unusedFinding = dfg.findings.find(f => f.kind === "UNUSED_VARIABLE");
    assert.ok(unusedFinding, "Should detect UNUSED_VARIABLE for secretKey");
    assert.strictEqual(unusedFinding.variable, "secretKey");
    assert.strictEqual(unusedFinding.severity, "warning");
    assert.ok(unusedFinding.location && unusedFinding.location.startLine > 0);
  });

  // 4. Static Audit Finding: Used Before Definition
  await runAsyncTest("Static Audit: USED_BEFORE_DEFINITION detection", async () => {
    const code = `
function faultyOrder() {
  console.log(earlyVar);
  var earlyVar = 100;
  return earlyVar;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "faulty.js",
      originalName: "faulty.js"
    });

    const dfg = result.dataFlowGraphs[0];
    const beforeDefFinding = dfg.findings.find(f => f.kind === "USED_BEFORE_DEFINITION");
    assert.ok(beforeDefFinding, "Should detect USED_BEFORE_DEFINITION for earlyVar");
    assert.strictEqual(beforeDefFinding.variable, "earlyVar");
    assert.strictEqual(beforeDefFinding.severity, "warning");
  });

  // 5. Static Audit Finding: Dead / Overwritten Assignment
  await runAsyncTest("Static Audit: DEAD_ASSIGNMENT (overwritten store) detection", async () => {
    const code = `
function deadAssignment() {
  let val = 10;
  val = 20;
  return val;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "dead.js",
      originalName: "dead.js"
    });

    const dfg = result.dataFlowGraphs[0];
    const deadFinding = dfg.findings.find(f => f.kind === "DEAD_ASSIGNMENT");
    assert.ok(deadFinding, "Should detect DEAD_ASSIGNMENT for overwritten val = 10");
    assert.strictEqual(deadFinding.variable, "val");
    assert.strictEqual(deadFinding.severity, "info");
    
    // The second assignment reaches the return
    const edges = dfg.defUseEdges.filter(e => e.variable === "val");
    assert.strictEqual(edges.length, 1, "Only the second assignment reaches the read");
    assert.strictEqual(edges[0].defId, dfg.definitions[1].id);
  });

  // 6. Compound / Augmented Assignments (+=, -=)
  await runAsyncTest("Compound assignment generates read + reassignment", async () => {
    const code = `
function accumulate() {
  let total = 0;
  total += 10;
  return total;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "accum.js",
      originalName: "accum.js"
    });

    const dfg = result.dataFlowGraphs[0];
    // total = 0 (def 1), total in total += 10 (read 1), total += 10 (def 2), return total (read 2)
    assert.strictEqual(dfg.definitions.length, 2, "Should have 2 definitions (decl and +=)");
    assert.strictEqual(dfg.reads.length, 2, "Should have 2 reads (+= rhs/read and return)");
    
    // def 1 reaches += read
    const edge1 = dfg.defUseEdges.find(e => e.defId === dfg.definitions[0].id);
    assert.ok(edge1, "First def should reach += read");
    
    // def 2 reaches return read
    const edge2 = dfg.defUseEdges.find(e => e.defId === dfg.definitions[1].id);
    assert.ok(edge2, "Compound def should reach return read");

    // No dead assignments
    assert.strictEqual(dfg.findings.length, 0);
  });

  // 7. Branching Reaching Definitions (If / Else)
  await runAsyncTest("Branching reaching definitions (multiple reaching defs)", async () => {
    const code = `
function branchChoice(flag) {
  let result = 0;
  if (flag) {
    result = 100;
  } else {
    result = 200;
  }
  return result;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "branch.js",
      originalName: "branch.js"
    });

    const dfg = result.dataFlowGraphs[0];
    // Reaching defs for return result include branch definitions
    const resultEdges = dfg.defUseEdges.filter(e => e.variable === "result");
    assert.ok(resultEdges.length >= 2, "Multiple definitions reach the merge point / return");
  });

  // 8. Python Language Support
  await runAsyncTest("Python data flow analysis", async () => {
    const pythonCode = `
def process_data(multiplier):
    base_val = 10
    total = base_val * multiplier
    return total
    `.trim();

    const result = await processSourceCode({
      content: pythonCode,
      extension: ".py",
      filename: "processor.py",
      originalName: "processor.py"
    });

    assert.ok(result.dataFlowGraphs, "Python should generate dataFlowGraphs");
    assert.strictEqual(result.dataFlowGraphs.length, 1);
    const dfg = result.dataFlowGraphs[0];
    assert.strictEqual(dfg.functionName, "process_data");
    assert.strictEqual(dfg.languageSupportStatus, "full");
    
    const varNames = dfg.variables;
    assert.ok(varNames.includes("multiplier"), "multiplier recognized");
    assert.ok(varNames.includes("base_val"), "base_val recognized");
    assert.ok(varNames.includes("total"), "total recognized");

    const edge = dfg.defUseEdges.find(e => e.variable === "total");
    assert.ok(edge, "Total def should reach return");
    assert.strictEqual(dfg.findings.length, 0);
  });

  // 9. TypeScript Type Annotations Ignored in Data Flow
  await runAsyncTest("TypeScript type annotations are not treated as variables", async () => {
    const tsCode = `
function computeScore(points: number, factor: number): number {
  const result: number = points * factor;
  return result;
}
    `.trim();

    const result = await processSourceCode({
      content: tsCode,
      extension: ".ts",
      filename: "calc.ts",
      originalName: "calc.ts"
    });

    const dfg = result.dataFlowGraphs[0];
    assert.strictEqual(dfg.variables.includes("number"), false, "'number' type must not be a variable");
    assert.strictEqual(dfg.parameters.length, 2, "2 parameters (points, factor)");
    assert.strictEqual(dfg.findings.length, 0);
  });

  // 10. Envelope and RepositoryIndex Integration
  await runAsyncTest("Envelope & RepositoryIndex integration preserving Schema v1.0.0", async () => {
    const code = `
function ping() {
  const status = "ok";
  return status;
}
    `.trim();

    const rawResult = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "ping.js",
      originalName: "ping.js"
    });

    const envelope = createNormalizedEnvelope({
      fileData: {
        filename: "ping.js",
        extension: ".js",
        relativePath: "src/ping.js",
        size: code.length,
        bytesRead: code.length
      },
      processResult: rawResult,
      metrics: { totalLines: 5, blankLines: 0, commentLines: 0, codeLines: 5 }
    });

    // Check envelope preserves dataFlowGraphs
    assert.ok(Array.isArray(envelope.dataFlowGraphs), "Top-level envelope must have dataFlowGraphs");
    assert.ok(Array.isArray(envelope.code.dataFlowGraphs), "Code payload must have dataFlowGraphs");
    assert.strictEqual(envelope.dataFlowGraphs.length, 1);

    // Build RepositoryIndex
    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-dfg-test",
      name: "DFG Integration Test",
      files: [envelope]
    });

    assert.ok(repoIndex.dataFlow, "RepositoryIndex must contain dataFlow section");
    assert.strictEqual(repoIndex.dataFlow.schemaVersion, DFG_SCHEMA_VERSION);
    assert.strictEqual(repoIndex.dataFlow.stats.totalFunctionsAnalyzed, 1);
    assert.strictEqual(repoIndex.dataFlow.stats.totalDefinitions, 1);
    assert.strictEqual(repoIndex.dataFlow.stats.totalReads, 1);
    assert.strictEqual(repoIndex.dataFlow.stats.totalDefUseEdges, 1);
    assert.strictEqual(repoIndex.dataFlow.stats.totalFindings, 0);
    assert.strictEqual(repoIndex.dataFlow.functions.length, 1);
    assert.strictEqual(repoIndex.schemaVersion, "1.0.0", "RepositoryIndex schemaVersion remains 1.0.0");
  });

  finish("Step 10 Tests Finished");
}

main().catch(err => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
