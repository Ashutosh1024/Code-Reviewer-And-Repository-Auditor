/**
 * @file test_step12_static_analysis.js
 * Verification test suite for Step 12: Static Analysis Foundation.
 */

const assert = require("assert");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  STATIC_ANALYSIS_SCHEMA_VERSION,
  RULE_REGISTRY,
  filterFindings,
  groupFindingsByCategory,
  groupFindingsBySeverity,
  groupFindingsByFile,
} = require("../../../src/services/staticAnalysisService");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("Step 12 Tests");

async function main() {
  console.log("=== Step 12: Static Analysis Foundation Tests ===");

  // 1. Bug Pattern: Self-Assignment
  await runAsyncTest("Detects BUG-SELF-ASSIGNMENT pattern", async () => {
    const code = `
function testSelfAssign() {
  let value = 10;
  value = value;
  return value;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "self.js",
      originalName: "self.js",
    });

    assert.ok(result.staticAnalysis, "staticAnalysis must exist in result");
    const sa = result.staticAnalysis[0];
    const selfAssign = sa.findings.find(f => f.ruleId === "BUG-SELF-ASSIGNMENT");
    assert.ok(selfAssign, "Must detect BUG-SELF-ASSIGNMENT");
    assert.strictEqual(selfAssign.category, "bug");
    assert.strictEqual(selfAssign.severity, "warning");
    assert.strictEqual(selfAssign.confidence, "confirmed");
    assert.strictEqual(selfAssign.metadata.variable, "value");
    assert.ok(selfAssign.remediation.length > 0);
  });

  // 2. Bug Pattern: Identical If/Else Branches
  await runAsyncTest("Detects BUG-IDENTICAL-BRANCHES pattern", async () => {
    const code = `
function checkCondition(flag) {
  if (flag) {
    console.log("identical branch execution");
  } else {
    console.log("identical branch execution");
  }
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "branches.js",
      originalName: "branches.js",
    });

    const sa = result.staticAnalysis[0];
    const identicalFinding = sa.findings.find(f => f.ruleId === "BUG-IDENTICAL-BRANCHES");
    assert.ok(identicalFinding, "Must detect BUG-IDENTICAL-BRANCHES");
    assert.strictEqual(identicalFinding.category, "bug");
    assert.strictEqual(identicalFinding.severity, "warning");
  });

  // 3. Bug Pattern: Unreachable Code Integration from CFG
  await runAsyncTest("Integrates CFG unreachable code into BUG-UNREACHABLE-CODE", async () => {
    const code = `
function earlyExit() {
  return 100;
  const deadVar = 200;
  console.log(deadVar);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "unreachable.js",
      originalName: "unreachable.js",
    });

    const sa = result.staticAnalysis[0];
    const unreachableFinding = sa.findings.find(f => f.ruleId === "BUG-UNREACHABLE-CODE");
    assert.ok(unreachableFinding, "Must integrate unreachable statements into BUG-UNREACHABLE-CODE");
    assert.strictEqual(unreachableFinding.category, "bug");
    assert.strictEqual(unreachableFinding.severity, "warning");
    assert.strictEqual(unreachableFinding.confidence, "confirmed");
  });

  // 4. Bug Pattern: Unused Variable Integration from DFG
  await runAsyncTest("Integrates DFG unused variables into BUG-UNUSED-VARIABLE", async () => {
    const code = `
function unusedVarTest() {
  const neverUsed = "secret";
  return 42;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "unused.js",
      originalName: "unused.js",
    });

    const sa = result.staticAnalysis[0];
    const unusedFinding = sa.findings.find(f => f.ruleId === "BUG-UNUSED-VARIABLE");
    assert.ok(unusedFinding, "Must detect BUG-UNUSED-VARIABLE");
    assert.strictEqual(unusedFinding.category, "bug");
    assert.strictEqual(unusedFinding.metadata.variable, "neverUsed");
  });

  // 5. Quality Pattern: High Cyclomatic Complexity
  await runAsyncTest("Calculates cyclomatic complexity and flags QUAL-HIGH-COMPLEXITY", async () => {
    const code = `
function complexLogic(a, b, c, d, e, f) {
  if (a) console.log(1);
  if (b) console.log(2);
  if (c) console.log(3);
  if (d) console.log(4);
  if (e) console.log(5);
  if (f) console.log(6);
  while (a > 0) a--;
  while (b > 0) b--;
  while (c > 0) c--;
  while (d > 0) d--;
  return a + b;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "complex.js",
      originalName: "complex.js",
    });

    const sa = result.staticAnalysis[0];
    assert.ok(sa.stats.cyclomaticComplexity > 10, "Complexity should exceed 10");
    const complexFinding = sa.findings.find(f => f.ruleId === "QUAL-HIGH-COMPLEXITY");
    assert.ok(complexFinding, "Must flag QUAL-HIGH-COMPLEXITY");
    assert.strictEqual(complexFinding.category, "quality");
    assert.strictEqual(complexFinding.severity, "medium");
  });

  // 6. Quality Pattern: Excessive Parameters & Excessive Length
  await runAsyncTest("Detects QUAL-EXCESSIVE-PARAMETERS", async () => {
    const code = `
function tooManyParams(p1, p2, p3, p4, p5, p6, p7) {
  return p1;
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "params.js",
      originalName: "params.js",
    });

    const sa = result.staticAnalysis[0];
    const paramFinding = sa.findings.find(f => f.ruleId === "QUAL-EXCESSIVE-PARAMETERS");
    assert.ok(paramFinding, "Must detect QUAL-EXCESSIVE-PARAMETERS");
    assert.strictEqual(paramFinding.category, "quality");
    assert.strictEqual(paramFinding.metadata.parameterCount, 7);
  });

  // 7. Quality Pattern: Empty Catch / Exception Block
  await runAsyncTest("Detects QUAL-EMPTY-BLOCK for empty catch clause", async () => {
    const code = `
function silentFail() {
  try {
    doRiskyWork();
  } catch (err) {
  }
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "empty.js",
      originalName: "empty.js",
    });

    const sa = result.staticAnalysis[0];
    const emptyFinding = sa.findings.find(f => f.ruleId === "QUAL-EMPTY-BLOCK");
    assert.ok(emptyFinding, "Must detect QUAL-EMPTY-BLOCK");
    assert.strictEqual(emptyFinding.category, "quality");
  });

  // 8. Security Findings Integration from Taint Analysis
  await runAsyncTest("Integrates Taint Analysis findings into unified Security model", async () => {
    const code = `
function handleQuery() {
  const sql = req.query.filter;
  db.query(sql);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "sqli.js",
      originalName: "sqli.js",
    });

    const sa = result.staticAnalysis[0];
    const secFinding = sa.findings.find(f => f.ruleId === "SEC-SQL-INJECTION");
    assert.ok(secFinding, "Must integrate taint finding into SEC-SQL-INJECTION");
    assert.strictEqual(secFinding.category, "security");
    assert.strictEqual(secFinding.severity, "high");
    assert.strictEqual(secFinding.confidence, "confirmed");
    assert.ok(secFinding.metadata.propagationPath, "Must preserve propagation path");
  });

  // 9. Filtering and Grouping Utilities
  await runAsyncTest("Filtering and grouping utilities work accurately", async () => {
    const dummyFindings = [
      { id: "1", ruleId: "BUG-SELF-ASSIGNMENT", category: "bug", severity: "warning", relativePath: "a.js" },
      { id: "2", ruleId: "QUAL-HIGH-COMPLEXITY", category: "quality", severity: "medium", relativePath: "a.js" },
      { id: "3", ruleId: "SEC-SQL-INJECTION", category: "security", severity: "high", relativePath: "b.js" },
    ];

    const byCat = groupFindingsByCategory(dummyFindings);
    assert.strictEqual(byCat.bug.length, 1);
    assert.strictEqual(byCat.quality.length, 1);
    assert.strictEqual(byCat.security.length, 1);

    const bySev = groupFindingsBySeverity(dummyFindings);
    assert.strictEqual(bySev.bug ? bySev.bug.length : 0, 0);
    assert.strictEqual(bySev.high.length, 1);
    assert.strictEqual(bySev.warning.length, 1);
    assert.strictEqual(bySev.medium.length, 1);

    const byFile = groupFindingsByFile(dummyFindings);
    assert.strictEqual(byFile["a.js"].length, 2);
    assert.strictEqual(byFile["b.js"].length, 1);

    const filtered = filterFindings(dummyFindings, { category: "security" });
    assert.strictEqual(filtered.length, 1);
    assert.strictEqual(filtered[0].ruleId, "SEC-SQL-INJECTION");
  });

  // 10. RepositoryIndex Integration & Schema v1.0.0 Preservation
  await runAsyncTest("Envelope & RepositoryIndex integration preserving Schema v1.0.0", async () => {
    const code = `
function pingHandler() {
  let val = 1;
  val = val;
  return val;
}
    `.trim();

    const rawResult = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "ping.js",
      originalName: "ping.js",
    });

    const envelope = createNormalizedEnvelope({
      fileData: {
        filename: "ping.js",
        extension: ".js",
        relativePath: "src/ping.js",
        size: code.length,
        bytesRead: code.length,
      },
      processResult: rawResult,
      metrics: { totalLines: 6, blankLines: 0, commentLines: 0, codeLines: 6 },
    });

    assert.ok(Array.isArray(envelope.staticAnalysis), "Envelope root must have staticAnalysis");
    assert.ok(Array.isArray(envelope.code.staticAnalysis), "Code payload must have staticAnalysis");
    assert.strictEqual(envelope.staticAnalysis.length, 1);

    // Build RepositoryIndex
    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-static-test",
      name: "Static Analysis Integration Test",
      files: [envelope],
    });

    assert.ok(repoIndex.staticAnalysis, "RepositoryIndex must contain staticAnalysis section");
    assert.strictEqual(repoIndex.staticAnalysis.schemaVersion, STATIC_ANALYSIS_SCHEMA_VERSION);
    assert.strictEqual(repoIndex.staticAnalysis.stats.totalFunctionsAnalyzed, 1);
    assert.ok(repoIndex.staticAnalysis.stats.totalFindings >= 1);
    assert.ok(repoIndex.staticAnalysis.byCategoryGroups);
    assert.ok(repoIndex.staticAnalysis.bySeverityGroups);
    assert.strictEqual(repoIndex.schemaVersion, "1.0.0", "RepositoryIndex schemaVersion remains 1.0.0");
  });

  finish("Step 12 Tests Finished");
}

main().catch(err => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
