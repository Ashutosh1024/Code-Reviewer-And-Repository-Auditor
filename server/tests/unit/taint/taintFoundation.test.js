/**
 * @file test_step11_taint_analysis.js
 * Verification test suite for Step 11: Taint Analysis Foundation.
 */

const assert = require("assert");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  TAINT_SCHEMA_VERSION,
  identifySource,
  identifySink,
  identifySanitizer,
  analyzeFunctionTaint,
  buildRepositoryTaintAnalysis,
} = require("../../../src/services/taintAnalysisService");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("Step 11 Tests");

async function main() {
  console.log("=== Step 11: Taint Analysis Foundation Tests ===");

  // 1. Direct Source-to-Sink Flow (SQL Injection)
  await runAsyncTest("Direct source-to-sink flow (SQL Injection)", async () => {
    const code = `
function searchUser() {
  const query = req.query.q;
  db.query(query);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "search.js",
      originalName: "search.js",
    });

    assert.ok(result.taintAnalysis, "taintAnalysis array must exist in result");
    assert.strictEqual(result.taintAnalysis.length, 1, "Must analyze 1 function");

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.stats.findingsCount, 1, "Must detect 1 taint finding");

    const finding = taint.findings[0];
    assert.strictEqual(finding.sinkCategory, "sql_injection");
    assert.strictEqual(finding.status, "confirmed");
    assert.strictEqual(finding.severity, "high");
    assert.strictEqual(finding.isSanitized, false);
    assert.strictEqual(finding.source.expression, "req.query.q");
    assert.strictEqual(finding.sink.callee, "query");
    assert.ok(finding.propagationPath.length >= 2, "Path must show source introduced and sink reached");
  });

  // 2. Indirect Taint Propagation (Assignments + String Concatenation)
  await runAsyncTest("Indirect taint propagation through variable assignment and concatenation", async () => {
    const code = `
function runCli() {
  const input = req.body.cmd;
  const fullCmd = "sh -c " + input;
  child_process.exec(fullCmd);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "cli.js",
      originalName: "cli.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1);

    const finding = taint.findings[0];
    assert.strictEqual(finding.sinkCategory, "command_injection");
    assert.strictEqual(finding.severity, "critical");
    assert.strictEqual(finding.status, "confirmed");

    // Check propagation path has steps
    const stepTypes = finding.propagationPath.map(p => p.type);
    assert.ok(stepTypes.includes("source_introduced"), "Path includes source");
    assert.ok(stepTypes.includes("assignment"), "Path includes assignment to input");
    assert.ok(stepTypes.includes("sink_reached"), "Path includes sink");
  });

  // 3. Reassignment / Untainting (Overwritten with Safe Literal)
  await runAsyncTest("Reassignment with safe literal neutralizes taint", async () => {
    const code = `
function loadFile() {
  let filepath = req.query.file;
  filepath = "safe_default.txt";
  fs.readFile(filepath);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "file.js",
      originalName: "file.js",
    });

    const taint = result.taintAnalysis[0];
    const unsafeFindings = taint.findings.filter(f => f.status === "confirmed");
    assert.strictEqual(unsafeFindings.length, 0, "Reassigned variable with safe literal must not trigger confirmed taint");
  });

  // 4. Branching Taint Flow
  await runAsyncTest("Branching taint flow detection", async () => {
    const code = `
function fetchProfile(isAdmin) {
  let target;
  if (isAdmin) {
    target = req.query.name;
  } else {
    target = "guest";
  }
  db.query("SELECT * FROM profiles WHERE name = " + target);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "branch.js",
      originalName: "branch.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1, "Should detect taint reaching sink from branch");
    assert.strictEqual(taint.findings[0].sinkCategory, "sql_injection");
  });

  // 5. Sanitizer Handling (Confirmed Sanitized Flow)
  await runAsyncTest("Sanitizer recognition marks path as sanitized (info severity)", async () => {
    const code = `
function getProduct() {
  const rawId = req.query.id;
  const cleanId = parseInt(rawId);
  db.query("SELECT * FROM products WHERE id = " + cleanId);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "sanitized.js",
      originalName: "sanitized.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1);
    const finding = taint.findings[0];
    assert.strictEqual(finding.status, "sanitized", "Status must be sanitized");
    assert.strictEqual(finding.severity, "info", "Sanitized finding severity should be info");
    assert.strictEqual(finding.isSanitized, true);

    const sanStep = finding.propagationPath.find(p => p.type === "sanitizer_applied");
    assert.ok(sanStep, "Propagation path must record sanitizer_applied");
    assert.strictEqual(sanStep.sanitizer, "parseInt");
  });

  // 6. SQL Parameterization Handling
  await runAsyncTest("SQL parameterization marks query as safe / sanitized", async () => {
    const code = `
function queryWithParams() {
  const userId = req.body.userId;
  db.query("SELECT * FROM accounts WHERE id = ?", [userId]);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "param.js",
      originalName: "param.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1);
    const finding = taint.findings[0];
    assert.strictEqual(finding.status, "sanitized", "Parameterized query must be marked sanitized");
    assert.strictEqual(finding.isSanitized, true);
  });

  // 7. Unresolved / Uncertain Sanitization (Custom Wrapper)
  await runAsyncTest("Unrecognized function wrapper produces potential finding", async () => {
    const code = `
function searchWithCustom() {
  const term = req.query.search;
  const cleaned = unknownCleanFunction(term);
  db.query(cleaned);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "custom.js",
      originalName: "custom.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1);
    const finding = taint.findings[0];
    assert.strictEqual(finding.status, "potential", "Unrecognized wrapper must produce potential status");
    assert.strictEqual(finding.severity, "medium");
  });

  // 8. Multiple Sources and Multiple Sinks in Same Function
  await runAsyncTest("Multiple sources and sinks in a single function", async () => {
    const code = `
function multiFlow() {
  const sqlInput = req.query.user;
  db.query(sqlInput);

  const cmdInput = req.body.command;
  child_process.exec(cmdInput);
}
    `.trim();

    const result = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "multi.js",
      originalName: "multi.js",
    });

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 2, "Must detect both distinct taint flows");

    const categories = taint.findings.map(f => f.sinkCategory);
    assert.ok(categories.includes("sql_injection"));
    assert.ok(categories.includes("command_injection"));

    const ids = taint.findings.map(f => f.id);
    assert.notStrictEqual(ids[0], ids[1], "Each finding must have a unique identifier");
  });

  // 9. Python Language Coverage
  await runAsyncTest("Python taint analysis (Flask / Django pattern)", async () => {
    const pythonCode = `
def run_system_task():
    user_cmd = request.args.get("cmd")
    os.system(user_cmd)
    `.trim();

    const result = await processSourceCode({
      content: pythonCode,
      extension: ".py",
      filename: "task.py",
      originalName: "task.py",
    });

    assert.ok(result.taintAnalysis, "Python should generate taintAnalysis");
    assert.strictEqual(result.taintAnalysis.length, 1);

    const taint = result.taintAnalysis[0];
    assert.strictEqual(taint.findings.length, 1, "Should detect command injection in Python");

    const finding = taint.findings[0];
    assert.strictEqual(finding.sinkCategory, "command_injection");
    assert.strictEqual(finding.status, "confirmed");
    assert.strictEqual(finding.sink.callee, "system");
  });

  // 10. RepositoryIndex Integration & Schema v1.0.0 Preservation
  await runAsyncTest("Envelope & RepositoryIndex integration preserving Schema v1.0.0", async () => {
    const code = `
function pingHandler() {
  const filename = req.query.name;
  fs.readFile(filename);
}
    `.trim();

    const rawResult = await processSourceCode({
      content: code,
      extension: ".js",
      filename: "handler.js",
      originalName: "handler.js",
    });

    const envelope = createNormalizedEnvelope({
      fileData: {
        filename: "handler.js",
        extension: ".js",
        relativePath: "src/handler.js",
        size: code.length,
        bytesRead: code.length,
      },
      processResult: rawResult,
      metrics: { totalLines: 5, blankLines: 0, commentLines: 0, codeLines: 5 },
    });

    assert.ok(Array.isArray(envelope.taintAnalysis), "Envelope root must have taintAnalysis");
    assert.ok(Array.isArray(envelope.code.taintAnalysis), "Code payload must have taintAnalysis");
    assert.strictEqual(envelope.taintAnalysis.length, 1);

    // Build RepositoryIndex
    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-taint-test",
      name: "Taint Integration Test",
      files: [envelope],
    });

    assert.ok(repoIndex.taintAnalysis, "RepositoryIndex must contain taintAnalysis section");
    assert.strictEqual(repoIndex.taintAnalysis.schemaVersion, TAINT_SCHEMA_VERSION);
    assert.strictEqual(repoIndex.taintAnalysis.stats.totalFunctionsAnalyzed, 1);
    assert.strictEqual(repoIndex.taintAnalysis.stats.totalFindings, 1);
    assert.strictEqual(repoIndex.taintAnalysis.findings.length, 1);
    assert.strictEqual(repoIndex.schemaVersion, "1.0.0", "RepositoryIndex schemaVersion remains 1.0.0");
  });

  finish("Step 11 Tests Finished");
}

main().catch(err => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
