/**
 * @file advancedDataFlowTaint.test.js
 * Milestone 5 — Field-Sensitive, Alias, Path-Sensitive Guard & HOF Taint Tests
 */

const assert = require("assert");
const { createTestRunner } = require("../../helpers/testRunner");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");

const { runAsyncTest, finish } = createTestRunner("Security Milestone 5: Advanced Data Flow Taint");

async function main() {
  console.log("=== Running Milestone 5: Advanced Data Flow Taint Tests ===");

  await runAsyncTest("Field-sensitive object tracking distinguishes tainted vs clean fields", async () => {
    const code = `
function fieldSensitivity(req, db) {
  const payload = { dirty: req.query.id, clean: "constant_ok" };
  db.query(payload.clean);
  db.query(payload.dirty);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "fields.js", relativePath: "fields.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1, `Expected ONLY payload.dirty to flag, got ${findings.length}`);
    assert.ok(findings[0].source.expression.includes("req.query.id"));
  });

  await runAsyncTest("Overwriting a tainted member property with safe constant clears field taint", async () => {
    const code = `
function clearMember(req, db) {
  const ctx = {};
  ctx.q = req.query.q;
  ctx.q = "safe_literal";
  db.query(ctx.q);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "clearField.js", relativePath: "clearField.js" });
    assert.strictEqual(res.taintAnalysis[0].findings.length, 0, "Cleared object property must not flag");
  });

  await runAsyncTest("Path-sensitive typeof and negative early-return validation guards neutralize taint", async () => {
    const code = `
function guardedIf(req, db) {
  const id = req.query.id;
  if (typeof id === "number") {
    db.query("SELECT * FROM items WHERE id = " + id);
  }
}
function earlyReturnGuard(req, db) {
  const role = req.query.role;
  if (!ALLOWED_ROLES.includes(role)) {
    return;
  }
  db.query("SELECT * FROM roles WHERE name = " + role);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "guards.js", relativePath: "guards.js" });
    const f1 = res.taintAnalysis[0].findings;
    const f2 = res.taintAnalysis[1].findings;
    assert.strictEqual(f1[0].status, "sanitized", "Positive typeof===number guard should sanitize consequent branch");
    assert.strictEqual(f2[0].status, "sanitized", "Negative early-return allowlist guard should sanitize remainder of block");
  });

  await runAsyncTest("Higher-order array callbacks (.map / .forEach) propagate receiver taint into callback", async () => {
    const code = `
function processAll(req, db) {
  const items = req.body.ids;
  items.forEach((item) => {
    db.query("DELETE FROM rows WHERE id = " + item);
  });
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "hof.js", relativePath: "hof.js" });
    const inner = res.taintAnalysis.find((t) => t.functionName !== "processAll");
    assert.ok(inner, "Expected HOF callback arrow entry");
    assert.ok(inner.findings.some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"));
  });

  await runAsyncTest("Switch & try-catch control flow join propagates taint across branches cleanly", async () => {
    const code = `
function branchy(req, mode, db) {
  let sql = "safe";
  switch (mode) {
    case "user":
      sql = req.query.q;
      break;
    default:
      sql = "ok";
  }
  db.query(sql);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "switch.js", relativePath: "switch.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].status, "confirmed");
  });

  finish();
}

main();
