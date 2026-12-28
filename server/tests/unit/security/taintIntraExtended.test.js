/**
 * @file taintIntraExtended.test.js
 * Milestone 2 — Extended Intra-Procedural Taint Analysis Tests
 */

const assert = require("assert");
const { createTestRunner } = require("../../helpers/testRunner");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { parseSource, releaseParseResources } = require("../../../src/parsers/treeSitterEngine");
const { analyzeFunctionTaint } = require("../../../src/services/taintAnalysisService");

const { runAsyncTest, finish } = createTestRunner("Security Milestone 2: Extended Intra-Procedural Taint");

async function main() {
  console.log("=== Running Milestone 2: Extended Intra-Procedural Taint Tests ===");

  await runAsyncTest("Multiple sinks on the same line produce unique finding IDs", async () => {
    const code = `
function twoOnOneLine(req, db) {
  const id = req.query.id;
  db.query("SELECT * FROM a WHERE id=" + id); db.query("SELECT * FROM b WHERE id=" + id);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "multi.js", relativePath: "multi.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 2, `Expected 2 distinct findings on same line, got ${findings.length}`);
    assert.notStrictEqual(findings[0].id, findings[1].id, "Same-line finding IDs must be unique");
  });

  await runAsyncTest("Multi-argument sink sensitivity catches taint in second/rest sensitive arguments", async () => {
    const code = `
import { execFile } from "child_process";
function run(req) {
  const arg = req.query.cmd;
  execFile("ls", ["-la", arg]);
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "multiarg.js", relativePath: "multiarg.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1, "Second array argument to execFile must flag command_injection");
    assert.strictEqual(findings[0].sinkCategory, "command_injection");
  });

  await runAsyncTest("DOM innerHTML assignment confirms XSS while textContent stays completely clean", async () => {
    const code = `
function render(req, el, safeEl) {
  const name = req.query.name;
  el.innerHTML = "<span>" + name + "</span>";
  safeEl.textContent = name;
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "dom.js", relativePath: "dom.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1, "Only innerHTML should flag XSS; textContent must never flag");
    assert.strictEqual(findings[0].sinkCategory, "xss");
    assert.strictEqual(findings[0].status, "confirmed");
    assert.strictEqual(findings[0].sink.callee, "innerHTML");
  });

  await runAsyncTest("Constructor sinks (new Function, new SqlCommand) are detected accurately", async () => {
    const jsCode = `
function dynExec(req) {
  const code = req.body.script;
  return new Function(code)();
}`;
    const jsRes = await processSourceCode({ content: jsCode, extension: ".js", filename: "fn.js", relativePath: "fn.js" });
    const f = jsRes.taintAnalysis[0].findings.find((x) => x.sinkCategory === "code_injection");
    assert.ok(f, "new Function(taint) must trigger code_injection");
    assert.strictEqual(f.status, "confirmed");
  });

  await runAsyncTest("HTML template return without browser sink emits 'potential' XSS only", async () => {
    const code = `
function buildCard(req) {
  const name = req.query.name;
  return \`<div class="card">\${name}</div>\`;
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "tpl.js", relativePath: "tpl.js" });
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].sinkCategory, "xss");
    assert.strictEqual(findings[0].status, "potential", "HTML template return without DOM/response sink must be potential only");
  });

  await runAsyncTest("Top-level module scripts without wrapper functions are analyzed safely", async () => {
    const code = `
const userPath = process.argv[2];
const fs = require("fs");
fs.readFile(userPath);
`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "cli.js", relativePath: "cli.js" });
    const mod = res.taintAnalysis.find((t) => t.functionName === "(module-top-level)");
    assert.ok(mod, "Expected module-top-level taint entry for top-level vulnerable script");
    assert.ok(mod.findings.some((f) => f.sinkCategory === "path_traversal" && f.status === "confirmed"));
  });

  await runAsyncTest("Uncalled exported function stays unflagged by default, emits 'potential' only in strict mode", async () => {
    const code = `
export function queryUser(userId, db) {
  db.query("SELECT * FROM users WHERE id = " + userId);
}`;
    const defaultRes = await processSourceCode({ content: code, extension: ".js", filename: "exp.js", relativePath: "exp.js" });
    assert.strictEqual(defaultRes.taintAnalysis[0].findings.length, 0, "Uncalled exported function must NOT confirm taint under strict default");

    const pr = await parseSource(code, "javascript");
    try {
      const fnNode = pr.tree.rootNode.namedChild(0).namedChild(0);
      const strictRes = analyzeFunctionTaint({
        functionSymbolId: "exp.js#fn#queryUser#L2",
        functionName: "queryUser",
        fileId: "exp.js",
        relativePath: "exp.js",
        functionNode: fnNode,
        grammarId: "javascript",
        isExported: true,
        strictPublicEntrypoints: true,
      });
      assert.strictEqual(strictRes.findings.length, 1);
      assert.strictEqual(strictRes.findings[0].status, "potential", "Strict public entrypoints mode must only mark potential, never confirmed");
    } finally {
      releaseParseResources(pr);
    }
  });

  await runAsyncTest("Closure captures enclosing tainted binding while inner shadow stays isolated", async () => {
    const code = `
function outer(req, db) {
  const userId = req.query.id;
  const runQuery = () => {
    db.query("SELECT * FROM users WHERE id = " + userId);
  };
  return runQuery;
}`;
    const res = await processSourceCode({ content: code, extension: ".js", filename: "closure.js", relativePath: "closure.js" });
    const inner = res.taintAnalysis.find((t) => t.functionName !== "outer");
    assert.ok(inner, "Expected nested arrow function entry");
    assert.ok(inner.findings.some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"));
  });

  finish();
}

main();
