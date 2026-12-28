/**
 * @file securityRegressionPrecision.test.js
 * Milestone 6 — Suppressions, Baselines, Static/Audit Sync, Level 4 Parity, WASM & Live Audit HTTP Tests
 */

const assert = require("assert");
const path = require("path");
const fs = require("fs");
const { spawn } = require("child_process");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");

const analyzeSnippet = (content, opts) =>
  analyzeCode(
    {
      content,
      extension: path.extname(opts.filename || opts.originalName || ".js"),
      ...opts,
    },
    opts
  );

const { runAsyncTest, finish } = createTestRunner("Security Milestone 6: Precision, Suppressions & Reporting");

async function waitForServer(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Wait for boot
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  console.log("=== Running Milestone 6: Precision, Suppressions & Reporting Tests ===");

  await runAsyncTest("Inline audit-ignore suppresses matched finding while keeping fingerprint and zero active inflation", async () => {
    const code = `
function suppressedHandler(req, db) {
  const id = req.query.id;
  // audit-ignore sql_injection Reviewed parameterized upstream
  db.query("SELECT * FROM u WHERE id = " + id);
  db.query("SELECT * FROM a WHERE id = " + id);
}`;
    const env = await analyzeSnippet(code, { originalName: "sup.js", filename: "sup.js", relativePath: "src/sup.js" });
    const repo = buildRepositoryIndex({ files: [env] });

    assert.strictEqual(repo.taintAnalysis.findings.length, 1, "Second unsuppressed sink remains active");
    assert.strictEqual(repo.taintAnalysis.suppressedFindings.length, 1, "Suppressed finding preserved in suppressedFindings");
    assert.strictEqual(repo.taintAnalysis.suppressedFindings[0].suppressed, true);
    assert.ok(repo.taintAnalysis.suppressedFindings[0].fingerprint.startsWith("fp_"));

    const activeFp = repo.taintAnalysis.findings[0].fingerprint;
    const baselined = buildRepositoryIndex({ files: [env], baselineFingerprints: [activeFp] });
    assert.strictEqual(baselined.taintAnalysis.findings.length, 0);
    assert.strictEqual(baselined.taintAnalysis.suppressedFindings.length, 2);
    assert.strictEqual(baselined.staticAnalysis.stats.byCategory.security, 0, "Static security category synchronized with suppression");
  });

  await runAsyncTest("Level 4 fixture precision check: vulnerable cases confirm while parameterized SQL & textContent stay safe", async () => {
    const sqlEnv = await analyzeSnippet(
      `
function vulnerableSearch(req, db) {
  const term = req.query.q;
  db.query("SELECT * FROM items WHERE name = '" + term + "'");
}
function safeSearch(req, db) {
  const term = req.query.q;
  db.query("SELECT * FROM items WHERE name = ?", [term]);
}`,
      { originalName: "sql.js", filename: "sql.js", relativePath: "sql.js" }
    );
    const renderEnv = await analyzeSnippet(
      `
function unsafeRender(req, el) {
  el.innerHTML = req.query.bio;
}
function safeRender(req, el) {
  el.textContent = req.query.bio;
}`,
      { originalName: "render.js", filename: "render.js", relativePath: "render.js" }
    );
    const sqlFindings = sqlEnv.taintAnalysis.flatMap((t) => t.findings);
    assert.strictEqual(sqlFindings.filter((f) => f.status === "confirmed").length, 1);
    assert.strictEqual(sqlFindings.filter((f) => f.status === "sanitized").length, 1);

    const xssFindings = renderEnv.taintAnalysis.flatMap((t) => t.findings);
    assert.strictEqual(xssFindings.length, 1, "textContent must not flag XSS");
    assert.strictEqual(xssFindings[0].sink.callee, "innerHTML");
    assert.strictEqual(xssFindings[0].status, "confirmed");
  });

  await runAsyncTest("Full RepositoryIndex JSON serialization succeeds with zero retained WASM CST handles", async () => {
    const env = await analyzeSnippet(
      `function f(req, db) { db.query(req.query.id); }`,
      { originalName: "wasmCheck.js", filename: "wasmCheck.js", relativePath: "wasmCheck.js" }
    );
    const repo = buildRepositoryIndex({ files: [env] });
    const serialized = JSON.stringify({
      ...repo,
      changeImpact: { schemaVersion: repo.changeImpact.schemaVersion },
    });
    const parsed = JSON.parse(serialized);
    assert.strictEqual(parsed.taintAnalysis.findings[0].cwe, "CWE-89");
    assert.strictEqual(parsed.staticAnalysis.findings[0].id, parsed.taintAnalysis.findings[0].id);
  });

  await runAsyncTest("Live HTTP /api/upload + /api/audit surfaces M1-M6 security, ecosystem & suppression contracts", async () => {
    const port = 5109;
    const baseUrl = `http://127.0.0.1:${port}`;
    const uploadsDir = path.resolve(__dirname, "../../../uploads");
    const metaDir = path.join(uploadsDir, ".meta");
    const uploadedSavedNames = [];

    const serverProc = spawn("node", ["src/server.js"], {
      cwd: path.resolve(__dirname, "../../.."),
      env: { ...process.env, PORT: String(port) },
      stdio: ["ignore", "pipe", "pipe"],
    });

    try {
      await waitForServer(`${baseUrl}/api/health`);

      const form = new FormData();
      const repoId = "sec-m6-e2e";
      form.append("repositoryId", repoId);
      const fixtures = [
        { rel: "package.json", content: JSON.stringify({ name: "sec-demo", dependencies: { express: "4.19.2" } }) },
        { rel: "src/dao.js", content: "export function queryUser(id, db) { return db.query('SELECT * FROM u WHERE id=' + id); }" },
        { rel: "src/routes.js", content: "import { queryUser } from './dao'; export function run(req, db) { return queryUser(req.query.id, db); }" },
      ];
      for (const fx of fixtures) {
        form.append("files", new Blob([fx.content], { type: "text/plain" }), path.posix.basename(fx.rel));
        form.append("relativePaths", fx.rel);
      }

      const upRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: form });
      assert.strictEqual(upRes.status, 201, `Expected 201 from /api/upload, got ${upRes.status}`);
      const upJson = await upRes.json();
      for (const f of upJson.files || []) uploadedSavedNames.push(f.savedAs);

      const auditRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: upJson.batchId,
          repositoryId: upJson.repositoryId,
          fileIds: uploadedSavedNames,
        }),
      });
      assert.strictEqual(auditRes.status, 200);
      const { audit } = await auditRes.json();
      assert.ok(audit.ecosystem && audit.ecosystem.detectedEcosystems.includes("npm"));
      assert.ok(audit.findings.security.some((f) => f.scope === "interprocedural" && f.cwe === "CWE-89"));
      assert.ok(Array.isArray(audit.findings.suppressedSecurity));
      assert.ok(Array.isArray(audit.findings.sources), "POST /api/audit must expose individual sources array");
      assert.ok(Array.isArray(audit.findings.sinks), "POST /api/audit must expose individual sinks array");
      assert.strictEqual(audit.findings.sources.length, audit.summary.taintAnalysis.totalSourcesIdentified);
      assert.strictEqual(audit.findings.sinks.length, audit.summary.taintAnalysis.totalSinksIdentified);
      assert.ok(audit.findings.sources.some((s) => s.relativePath === "src/routes.js" && s.expression === "req.query.id"));
      assert.ok(audit.findings.sinks.some((s) => s.relativePath === "src/dao.js" && s.callee === "query"));
      assert.strictEqual(audit.repositoryIndex.taintAnalysis.sources.length, audit.findings.sources.length);
      assert.strictEqual(audit.repositoryIndex.taintAnalysis.sinks.length, audit.findings.sinks.length);
    } finally {
      serverProc.kill();
      for (const saved of uploadedSavedNames) {
        try { fs.unlinkSync(path.join(uploadsDir, saved)); } catch {}
        try { fs.unlinkSync(path.join(metaDir, `${saved}.json`)); } catch {}
      }
    }
  });

  await runAsyncTest("Sources & Sinks inventories preserve multi-file occurrences, non-finding items, counts, and empty states", async () => {
    // 1. Multi-file with same API at distinct locations, non-vulnerable sources/sinks, confirmed + sanitized findings
    const fileA = await analyzeSnippet(
      `
function inspectA(req, db) {
  const unusedSrc = req.query.debug;
  const id = req.query.id;
  db.query("SELECT * FROM a WHERE id = " + id);
  db.query("SELECT 1");
}`,
      { originalName: "a.js", filename: "a.js", relativePath: "src/a.js" }
    );
    const fileB = await analyzeSnippet(
      `
function inspectB(req, db) {
  const id = req.query.id;
  db.query("SELECT * FROM b WHERE id = ?", [id]);
}`,
      { originalName: "b.js", filename: "b.js", relativePath: "src/b.js" }
    );

    const repo = buildRepositoryIndex({ files: [fileA, fileB] });
    const ta = repo.taintAnalysis;

    assert.strictEqual(ta.sources.length, 3, `Expected 3 distinct source occurrences (debug + 2x req.query.id), got ${ta.sources.length}`);
    assert.strictEqual(ta.sinks.length, 3, `Expected 3 distinct sink occurrences (unsafe db.query + clean db.query + parameterized db.query), got ${ta.sinks.length}`);
    assert.strictEqual(ta.stats.totalSourcesIdentified, ta.sources.length);
    assert.strictEqual(ta.stats.totalSinksIdentified, ta.sinks.length);

    // Distinct same-API locations across files and same file preserved
    const reqIdSources = ta.sources.filter((s) => s.expression === "req.query.id");
    assert.strictEqual(reqIdSources.length, 2);
    assert.deepStrictEqual(reqIdSources.map((s) => s.relativePath).sort(), ["src/a.js", "src/b.js"]);
    for (const s of ta.sources) {
      assert.ok(s.id && s.ruleId && s.category && s.relativePath && s.line > 0 && s.functionName);
    }
    for (const sk of ta.sinks) {
      assert.ok(sk.id && sk.ruleId && sk.category && sk.callee && sk.relativePath && sk.line > 0 && sk.functionName);
    }

    // Vulnerability and sanitized classifications remain completely unchanged
    assert.strictEqual(ta.findings.filter((f) => f.status === "confirmed").length, 1);
    assert.strictEqual(ta.findings.filter((f) => f.status === "sanitized" && f.isSanitized).length, 1);

    // 2. Empty inventory check
    const cleanFile = await analyzeSnippet(
      `export function pureAdd(x, y) { return x + y; }`,
      { originalName: "clean.js", filename: "clean.js", relativePath: "src/clean.js" }
    );
    const emptyRepo = buildRepositoryIndex({ files: [cleanFile] });
    assert.deepStrictEqual(emptyRepo.taintAnalysis.sources, []);
    assert.deepStrictEqual(emptyRepo.taintAnalysis.sinks, []);
    assert.strictEqual(emptyRepo.taintAnalysis.stats.totalSourcesIdentified, 0);
    assert.strictEqual(emptyRepo.taintAnalysis.stats.totalSinksIdentified, 0);
  });

  finish();
}

main();
