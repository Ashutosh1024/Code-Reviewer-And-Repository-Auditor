/**
 * @file taintInterprocedural.test.js
 * Milestone 3 — Inter-Procedural & Cross-File Taint Propagation Tests
 */

const assert = require("assert");
const path = require("path");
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

const { runAsyncTest, finish } = createTestRunner("Security Milestone 3: Inter-Procedural Taint");

async function main() {
  console.log("=== Running Milestone 3: Inter-Procedural & Cross-File Taint Tests ===");

  await runAsyncTest("Cross-file caller source -> imported callee sink emits confirmed interprocedural finding", async () => {
    const daoEnv = await analyzeSnippet(
      `
export function findUserById(userId, db) {
  const sql = "SELECT * FROM users WHERE id = " + userId;
  return db.query(sql);
}`,
      { originalName: "dao.js", filename: "dao.js", relativePath: "src/dao.js" }
    );
    const routesEnv = await analyzeSnippet(
      `
import { findUserById } from "./dao";
export function handleRequest(req, db) {
  const id = req.query.id;
  return findUserById(id, db);
}`,
      { originalName: "routes.js", filename: "routes.js", relativePath: "src/routes.js" }
    );

    const repo = buildRepositoryIndex({ files: [daoEnv, routesEnv] });
    const inter = repo.taintAnalysis.findings.filter((f) => f.scope === "interprocedural" && f.status === "confirmed");
    assert.strictEqual(inter.length, 1, `Expected 1 confirmed cross-file finding, got ${JSON.stringify(repo.taintAnalysis.findings)}`);
    assert.strictEqual(inter[0].sinkCategory, "sql_injection");
    assert.strictEqual(inter[0].cwe, "CWE-89");
    assert.ok(inter[0].propagationPath.some((s) => s.relativePath === "src/routes.js"), "Expected caller path step");
    assert.ok(inter[0].propagationPath.some((s) => s.relativePath === "src/dao.js"), "Expected callee path step");
  });

  await runAsyncTest("Cross-file sanitizer before callee & wrapper sanitizer return mark flows as sanitized", async () => {
    const sanEnv = await analyzeSnippet(
      `
export function parseSafeId(raw) {
  return parseInt(raw, 10);
}`,
      { originalName: "sanitizers.js", filename: "sanitizers.js", relativePath: "src/sanitizers.js" }
    );
    const ctrlEnv = await analyzeSnippet(
      `
import { parseSafeId } from "./sanitizers";
export function showProfile(req, db) {
  const rawId = req.query.id;
  const cleanId = parseSafeId(rawId);
  db.query("SELECT * FROM profiles WHERE id = " + cleanId);
}`,
      { originalName: "controller.js", filename: "controller.js", relativePath: "src/controller.js" }
    );

    const repo = buildRepositoryIndex({ files: [sanEnv, ctrlEnv] });
    const activeConfirmed = repo.taintAnalysis.findings.filter((f) => f.status !== "sanitized");
    const sanitized = repo.taintAnalysis.findings.filter((f) => f.status === "sanitized" && f.isSanitized);
    assert.strictEqual(activeConfirmed.length, 0, "Sanitizer wrapper return must resolve potential taint to sanitized");
    assert.strictEqual(sanitized.length, 1, "Expected 1 resolved sanitized finding");
  });

  await runAsyncTest("Cross-file source getter return -> caller sink detects interprocedural vulnerability", async () => {
    const inputEnv = await analyzeSnippet(
      `
export function readQueryParam(req) {
  return req.query.cmd;
}`,
      { originalName: "input.js", filename: "input.js", relativePath: "src/input.js" }
    );
    const runnerEnv = await analyzeSnippet(
      `
import { readQueryParam } from "./input";
const { exec } = require("child_process");
export function executeAction(req) {
  const cmd = readQueryParam(req);
  exec(cmd);
}`,
      { originalName: "runner.js", filename: "runner.js", relativePath: "src/runner.js" }
    );

    const repo = buildRepositoryIndex({ files: [inputEnv, runnerEnv] });
    const interCmd = repo.taintAnalysis.findings.filter(
      (f) => f.scope === "interprocedural" && f.sinkCategory === "command_injection" && f.status === "confirmed"
    );
    assert.strictEqual(interCmd.length, 1, "Expected interprocedural command_injection via source-returning helper");
  });

  await runAsyncTest("Mutual recursion & call cycles terminate safely without infinite loops", async () => {
    const cycEnv = await analyzeSnippet(
      `
function ping(x, n, db) {
  if (n <= 0) {
    db.query("SELECT * FROM u WHERE id = " + x);
    return;
  }
  return pong(x, n - 1, db);
}
function pong(y, n, db) {
  return ping(y, n - 1, db);
}
function entry(req, db) {
  return ping(req.query.id, 3, db);
}`,
      { originalName: "cycle.js", filename: "cycle.js", relativePath: "cycle.js" }
    );

    const repo = buildRepositoryIndex({ files: [cycEnv] });
    assert.ok(repo.taintAnalysis.findings.some((f) => f.scope === "interprocedural" && f.sinkCategory === "sql_injection"));
  });

  await runAsyncTest("Ambiguous dynamic method targets do NOT fabricate confirmed interprocedural taint", async () => {
    const implA = await analyzeSnippet(
      `export class SafeRepo { save(val, db) { return val; } }`,
      { originalName: "safeRepo.js", filename: "safeRepo.js", relativePath: "src/safeRepo.js" }
    );
    const implB = await analyzeSnippet(
      `export class UnsafeRepo { save(val, db) { db.query(val); } }`,
      { originalName: "unsafeRepo.js", filename: "unsafeRepo.js", relativePath: "src/unsafeRepo.js" }
    );
    const caller = await analyzeSnippet(
      `
function handle(repo, req, db) {
  repo.save(req.query.q, db);
}`,
      { originalName: "caller.js", filename: "caller.js", relativePath: "src/caller.js" }
    );

    const repo = buildRepositoryIndex({ files: [implA, implB, caller] });
    const confirmed = repo.taintAnalysis.findings.filter((f) => f.status === "confirmed");
    assert.strictEqual(confirmed.length, 0, "Unresolved/ambiguous dynamic dispatch must never produce confirmed false positives");
  });

  await runAsyncTest("2-hop sanitizer wrapper chain preserves sanitized return status without potential downgrade", async () => {
    const hopEnv = await analyzeSnippet(
      `
function innerSanitize(raw) {
  return parseInt(raw, 10);
}
function outerWrap(raw) {
  return innerSanitize(raw);
}
export function handle(req, db) {
  const id = outerWrap(req.query.id);
  db.query("SELECT * FROM users WHERE id = " + id);
}`,
      { originalName: "two_hop.js", filename: "two_hop.js", relativePath: "src/two_hop.js" }
    );

    const repo = buildRepositoryIndex({ files: [hopEnv] });
    const active = repo.taintAnalysis.findings.filter((f) => f.status !== "sanitized");
    const sanitized = repo.taintAnalysis.findings.filter((f) => f.status === "sanitized");
    assert.strictEqual(active.length, 0, `2-hop sanitizer must not stay potential/confirmed, got ${JSON.stringify(active)}`);
    assert.strictEqual(sanitized.length, 1, "Expected 2-hop sanitizer to resolve flow to sanitized");
  });

  finish();
}

main();
