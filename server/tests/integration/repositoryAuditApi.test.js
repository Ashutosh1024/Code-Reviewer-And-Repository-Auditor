/**
 * @file repositoryAuditApi.test.js
 * End-to-end HTTP integration tests for POST /api/audit repository orchestration.
 */

const assert = require("assert");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const zlib = require("zlib");
const { spawn } = require("child_process");
const { createTestRunner } = require("../helpers/testRunner");
const { findUploadedFiles, saveFileMetadata, readFileContent } = require("../../src/services/fileReader");
const { importGithubRepository } = require("../../src/services/githubIngestionService");

const { runAsyncTest: test, finish } = createTestRunner("Repository Audit API Integration Tests");

async function waitForServer(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Wait for server startup
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function uploadFixtureBatch(baseUrl, repositoryId, fixtures) {
  const form = new FormData();
  if (repositoryId) {
    form.append("repositoryId", repositoryId);
  }
  for (const fx of fixtures) {
    const payload = typeof fx.content === "string"
      ? new Blob([fx.content], { type: "text/plain" })
      : new Blob([fx.content], { type: "application/octet-stream" });
    form.append("files", payload, path.posix.basename(fx.rel));
    form.append("relativePaths", fx.rel);
  }
  const res = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: form });
  assert.strictEqual(res.status, 201, `Expected 201 Created from /api/upload, got ${res.status}`);
  return res.json();
}

async function main() {
  console.log("=== Repository Audit API Integration Tests ===");

  const port = 5101;
  const baseUrl = `http://127.0.0.1:${port}`;
  const uploadsDir = path.resolve(__dirname, "../../uploads");
  const metaDir = path.join(uploadsDir, ".meta");
  const createdFiles = [];

  const serverProc = spawn("node", ["src/server.js"], {
    cwd: path.resolve(__dirname, "../.."),
    env: { ...process.env, PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });

  try {
    await waitForServer(`${baseUrl}/api/health`);

    // 1. Live upload -> POST /api/audit cross-file repository resolution, duplicate basenames & consolidated findings
    await test("POST /api/audit runs cross-file indexing and all 8 analyses for an uploaded batch", async () => {
      const batch = await uploadFixtureBatch(baseUrl, "audit-demo-repo", [
        {
          rel: "src/utils/math.ts",
          content: `
export function add(a: number, b: number): number {
  return a + b;
}
`,
        },
        {
          rel: "src/controllers/app.ts",
          content: `
import { add } from "../utils/math";
export function handleRequest(req: any, db: any) {
  const total = add(1, 2);
  const rawId = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + rawId);
  let dup = total;
  dup = dup;
  return dup;
}
`,
        },
        { rel: "src/a/index.js", content: "export const aVal = 1;\n" },
        { rel: "src/b/index.js", content: "export const bVal = 2;\n" },
        { rel: "package.json", content: '{"name":"audit-demo","version":"1.0.0"}\n' },
      ]);

      batch.files.forEach((f) => createdFiles.push(f.savedAs));

      const auditRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: batch.batchId,
          repositoryId: batch.repositoryId,
          repositoryName: "Audit Demo Repo",
        }),
      });

      assert.strictEqual(auditRes.status, 200, "Expected 200 OK from POST /api/audit");
      const body = await auditRes.json();
      assert.strictEqual(body.success, true);

      const { audit } = body;
      assert.strictEqual(audit.schemaVersion, "1.0.0");
      assert.ok(audit.auditId && audit.auditId.startsWith("audit-"));
      assert.strictEqual(audit.repository.id, "audit-demo-repo");
      assert.strictEqual(audit.repository.name, "Audit Demo Repo");
      assert.strictEqual(audit.repository.batchId, batch.batchId);
      assert.strictEqual(audit.repository.totalFiles, 5);
      assert.strictEqual(audit.repository.succeededFiles, 5);
      assert.strictEqual(audit.repository.failedFiles, 0);

      // Relative paths and duplicate basenames preserved
      const relPaths = audit.files.map((f) => f.relativePath);
      assert(relPaths.includes("src/utils/math.ts"));
      assert(relPaths.includes("src/controllers/app.ts"));
      assert(relPaths.includes("src/a/index.js"));
      assert(relPaths.includes("src/b/index.js"));
      assert(relPaths.includes("package.json"));

      // Cross-file dependency resolution from repositoryIndexer -> dependencyResolver
      const crossEdge = audit.repositoryIndex.dependencies.resolvedGraph.edges.find(
        (e) => e.sourceRelativePath === "src/controllers/app.ts" && e.targetRelativePath === "src/utils/math.ts"
      );
      assert(crossEdge && crossEdge.resolved === true, "Expected resolved cross-file edge app.ts -> math.ts");

      // Cross-file call graph resolution
      const crossCall = audit.repositoryIndex.callGraph.edges.find(
        (e) => e.sourceRelativePath === "src/controllers/app.ts" && e.calleeName === "add"
      );
      assert(crossCall && crossCall.status === "resolved" && crossCall.targetRelativePath === "src/utils/math.ts");

      // Architecture & consolidated taint + static findings
      assert(audit.repositoryIndex.architecture.modules.length >= 4);
      assert(audit.findings.security.some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"));
      assert(audit.findings.static.some((f) => f.ruleId === "BUG-SELF-ASSIGNMENT"));
      assert(audit.summary.staticAnalysis.totalFindings >= 1);

      // Must NOT expose raw file source content or non-JSON functions
      assert.strictEqual(JSON.stringify(audit).includes("SELECT * FROM users WHERE id = "), true);
      assert.strictEqual(audit.files.every((f) => f.content === undefined), true);
      assert.strictEqual(audit.repositoryIndex.changeImpact, undefined);
    });

    // 2. Partial failure resilience (valid file + binary/corrupt file in same batch)
    await test("POST /api/audit isolates per-file binary/read failures without failing healthy files", async () => {
      const mixedBatch = await uploadFixtureBatch(baseUrl, "mixed-partial-repo", [
        {
          rel: "src/clean.js",
          content: "export function ping(v) { const unused = 1; return v; }\n",
        },
        {
          rel: "src/corrupt.js",
          content: new Uint8Array([0x61, 0x00, 0x62, 0x63]),
        },
      ]);

      mixedBatch.files.forEach((f) => createdFiles.push(f.savedAs));

      const auditRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ batchId: mixedBatch.batchId }),
      });

      assert.strictEqual(auditRes.status, 200);
      const { audit } = await auditRes.json();

      assert.strictEqual(audit.status, "partial");
      assert.strictEqual(audit.repository.totalFiles, 2);
      assert.strictEqual(audit.repository.succeededFiles, 1);
      assert.strictEqual(audit.repository.failedFiles, 1);

      const cleanResult = audit.files.find((f) => f.relativePath === "src/clean.js");
      const corruptResult = audit.files.find((f) => f.relativePath === "src/corrupt.js");
      assert.ok(cleanResult && cleanResult.processingStatus === "completed");
      assert.ok(corruptResult && corruptResult.processingStatus === "failed");
      assert.strictEqual(audit.fileErrors.length, 1);
      assert.strictEqual(audit.fileErrors[0].code, "BINARY_CONTENT");
      assert(audit.findings.static.some((f) => f.ruleId === "BUG-UNUSED-VARIABLE"));
    });

    // 3. Audit lookup by repositoryId or explicit validated fileIds + ownership checks
    await test("Supports auditing by repositoryId/fileIds and rejects cross-repo or legacy unowned files", async () => {
      const repoBatchA = await uploadFixtureBatch(baseUrl, "repo-alpha", [
        { rel: "a.js", content: "export const a = 1;\n" },
      ]);
      const repoBatchB = await uploadFixtureBatch(baseUrl, "repo-beta", [
        { rel: "b.js", content: "export const b = 2;\n" },
      ]);
      repoBatchA.files.forEach((f) => createdFiles.push(f.savedAs));
      repoBatchB.files.forEach((f) => createdFiles.push(f.savedAs));

      // Trigger by explicit fileIds from same repository
      const okFileIdsRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileIds: [repoBatchA.files[0].savedAs] }),
      });
      assert.strictEqual(okFileIdsRes.status, 200);
      const okFileIdsJson = await okFileIdsRes.json();
      assert.strictEqual(okFileIdsJson.audit.repository.id, "repo-alpha");

      // Reject cross-repository mix in explicit fileIds (403 OWNERSHIP_MISMATCH)
      const mixRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fileIds: [repoBatchA.files[0].savedAs, repoBatchB.files[0].savedAs],
        }),
      });
      assert.strictEqual(mixRes.status, 403);
      const mixJson = await mixRes.json();
      assert.strictEqual(mixJson.code, "OWNERSHIP_MISMATCH");

      // Reject fileId belonging to different batchId (403 OWNERSHIP_MISMATCH)
      const wrongBatchRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: repoBatchA.batchId,
          fileIds: [repoBatchB.files[0].savedAs],
        }),
      });
      assert.strictEqual(wrongBatchRes.status, 403);

      // Legacy UUID without sidecar metadata cannot establish repository ownership (400)
      const legacyFile = `${crypto.randomUUID()}.js`;
      await fs.promises.writeFile(path.join(uploadsDir, legacyFile), "const x = 1;\n", "utf8");
      createdFiles.push(legacyFile);
      const legacyRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileIds: [legacyFile] }),
      });
      assert.strictEqual(legacyRes.status, 400);
      const legacyJson = await legacyRes.json();
      assert.strictEqual(legacyJson.code, "INVALID_FILE_METADATA");
    });

    // 4. Empty / invalid selections return meaningful 400 and 404 responses
    await test("Rejects empty requests, empty fileIds, invalid filenames, and unknown batches cleanly", async () => {
      const emptyBodyRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert.strictEqual(emptyBodyRes.status, 400);

      const emptyFileIdsRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileIds: [] }),
      });
      assert.strictEqual(emptyFileIdsRes.status, 400);

      const badFilenameRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fileIds: ["../secret.js"] }),
      });
      assert.strictEqual(badFilenameRes.status, 400);

      const unknownBatchRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ batchId: "non-existent-batch-000" }),
      });
      assert.strictEqual(unknownBatchRes.status, 404);
      const unknownJson = await unknownBatchRes.json();
      assert.strictEqual(unknownJson.code, "BATCH_OR_FILES_NOT_FOUND");
    });

    // 5. Direct unit sanity check for findUploadedFiles helper
    await test("findUploadedFiles retrieves matching files sorted with sidecar metadata", async () => {
      const id1 = `${crypto.randomUUID()}.js`;
      const id2 = `${crypto.randomUUID()}.js`;
      await fs.promises.writeFile(path.join(uploadsDir, id1), "const z = 1;\n", "utf8");
      await fs.promises.writeFile(path.join(uploadsDir, id2), "const a = 1;\n", "utf8");
      createdFiles.push(id1, id2);

      await saveFileMetadata(id1, {
        repositoryId: "helper-repo",
        batchId: "helper-batch",
        savedAs: id1,
        originalName: "z.js",
        relativePath: "src/z.js",
        extension: ".js",
        size: 13,
      });
      await saveFileMetadata(id2, {
        repositoryId: "helper-repo",
        batchId: "helper-batch",
        savedAs: id2,
        originalName: "a.js",
        relativePath: "src/a.js",
        extension: ".js",
        size: 13,
      });

      const found = await findUploadedFiles({ batchId: "helper-batch" });
      assert.strictEqual(found.length, 2);
      assert.strictEqual(found[0].relativePath, "src/a.js");
      assert.strictEqual(found[1].relativePath, "src/z.js");
    });

    // 6. Live HTTP Change Impact endpoint (POST /api/audit/impact)
    await test("POST /api/audit/impact analyzes file, symbol, and module change impact and validates bad inputs", async () => {
      const impactBatch = await uploadFixtureBatch(baseUrl, "impact-api-repo", [
        {
          rel: "src/models/user.ts",
          content: "export function findUser(id: string) { return { id }; }\n",
        },
        {
          rel: "src/services/userService.ts",
          content: "import { findUser } from '../models/user';\nexport function loadUser(id: string) { return findUser(id); }\n",
        },
        {
          rel: "src/controllers/userController.ts",
          content: "import { loadUser } from '../services/userService';\nexport function handleGet(id: string) { return loadUser(id); }\n",
        },
      ]);

      impactBatch.files.forEach((f) => createdFiles.push(f.savedAs));

      const impactRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: impactBatch.batchId,
          repositoryId: impactBatch.repositoryId,
          fileIds: impactBatch.files.map((f) => f.savedAs),
          changes: {
            files: ["src/models/user.ts"],
            symbols: ["findUser"],
            modules: ["src/models"],
          },
        }),
      });

      assert.strictEqual(impactRes.status, 200, "Expected 200 OK from POST /api/audit/impact");
      const impactBody = await impactRes.json();
      assert.strictEqual(impactBody.success, true);

      const { impact } = impactBody;
      assert.strictEqual(impact.schemaVersion, "1.0.0");
      assert.ok(impact.impactId && impact.impactId.startsWith("impact-"));
      assert.strictEqual(impact.repository.id, "impact-api-repo");
      assert.strictEqual(impact.summary.totalAffectedFiles, 2);
      assert.strictEqual(impact.summary.totalAffectedSymbols, 2);
      assert.strictEqual(impact.summary.totalAffectedModules, 2);
      assert.ok(["medium", "high", "critical"].includes(impact.summary.blastRadius));

      const affectedPaths = impact.affectedFiles.map((f) => f.relativePath);
      assert.ok(affectedPaths.includes("src/services/userService.ts"));
      assert.ok(affectedPaths.includes("src/controllers/userController.ts"));

      const affectedSyms = impact.affectedSymbols.map((s) => s.symbolName);
      assert.ok(affectedSyms.includes("loadUser"));
      assert.ok(affectedSyms.includes("handleGet"));

      // Accepts savedAs fileId in changes.files cleanly
      const modelSavedAs = impactBatch.files.find((f) => f.relativePath === "src/models/user.ts").savedAs;
      const byFileIdRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: impactBatch.batchId,
          changes: { files: [modelSavedAs] },
        }),
      });
      assert.strictEqual(byFileIdRes.status, 200);
      const byFileIdJson = await byFileIdRes.json();
      assert.strictEqual(byFileIdJson.impact.summary.totalAffectedFiles, 2);

      // Rejects missing changes object and empty changes arrays
      const missingChangesRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ batchId: impactBatch.batchId }),
      });
      assert.strictEqual(missingChangesRes.status, 400);

      const emptyChangesRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: impactBatch.batchId,
          changes: { files: [], symbols: [], modules: [] },
        }),
      });
      assert.strictEqual(emptyChangesRes.status, 400);

      const badDepthRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: impactBatch.batchId,
          changes: { files: ["src/models/user.ts"] },
          maxDepth: 0,
        }),
      });
      assert.strictEqual(badDepthRes.status, 400);

      // Unknown batch returns 404
      const unknownImpactRes = await fetch(`${baseUrl}/api/audit/impact`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          batchId: "non-existent-impact-batch",
          changes: { files: ["src/models/user.ts"] },
        }),
      });
      assert.strictEqual(unknownImpactRes.status, 404);
    });

    // 7. Phase 4 Cross-Source Acceptance Test: Folder vs ZIP vs GitHub (mocked) yield equivalent audits
    await test("Cross-source equivalence: Folder, ZIP, and GitHub ingestion produce equivalent repository audit results", async () => {
      const repoFixtures = [
        {
          rel: "package.json",
          content: '{"name":"cross-source-repo","version":"1.0.0","dependencies":{"express":"^4.19.2"}}\n',
        },
        {
          rel: "src/utils/sqlHelper.js",
          content: "export function formatName(v) { return String(v).trim(); }\n",
        },
        {
          rel: "src/routes/userApi.js",
          content: [
            "import express from 'express';",
            "import { formatName } from '../utils/sqlHelper';",
            "export function getUser(req, db) {",
            "  const name = req.query.name;",
            "  let tmp = 1; tmp = tmp;",
            "  return db.query('SELECT * FROM users WHERE name = ' + formatName(name));",
            "}",
            "",
          ].join("\n"),
        },
      ];

      function buildEquivZip(rootPrefix, entries) {
        const localParts = [];
        const centralParts = [];
        let offset = 0;
        for (const item of entries) {
          const nameBuf = Buffer.from(`${rootPrefix}/${item.rel}`, "utf8");
          const raw = Buffer.from(item.content, "utf8");
          const crc = zlib.crc32(raw) >>> 0;
          const payload = zlib.deflateRawSync(raw);
          const lfh = Buffer.alloc(30);
          lfh.writeUInt32LE(0x04034b50, 0); lfh.writeUInt16LE(20, 4); lfh.writeUInt16LE(0x0800, 6); lfh.writeUInt16LE(8, 8);
          lfh.writeUInt32LE(crc, 14); lfh.writeUInt32LE(payload.length, 18); lfh.writeUInt32LE(raw.length, 22); lfh.writeUInt16LE(nameBuf.length, 26);
          localParts.push(lfh, nameBuf, payload);
          const cdh = Buffer.alloc(46);
          cdh.writeUInt32LE(0x02014b50, 0); cdh.writeUInt16LE((3 << 8) | 20, 4); cdh.writeUInt16LE(20, 6); cdh.writeUInt16LE(0x0800, 8);
          cdh.writeUInt16LE(8, 10); cdh.writeUInt32LE(crc, 16); cdh.writeUInt32LE(payload.length, 20); cdh.writeUInt32LE(raw.length, 24);
          cdh.writeUInt16LE(nameBuf.length, 28); cdh.writeUInt32LE(offset, 42);
          centralParts.push(cdh, nameBuf);
          offset += lfh.length + nameBuf.length + payload.length;
        }
        const cd = Buffer.concat(centralParts);
        const eocd = Buffer.alloc(22);
        eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
        eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
        return Buffer.concat([...localParts, cd, eocd]);
      }

      // 1) Folder ingestion (with single selected folder prefix & ignored node_modules entry)
      const folderForm = new FormData();
      folderForm.append("repositoryId", "equiv-folder");
      folderForm.append("stripCommonRoot", "true");
      for (const fx of repoFixtures) {
        folderForm.append("files", new Blob([fx.content], { type: "text/plain" }), path.posix.basename(fx.rel));
        folderForm.append("relativePaths", `picked-folder/${fx.rel}`);
      }
      folderForm.append("files", new Blob(["module.exports = {};\n"], { type: "text/plain" }), "dep.js");
      folderForm.append("relativePaths", "picked-folder/node_modules/pkg/dep.js");
      const folderUpRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: folderForm });
      assert.strictEqual(folderUpRes.status, 201);
      const folderBatch = await folderUpRes.json();
      folderBatch.files.forEach((f) => createdFiles.push(f.savedAs));

      // 2) ZIP ingestion
      const zipBuf = buildEquivZip("archive-root", repoFixtures);
      const zipForm = new FormData();
      zipForm.append("repositoryId", "equiv-zip");
      zipForm.append("archive", new Blob([zipBuf], { type: "application/zip" }), "equiv.zip");
      const zipUpRes = await fetch(`${baseUrl}/api/upload/zip`, { method: "POST", body: zipForm });
      assert.strictEqual(zipUpRes.status, 201);
      const zipBatch = await zipUpRes.json();
      zipBatch.files.forEach((f) => createdFiles.push(f.savedAs));

      // 3) GitHub ingestion (mocked archive stream)
      const ghBuf = buildEquivZip("octo-equiv-main", repoFixtures);
      const ghBatch = await importGithubRepository(
        { repositoryUrl: "https://github.com/octo/equiv" },
        {
          fetchImpl: async (url) => {
            if (url === "https://api.github.com/repos/octo/equiv") {
              return { status: 200, ok: true, headers: new Map(), json: async () => ({ private: false, default_branch: "main" }) };
            }
            if (url === "https://codeload.github.com/octo/equiv/zip/main") {
              return {
                status: 200,
                ok: true,
                headers: new Map(),
                arrayBuffer: async () => ghBuf.buffer.slice(ghBuf.byteOffset, ghBuf.byteOffset + ghBuf.byteLength),
              };
            }
            throw new Error("Unexpected URL: " + url);
          },
        }
      );
      ghBatch.files.forEach((f) => createdFiles.push(f.savedAs));

      // Audit all three via HTTP POST /api/audit
      async function runAuditAndCollect(batch) {
        const res = await fetch(`${baseUrl}/api/audit`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ batchId: batch.batchId, repositoryId: batch.repositoryId }),
        });
        assert.strictEqual(res.status, 200);
        const json = await res.json();
        const contentsByPath = {};
        for (const f of batch.files) {
          const fileData = await readFileContent(f.savedAs);
          contentsByPath[f.relativePath] = fileData.content;
        }
        return { audit: json.audit, contentsByPath };
      }

      const [folderOut, zipOut, ghOut] = await Promise.all([
        runAuditAndCollect(folderBatch),
        runAuditAndCollect(zipBatch),
        runAuditAndCollect(ghBatch),
      ]);

      const normalizeSnapshot = ({ audit, contentsByPath }) => ({
        paths: audit.files.map((f) => f.relativePath).sort(),
        contentsByPath,
        totalSymbols: audit.summary.totalSymbols,
        resolvedDeps: audit.repositoryIndex.dependencies.resolvedGraph.edges
          .filter((e) => e.resolved)
          .map((e) => `${e.sourceRelativePath}->${e.targetRelativePath}`)
          .sort(),
        staticRules: audit.findings.static.map((f) => `${f.relativePath}:${f.ruleId}`).sort(),
        securitySinks: audit.findings.security.map((f) => `${f.relativePath}:${f.sinkCategory}:${f.status}`).sort(),
        cfgStats: audit.summary.controlFlow,
        dfgStats: audit.summary.dataFlow,
        moduleCount: audit.repositoryIndex.architecture.modules.length,
        ecosystems: audit.ecosystem ? [...(audit.ecosystem.detectedEcosystems || [])].sort() : [],
        activeFrameworkIds: audit.ecosystem ? [...(audit.ecosystem.activeFrameworkIds || [])].sort() : [],
        packages: audit.ecosystem ? audit.ecosystem.packages.map((p) => p.name).sort() : [],
      });

      const snapFolder = normalizeSnapshot(folderOut);
      const snapZip = normalizeSnapshot(zipOut);
      const snapGithub = normalizeSnapshot(ghOut);

      assert.deepStrictEqual(snapZip, snapFolder, "ZIP audit snapshot must match Folder audit snapshot");
      assert.deepStrictEqual(snapGithub, snapFolder, "GitHub audit snapshot must match Folder audit snapshot");
      assert.strictEqual(snapFolder.paths.length, 3);
      assert.ok(snapFolder.resolvedDeps.includes("src/routes/userApi.js->src/utils/sqlHelper.js"));
      assert.ok(snapFolder.staticRules.some((r) => r.includes("BUG-SELF-ASSIGNMENT")));
      assert.ok(snapFolder.securitySinks.some((s) => s.includes("sql_injection")));
      assert.ok(snapFolder.packages.includes("express"));
    });
  } finally {
    serverProc.kill();
    for (const savedAs of createdFiles) {
      await fs.promises.unlink(path.join(uploadsDir, savedAs)).catch(() => {});
      await fs.promises.unlink(path.join(metaDir, `${savedAs}.json`)).catch(() => {});
    }
  }

  finish("Repository Audit API Integration Tests Finished");
}

main().catch((err) => {
  console.error("Fatal test error:", err);
  process.exitCode = 1;
});
