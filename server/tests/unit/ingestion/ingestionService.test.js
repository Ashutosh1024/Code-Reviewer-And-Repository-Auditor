/**
 * @file ingestionService.test.js
 * Unit tests for Task 4.1: Shared Repository Ingestion Foundation.
 */

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { createTestRunner } = require("../../helpers/testRunner");
const {
  MAX_REPO_FILES,
  MAX_FILE_BYTES,
  MAX_REPO_TOTAL_BYTES,
  IGNORED_DIRECTORY_NAMES,
  getIgnoredDirectoryMatch,
  stripCommonRootDirectory,
} = require("../../../src/config/supportedExtensions");
const {
  UPLOAD_DIR,
  IngestionError,
  extractProvidedRelativePaths,
  cleanupUploadedFiles,
  ingestFiles,
} = require("../../../src/services/ingestionService");

const META_DIR = path.join(UPLOAD_DIR, ".meta");
const { runAsyncTest: test, finish } = createTestRunner("Task 4.1 Ingestion Foundation Tests");

async function main() {
  console.log("=== Task 4.1: Shared Ingestion Foundation Unit Tests ===");
  const cleanupTargets = [];

  try {
    await test("Standardized Task 4.1 limits and ignored directories match specification", () => {
      assert.strictEqual(MAX_REPO_FILES, 50);
      assert.strictEqual(MAX_FILE_BYTES, 5 * 1024 * 1024);
      assert.strictEqual(MAX_REPO_TOTAL_BYTES, 50 * 1024 * 1024);
      for (const dir of [".git", "node_modules", "dist", ".next", "build", "vendor", "target", "__pycache__", ".venv"]) {
        assert.strictEqual(IGNORED_DIRECTORY_NAMES.has(dir), true, `Missing ignored dir ${dir}`);
        assert.strictEqual(getIgnoredDirectoryMatch(`${dir}/file.js`), dir);
        assert.strictEqual(getIgnoredDirectoryMatch(`apps/web/${dir}/nested.ts`), dir);
      }
      assert.strictEqual(getIgnoredDirectoryMatch("src/utils/builder.js"), null);
      assert.strictEqual(getIgnoredDirectoryMatch("package.json"), null);
    });

    await test("stripCommonRootDirectory strips single shared wrapper safely and refuses collisions", () => {
      assert.deepStrictEqual(
        stripCommonRootDirectory(["repo-main/package.json", "repo-main/src/index.ts"]),
        { paths: ["package.json", "src/index.ts"], strippedRoot: "repo-main" }
      );
      assert.deepStrictEqual(
        stripCommonRootDirectory(["src/index.ts", "package.json"]),
        { paths: ["src/index.ts", "package.json"], strippedRoot: null }
      );
      assert.deepStrictEqual(
        stripCommonRootDirectory(["index.ts"]),
        { paths: ["index.ts"], strippedRoot: null }
      );
      assert.deepStrictEqual(
        stripCommonRootDirectory(["wrapA/a.js", "wrapB/b.js"]),
        { paths: ["wrapA/a.js", "wrapB/b.js"], strippedRoot: null }
      );
      // Duplicate original entries stay distinct unless prefix differs
      assert.deepStrictEqual(
        stripCommonRootDirectory(["a/x.js", "b/x.js"]),
        { paths: ["a/x.js", "b/x.js"], strippedRoot: null }
      );
    });

    await test("extractProvidedRelativePaths handles array, JSON array string, single string, and null", () => {
      assert.deepStrictEqual(extractProvidedRelativePaths({ relativePaths: ["a.js", "b.js"] }), ["a.js", "b.js"]);
      assert.deepStrictEqual(extractProvidedRelativePaths({ relativePaths: '["src/a.js","src/b.js"]' }), ["src/a.js", "src/b.js"]);
      assert.deepStrictEqual(extractProvidedRelativePaths({ relativePaths: "src/single.js" }), ["src/single.js"]);
      assert.deepStrictEqual(extractProvidedRelativePaths({}), []);
    });

    await test("ingestFiles persists buffers, strips optional common root, filters ignored dirs, and preserves duplicates", async () => {
      const res = await ingestFiles({
        repositoryId: "unit-shared-repo",
        stripCommonRoot: true,
        entries: [
          { originalName: "index.js", candidatePath: "my-proj/src/a/index.js", buffer: Buffer.from("export const a = 1;\n") },
          { originalName: "index.js", candidatePath: "my-proj/src/b/index.js", buffer: Buffer.from("export const b = 2;\n") },
          { originalName: "dep.js", candidatePath: "my-proj/node_modules/pkg/dep.js", buffer: Buffer.from("module.exports = {};\n") },
          { originalName: "HEAD", candidatePath: "my-proj/.git/HEAD", buffer: Buffer.from("ref: refs/heads/main\n") },
        ],
      });

      res.files.forEach((f) => cleanupTargets.push(f.savedAs));

      assert.strictEqual(res.count, 2);
      assert.strictEqual(res.strippedRoot, "my-proj");
      assert.strictEqual(res.skippedCount, 2);
      assert.strictEqual(res.files[0].relativePath, "src/a/index.js");
      assert.strictEqual(res.files[1].relativePath, "src/b/index.js");
      assert.notStrictEqual(res.files[0].savedAs, res.files[1].savedAs);
      assert.strictEqual(res.skipped[0].reason, "ignored_directory");
    });

    await test("ingestFiles enforces 50-file limit, 5 MB file limit, 50 MB total limit, and atomic rollback", async () => {
      // Seed an earlier healthy batch that MUST survive later rollbacks
      const baseline = await ingestFiles({
        repositoryId: "baseline-keeper",
        entries: [{ originalName: "keep.js", candidatePath: "keep.js", buffer: Buffer.from("export const keep = true;\n") }],
      });
      baseline.files.forEach((f) => cleanupTargets.push(f.savedAs));
      const keepDiskPath = path.join(UPLOAD_DIR, baseline.files[0].savedAs);
      const keepMetaPath = path.join(META_DIR, `${baseline.files[0].savedAs}.json`);

      const beforeUploads = new Set(await fs.promises.readdir(UPLOAD_DIR));
      const beforeMeta = new Set(await fs.promises.readdir(META_DIR));

      // 1. Over 50 files
      const fiftyOne = Array.from({ length: 51 }, (_, i) => ({
        originalName: `f${i}.js`,
        candidatePath: `src/f${i}.js`,
        buffer: Buffer.from(`export const v${i} = ${i};\n`),
      }));
      await assert.rejects(
        () => ingestFiles({ repositoryId: "too-many", entries: fiftyOne }),
        (err) => err instanceof IngestionError && err.code === "LIMIT_FILE_COUNT"
      );

      // 2. Over 5 MB individual file
      await assert.rejects(
        () =>
          ingestFiles({
            repositoryId: "too-big-file",
            entries: [
              { originalName: "small.js", candidatePath: "small.js", buffer: Buffer.from("const ok = 1;\n") },
              { originalName: "big.js", candidatePath: "big.js", buffer: Buffer.alloc(MAX_FILE_BYTES + 1, 0x61) },
            ],
          }),
        (err) => err.code === "LIMIT_FILE_SIZE"
      );

      // 3. Over 50 MB aggregate repository content (11 files * 4.8 MB = 52.8 MB, each < 5 MB, total <= 50 files)
      const chunk = Buffer.alloc(Math.floor(4.8 * 1024 * 1024), 0x61);
      const elevenBig = Array.from({ length: 11 }, (_, i) => ({
        originalName: `chunk${i}.js`,
        candidatePath: `src/chunk${i}.js`,
        buffer: chunk,
      }));
      await assert.rejects(
        () => ingestFiles({ repositoryId: "too-big-repo", entries: elevenBig }),
        (err) => err.code === "LIMIT_REPO_TOTAL_SIZE"
      );

      // 4. Atomic rollback mid-persistence when one entry later throws during metadata write (e.g. malformed entry)
      await assert.rejects(
        () =>
          ingestFiles({
            repositoryId: "partial-fail",
            entries: [
              { originalName: "a.js", candidatePath: "a.js", buffer: Buffer.from("export const a = 1;\n") },
              { originalName: "b.js", candidatePath: "b.js" }, // invalid: neither buffer nor stagedPath
            ],
          }),
        (err) => err.code === "INVALID_UPLOAD_ENTRY"
      );

      // Baseline file & sidecar still intact; zero orphaned files or metadata left behind
      assert.strictEqual(fs.existsSync(keepDiskPath), true, "Baseline batch file must remain intact");
      assert.strictEqual(fs.existsSync(keepMetaPath), true, "Baseline batch metadata must remain intact");

      const afterUploads = await fs.promises.readdir(UPLOAD_DIR);
      const afterMeta = await fs.promises.readdir(META_DIR);
      assert.deepStrictEqual(afterUploads.filter((f) => !beforeUploads.has(f)), []);
      assert.deepStrictEqual(afterMeta.filter((f) => !beforeMeta.has(f)), []);
    });

    await test("ingestFiles supports skipUnsupported=true while defaulting strict rejection when false", async () => {
      await assert.rejects(
        () =>
          ingestFiles({
            entries: [{ originalName: "logo.png", candidatePath: "assets/logo.png", buffer: Buffer.from("png") }],
            skipUnsupported: false,
          }),
        (err) => err.code === "INVALID_FILE_TYPE"
      );

      const res = await ingestFiles({
        skipUnsupported: true,
        entries: [
          { originalName: "app.js", candidatePath: "src/app.js", buffer: Buffer.from("export const ok = 1;\n") },
          { originalName: "logo.png", candidatePath: "assets/logo.png", buffer: Buffer.from("png") },
        ],
      });
      res.files.forEach((f) => cleanupTargets.push(f.savedAs));
      assert.strictEqual(res.count, 1);
      assert.strictEqual(res.skippedCount, 1);
      assert.strictEqual(res.skipped[0].reason, "unsupported_extension");
      assert.strictEqual(res.skipped[0].extension, ".png");
    });

    await test("ingestFiles rejects ALL-ignored batches cleanly with NO_VALID_FILES", async () => {
      await assert.rejects(
        () =>
          ingestFiles({
            entries: [
              { originalName: "dep.js", candidatePath: "node_modules/x/dep.js", buffer: Buffer.from("x") },
              { originalName: "bundle.js", candidatePath: "dist/bundle.js", buffer: Buffer.from("y") },
            ],
          }),
        (err) => err.code === "NO_VALID_FILES"
      );
    });
  } finally {
    await cleanupUploadedFiles(cleanupTargets);
  }

  finish("Task 4.1 Ingestion Foundation Tests Finished");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
