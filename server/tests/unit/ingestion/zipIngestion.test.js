/**
 * @file zipIngestion.test.js
 * Comprehensive unit & security tests for Task 4.2: Streaming ZIP Repository Ingestion.
 */

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const { createTestRunner } = require("../../helpers/testRunner");
const { MAX_ZIP_BYTES, MAX_ZIP_ENTRIES } = require("../../../src/config/supportedExtensions");
const { UPLOAD_DIR, cleanupUploadedFiles } = require("../../../src/services/ingestionService");
const { ingestZipArchive } = require("../../../src/services/zipIngestionService");

const META_DIR = path.join(UPLOAD_DIR, ".meta");
const { runAsyncTest: test, finish } = createTestRunner("Task 4.2 ZIP Ingestion Tests");

/**
 * Minimal PKZIP archive builder using Node core `zlib` so security tests can craft
 * arbitrary entry headers (../ traversal, drive letters, UNC, Unix symlinks, ratio bombs, duplicates).
 */
function buildZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const item of entries) {
    const nameBuf = Buffer.from(item.name, "utf8");
    const rawData = Buffer.isBuffer(item.data) ? item.data : Buffer.from(item.data || "", "utf8");
    const crc = zlib.crc32(rawData) >>> 0;
    const method = item.compress === false ? 0 : 8;
    const payload = method === 8 ? zlib.deflateRawSync(rawData) : rawData;
    const flags = 0x0800; // UTF-8 filename flag
    const extAttrs = item.externalFileAttributes !== undefined ? item.externalFileAttributes >>> 0 : 0;
    const versionMadeBy = item.versionMadeBy !== undefined ? item.versionMadeBy : (3 << 8) | 20;

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBuf, payload);

    // Central Directory Header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(versionMadeBy, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(extAttrs, 38);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

async function main() {
  console.log("=== Task 4.2: ZIP Repository Ingestion Unit Tests ===");
  const tempWorkDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "zip-test-work-"));
  const createdSavedAs = [];

  async function writeTempZip(name, buf) {
    const p = path.join(tempWorkDir, name);
    await fs.promises.writeFile(p, buf);
    return p;
  }

  try {
    await test("Valid ZIP extracts nested files cleanly, strips single root wrapper, skips ignored/unsupported/nested/symlinks/special files", async () => {
      const zipBuf = buildZipBuffer([
        { name: "demo-repo/", data: Buffer.alloc(0), compress: false },
        { name: "demo-repo/package.json", data: '{"name":"demo-repo","version":"1.0.0"}\n' },
        { name: "demo-repo/src/a/index.js", data: "export const a = 1;\n" },
        { name: "demo-repo/src/b/index.js", data: "export const b = 2;\n" },
        { name: "demo-repo/node_modules/pkg/index.js", data: "module.exports = {};\n" },
        { name: "demo-repo/.git/config", data: "[core]\n" },
        { name: "demo-repo/assets/logo.png", data: "png-bytes" },
        { name: "demo-repo/nested.zip", data: "PK\x03\x04dummy" },
        { name: "demo-repo/link.js", data: "/etc/passwd", externalFileAttributes: (0o120777 << 16) >>> 0 },
        { name: "demo-repo/pipe.js", data: "", externalFileAttributes: (0o010600 << 16) >>> 0 },
      ]);
      const zipPath = await writeTempZip("valid.zip", zipBuf);

      const res = await ingestZipArchive({ zipPath, repositoryId: "zip-valid-repo", deleteSourceZip: true });
      res.files.forEach((f) => createdSavedAs.push(f.savedAs));

      assert.strictEqual(fs.existsSync(zipPath), false, "deleteSourceZip=true must delete temp ZIP");
      assert.strictEqual(res.count, 3);
      assert.strictEqual(res.strippedRoot, "demo-repo");
      assert.deepStrictEqual(
        res.files.map((f) => f.relativePath).sort(),
        ["package.json", "src/a/index.js", "src/b/index.js"]
      );
      const reasons = res.skipped.map((s) => s.reason);
      assert.ok(reasons.includes("ignored_directory"));
      assert.ok(reasons.includes("unsupported_extension"));
      assert.ok(reasons.includes("nested_archive"));
      assert.ok(reasons.includes("symlink"));
      assert.ok(reasons.includes("special_file"));
      assert.strictEqual(res.archiveStats.scannedEntries, 10);
    });

    await test("Rejects empty and malformed ZIP archives cleanly", async () => {
      const emptyPath = await writeTempZip("empty.zip", Buffer.alloc(0));
      await assert.rejects(() => ingestZipArchive({ zipPath: emptyPath }), (e) => e.code === "INVALID_ARCHIVE");

      const corruptPath = await writeTempZip("corrupt.zip", Buffer.from("not-a-zip-archive"));
      await assert.rejects(() => ingestZipArchive({ zipPath: corruptPath }), (e) => e.code === "INVALID_ARCHIVE");
    });

    await test("Rejects ZIP Slip, absolute POSIX paths, Windows drive paths, UNC paths, and duplicate normalized paths with zero leaks", async () => {
      const beforeUploads = new Set(await fs.promises.readdir(UPLOAD_DIR));
      const beforeMeta = new Set(await fs.promises.readdir(META_DIR).catch(() => []));

      const unsafeCases = [
        { label: "zip-slip", entryPath: "../../evil.js", expectedCode: "INVALID_RELATIVE_PATH" },
        { label: "nested-traversal", entryPath: "repo/src/../../secret.js", expectedCode: "INVALID_RELATIVE_PATH" },
        { label: "abs-posix", entryPath: "/etc/passwd.js", expectedCode: "INVALID_RELATIVE_PATH" },
        { label: "win-drive", entryPath: "C:\\Windows\\system.js", expectedCode: "INVALID_RELATIVE_PATH" },
        { label: "unc-path", entryPath: "\\\\server\\share\\file.js", expectedCode: "INVALID_RELATIVE_PATH" },
      ];

      for (const tc of unsafeCases) {
        const zp = await writeTempZip(`${tc.label}.zip`, buildZipBuffer([
          { name: "repo/ok.js", data: "const ok = 1;\n" },
          { name: tc.entryPath, data: "const evil = 1;\n" },
        ]));
        await assert.rejects(
          () => ingestZipArchive({ zipPath: zp, deleteSourceZip: true }),
          (e) => e.code === tc.expectedCode,
          `Expected ${tc.expectedCode} for ${tc.label}`
        );
      }

      const dupZp = await writeTempZip("dup.zip", buildZipBuffer([
        { name: "src/a.js", data: "const a1 = 1;\n" },
        { name: "src/./a.js", data: "const a2 = 2;\n" },
      ]));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: dupZp, deleteSourceZip: true }),
        (e) => e.code === "DUPLICATE_ARCHIVE_PATH"
      );

      assert.deepStrictEqual((await fs.promises.readdir(UPLOAD_DIR)).filter((f) => !beforeUploads.has(f)), []);
      assert.deepStrictEqual((await fs.promises.readdir(META_DIR).catch(() => [])).filter((f) => !beforeMeta.has(f)), []);
    });

    await test("Enforces MAX_ZIP_ENTRIES (500), MAX_REPO_FILES (50), MAX_ZIP_BYTES (25 MB), MAX_FILE_BYTES (5 MB), aggregate 50 MB, and 100:1 compression ratio bomb guard", async () => {
      // 1. Over 500 scanned entries
      const manyEntries = Array.from({ length: MAX_ZIP_ENTRIES + 1 }, (_, i) => ({
        name: `ignored/.git/obj${i}.txt`,
        data: "x",
        compress: false,
      }));
      const tooManyEntriesZip = await writeTempZip("501-entries.zip", buildZipBuffer(manyEntries));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: tooManyEntriesZip }),
        (e) => e.code === "ZIP_TOO_MANY_ENTRIES"
      );

      // 2. Over 50 analyzable files
      const fiftyOneCode = Array.from({ length: 51 }, (_, i) => ({
        name: `repo/f${i}.js`,
        data: `export const f${i} = ${i};\n`,
      }));
      const zip51 = await writeTempZip("51-files.zip", buildZipBuffer(fiftyOneCode));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: zip51 }),
        (e) => e.code === "LIMIT_FILE_COUNT"
      );

      // 3. Single uncompressed entry > 5 MB
      const bigEntryZip = await writeTempZip("over-5mb-entry.zip", buildZipBuffer([
        { name: "big.js", data: Buffer.alloc(5 * 1024 * 1024 + 64, 0x61), compress: false },
      ]));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: bigEntryZip }),
        (e) => e.code === "LIMIT_FILE_SIZE"
      );

      // 4. Compression ratio bomb (> 100:1 above threshold, e.g., 256 KB zeros compressed < 1 KB -> ~500:1 ratio)
      const bombZip = await writeTempZip("ratio-bomb.zip", buildZipBuffer([
        { name: "bomb.txt", data: Buffer.alloc(256 * 1024, 0x41), compress: true },
      ]));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: bombZip }),
        (e) => e.code === "ZIP_BOMB_DETECTED"
      );

      // 5. Aggregate > 50 MB uncompressed across 11 uncompressed entries (~4.8 MB each) inside a ZIP? Or compressed < 25 MB:
      // Use moderately compressible varied-line pattern (~60:1 ratio) across 11 files of 4.8 MB each -> compressed ~1 MB, uncompressed ~52.8 MB!
      const pattern = Buffer.from(Array.from({ length: 200 }, (_, i) => String.fromCharCode(65 + (i % 26))).join("") + "\n");
      // Actually use incompressible pseudo-random bytes per ~16-byte? Wait: if ratio must stay <= 100:1 and total ZIP < 25 MB:
      // 11 files * 4.7 MB where compressedSize is ~0.5 MB each (~9:1 ratio -> 5.5 MB ZIP!) satisfies ratio << 100:1, ZIP << 25 MB, file < 5 MB, total = 51.7 MB > 50 MB!
      const variedBlock = Buffer.alloc(4.7 * 1024 * 1024);
      for (let i = 0; i < variedBlock.length; i++) {
        variedBlock[i] = 97 + ((i * 31 + (i >> 8)) % 26);
      }
      const elevenEntries = Array.from({ length: 11 }, (_, i) => ({
        name: `src/part${i}.js`,
        data: variedBlock,
        compress: true,
      }));
      const totalOverZip = await writeTempZip("total-over-50mb.zip", buildZipBuffer(elevenEntries));
      await assert.rejects(
        () => ingestZipArchive({ zipPath: totalOverZip }),
        (e) => e.code === "LIMIT_REPO_TOTAL_SIZE"
      );

      // 6. Compressed archive > 25 MB limit
      const over25MbPath = path.join(tempWorkDir, "over-25mb.zip");
      const fh = await fs.promises.open(over25MbPath, "w");
      await fh.truncate(MAX_ZIP_BYTES + 1024);
      await fh.close();
      await assert.rejects(
        () => ingestZipArchive({ zipPath: over25MbPath }),
        (e) => e.code === "LIMIT_ZIP_SIZE"
      );
    });
  } finally {
    await cleanupUploadedFiles(createdSavedAs);
    await fs.promises.rm(tempWorkDir, { recursive: true, force: true }).catch(() => {});
  }

  finish("Task 4.2 ZIP Ingestion Tests Finished");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
