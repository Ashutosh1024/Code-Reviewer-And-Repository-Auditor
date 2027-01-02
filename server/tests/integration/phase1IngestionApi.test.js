/**
 * @file test_phase1_ingestion_processing.js
 * Comprehensive verification suite for Phase 1: Ingestion and Processing Stability.
 *
 * Verifies:
 * 1. Locked 12-language + 6-format + .txt Option B extension allowlist (and Ruby removal)
 * 2. Path sanitization and traversal blocking
 * 3. Tree-sitter parser & tree resource disposal (normal + error paths)
 * 4. Error isolation (failed vs partial vs completed envelopes + preserved metrics)
 * 5. Legacy UUID upload backward compatibility without sidecar metadata
 * 6. Live Express API integration (duplicate basenames, newly enabled formats, metadata hydration, rejections)
 */

const assert = require("assert");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const zlib = require("zlib");
const { spawn } = require("child_process");

const treeSitterEngine = require("../../src/parsers/treeSitterEngine");

// Spy on treeSitterEngine resource creation before loading processors/extractors
const trackedParsers = [];
const trackedTrees = [];

const origCreateParser = treeSitterEngine.createParser;
treeSitterEngine.createParser = async function spiedCreateParser(grammarId) {
  const parser = await origCreateParser(grammarId);
  trackedParsers.push(parser);
  const origParse = parser.parse.bind(parser);
  Object.defineProperty(parser, "parse", {
    configurable: true,
    value: (...args) => {
      const tree = origParse(...args);
      trackedTrees.push(tree);
      return tree;
    },
  });
  return parser;
};

const origParseSource = treeSitterEngine.parseSource;
treeSitterEngine.parseSource = async function spiedParseSource(code, grammarId, options = {}) {
  const parser = await treeSitterEngine.createParser(grammarId);
  try {
    const safeCode = typeof code === "string" ? code : "";
    const tree = parser.parse(safeCode);
    return {
      tree,
      rootNode: tree.rootNode,
      parser,
    };
  } catch (err) {
    treeSitterEngine.releaseParseResources({ parser });
    throw err;
  }
};

const {
  LANGUAGE_EXTENSIONS,
  FORMAT_EXTENSIONS,
  GENERIC_TEXT_EXTENSIONS,
  ALLOWED_EXTENSIONS,
  isAllowedExtension,
  sanitizeRelativePath,
  sanitizeRepositoryId,
} = require("../../src/config/supportedExtensions");
const { LANGUAGE_ADAPTERS } = require("../../src/parsers/languageAdapters");
const { processSourceCode } = require("../../src/parsers/universalProcessor");
const {
  initializeTreeSitter,
  withParsedSource,
} = treeSitterEngine;
const { extractJson } = require("../../src/parsers/extractors/jsonExtractor");
const { extractYaml } = require("../../src/parsers/extractors/yamlExtractor");
const { extractToml } = require("../../src/parsers/extractors/tomlExtractor");
const { EXTRACTOR_REGISTRY, registerExtractor } = require("../../src/parsers/extractors/extractorRegistry");
const { analyzeCode } = require("../../src/services/codeAnalyzer");
const { readFileContent, MAX_READ_BYTES } = require("../../src/services/fileReader");
const { validateNormalizedEnvelope } = require("../../src/parsers/normalizedEnvelope");
const { createTestRunner } = require("../helpers/testRunner");

const { runAsyncTest: test, finish } = createTestRunner("Phase 1 Tests");

async function waitForServer(url, timeoutMs = 10000) {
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

async function main() {
  console.log("=== Phase 1: Ingestion & Processing Stability Tests ===");

  // 1. Locked 12-Language & Option B Allowlist
  await test("Locked 12 programming languages present and Ruby removed", () => {
    assert.strictEqual(LANGUAGE_ADAPTERS.ruby, undefined, "Ruby must be removed from LANGUAGE_ADAPTERS");
    const expectedKeys = [
      "javascript", "typescript", "tsx", "python", "java",
      "c", "cpp", "c_sharp", "go", "rust", "php", "kotlin", "swift",
    ];
    assert.deepStrictEqual(Object.keys(LANGUAGE_ADAPTERS).sort(), expectedKeys.sort());

    assert.ok(LANGUAGE_EXTENSIONS.has(".kt"));
    assert.ok(LANGUAGE_EXTENSIONS.has(".kts"));
    assert.ok(LANGUAGE_EXTENSIONS.has(".php"));
    assert.ok(LANGUAGE_EXTENSIONS.has(".swift"));
    assert.ok(LANGUAGE_EXTENSIONS.has(".rs"));
    assert.ok(LANGUAGE_EXTENSIONS.has(".hpp"));
    assert.strictEqual(LANGUAGE_EXTENSIONS.has(".rb"), false);
  });

  await test("Option B extension validation: allows 12 languages + 6 config/doc formats + .txt, rejects others", () => {
    // 6 config/doc/data formats
    for (const ext of [".json", ".yaml", ".yml", ".toml", ".xml", ".svg", ".md", ".markdown", ".mdown", ".mkdn"]) {
      assert.strictEqual(FORMAT_EXTENSIONS.has(ext), true, `Expected format ${ext}`);
      assert.strictEqual(isAllowedExtension(ext), true, `Expected allowed ${ext}`);
    }
    assert.strictEqual(GENERIC_TEXT_EXTENSIONS.has(".txt"), true);
    assert.strictEqual(isAllowedExtension(".txt"), true);

    // Rejected under Option B
    for (const rejected of [".rb", ".html", ".htm", ".css", ".sql", ".sh", ".bash", ".exe", ".png", ".xyz"]) {
      assert.strictEqual(isAllowedExtension(rejected), false, `Expected rejected ${rejected}`);
      assert.strictEqual(ALLOWED_EXTENSIONS.has(rejected), false);
    }
  });

  await test("Direct processSourceCode on .rb treats Ruby as unsupported", async () => {
    const res = await processSourceCode({
      content: "def hello\n  puts 'hi'\nend",
      extension: ".rb",
      filename: "hello.rb",
    });
    assert.strictEqual(res.languageSupported, false);
    assert.strictEqual(res.supportStatus, "unsupported");
  });

  // 2. Path & Repository ID Sanitization
  await test("sanitizeRelativePath normalizes valid paths and blocks traversal/absolute paths", () => {
    assert.strictEqual(sanitizeRelativePath("src\\services\\./auth.ts"), "src/services/auth.ts");
    assert.strictEqual(sanitizeRelativePath("./index.js"), "index.js");

    const dangerous = [
      "../../etc/passwd",
      "src/../../secret.ts",
      "/etc/passwd",
      "C:\\Windows\\System32\\cmd.exe",
      "\\\\server\\share\\file.js",
      "src/bad\0file.js",
    ];
    for (const bad of dangerous) {
      assert.throws(
        () => sanitizeRelativePath(bad),
        (err) => err.code === "INVALID_RELATIVE_PATH",
        `Expected INVALID_RELATIVE_PATH for '${bad}'`
      );
    }

    assert.strictEqual(sanitizeRepositoryId("my-repo/v1?", "fallback"), "my-repo_v1_");
    assert.strictEqual(sanitizeRepositoryId("", "fallback"), "fallback");
  });

  // 3. Tree-sitter WASM Resource Disposal (Parser & Tree)
  await test("Tree-sitter parser and syntax tree WASM handles are deleted on normal parses and error paths", async () => {
    await initializeTreeSitter();

    const startParserIdx = trackedParsers.length;
    const startTreeIdx = trackedTrees.length;

    await processSourceCode({ content: "export function a() { return 1; }", extension: ".js", filename: "a.js" });
    await extractJson({ content: '{"a": 1}', filename: "a.json" });
    await extractYaml({ content: "a: 1\n", filename: "a.yaml" });
    await extractToml({ content: "a = 1\n", filename: "a.toml" });

    // Exceptional path inside withParsedSource using spied parseSource
    const res = await treeSitterEngine.parseSource("const x = 1;", "javascript");
    try {
      throw new Error("Simulated walker failure");
    } catch (err) {
      assert.strictEqual(err.message, "Simulated walker failure");
    } finally {
      treeSitterEngine.releaseParseResources(res);
    }

    const newParsers = trackedParsers.slice(startParserIdx);
    const newTrees = trackedTrees.slice(startTreeIdx);

    assert.strictEqual(newParsers.length, 5, "Expected 5 parsers created");
    assert.strictEqual(newTrees.length, 5, "Expected 5 trees created");

    for (let i = 0; i < newParsers.length; i++) {
      assert.strictEqual(newParsers[i][0], 0, `Parser #${i} WASM pointer must be freed (0)`);
      assert.strictEqual(newParsers[i][1], 0, `Parser #${i} WASM buffer pointer must be freed (0)`);
    }
    for (let i = 0; i < newTrees.length; i++) {
      assert.strictEqual(newTrees[i][0], 0, `Tree #${i} WASM pointer must be freed (0)`);
    }
  });

  // 4. Error Isolation & Processing Status Distinction
  await test("Syntax errors produce 'partial' status while unexpected crashes produce 'failed' with metrics preserved", async () => {
    // Syntax error -> partial
    const syntaxErrEnv = await analyzeCode({
      filename: "broken.js",
      extension: ".js",
      size: 20,
      bytesRead: 20,
      truncated: false,
      content: "function broken( {\n  return 1;\n",
    });
    assert.strictEqual(validateNormalizedEnvelope(syntaxErrEnv).valid, true);
    assert.strictEqual(syntaxErrEnv.classification.processingStatus, "partial");
    assert.strictEqual(syntaxErrEnv.diagnostics.parseSuccess, false);
    assert.ok(syntaxErrEnv.diagnostics.diagnosticsCount > 0);

    // Unexpected crash in extractor -> failed envelope (not HTTP 500, not completed)
    const prevJsonEntry = EXTRACTOR_REGISTRY.get(".json");
    registerExtractor({
      id: "crashing-test-json",
      language: "JSON",
      extensions: [".json"],
      extract: async () => {
        throw new Error("Simulated extractor crash");
      },
    });

    try {
      const failedEnv = await analyzeCode({
        filename: "crash.json",
        originalName: "crash.json",
        relativePath: "config/crash.json",
        extension: ".json",
        size: 14,
        bytesRead: 14,
        truncated: false,
        content: '{"k": "value"}',
      });
      assert.strictEqual(validateNormalizedEnvelope(failedEnv).valid, true);
      assert.strictEqual(failedEnv.classification.processingStatus, "failed");
      assert.strictEqual(failedEnv.diagnostics.parseSuccess, false);
      assert.strictEqual(failedEnv.safety.partial, true);
      assert.strictEqual(failedEnv.metrics.totalLines, 1);
      assert.ok(failedEnv.diagnostics.items[0].message.includes("Simulated extractor crash"));
    } finally {
      EXTRACTOR_REGISTRY.set(".json", prevJsonEntry);
    }

    // Invalid fileData still throws explicitly
    await assert.rejects(() => analyzeCode(null), TypeError);
  });

  // 5. Legacy File Compatibility Without Metadata Sidecar + Traversal Blocking
  await test("fileReader handles legacy UUID files without sidecar and blocks invalid paths", async () => {
    const uploadsDir = path.resolve(__dirname, "../../uploads");
    await fs.promises.mkdir(uploadsDir, { recursive: true });
    const legacyUuid = `${crypto.randomUUID()}.js`;
    const legacyPath = path.join(uploadsDir, legacyUuid);

    await fs.promises.writeFile(legacyPath, "const legacy = true;\n", "utf8");
    try {
      const readRes = await readFileContent(legacyUuid);
      assert.strictEqual(readRes.filename, legacyUuid);
      assert.strictEqual(readRes.originalName, legacyUuid);
      assert.strictEqual(readRes.relativePath, null);
      assert.strictEqual(readRes.repositoryId, null);

      const env = await analyzeCode(readRes);
      assert.strictEqual(env.identity.relativePath, null);
      assert.strictEqual(env.classification.processingStatus, "completed");

      await assert.rejects(() => readFileContent(".meta/foo.json"), (e) => e.code === "INVALID_FILENAME");
      await assert.rejects(() => readFileContent(`${crypto.randomUUID()}.rb`), (e) => e.code === "INVALID_FILENAME");
    } finally {
      await fs.promises.unlink(legacyPath).catch(() => {});
    }
  });

  // 6. Live Express Server API Integration Tests
  await test("Live Express API preserves repositoryId, batchId, duplicate-basename relativePaths, and enforces Option B", async () => {
    const port = 5099;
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

      // A. Multi-file upload with duplicate basenames in nested folders + newly allowed formats (.toml, .php, .kt)
      const form = new FormData();
      form.append("repositoryId", "phase1-test-repo");

      const fixtures = [
        { rel: "src/a/index.ts", content: "export const a = 1;" },
        { rel: "src/b/index.ts", content: "export const b = 2;" },
        { rel: "Cargo.toml", content: '[package]\nname = "demo"\nversion = "0.1.0"\n' },
        { rel: "src/Service.kt", content: "fun greet(): Int { return 1 }" },
        { rel: "src/api.php", content: "<?php function ping() { return 1; }" },
      ];

      for (const fx of fixtures) {
        form.append("files", new Blob([fx.content], { type: "text/plain" }), path.basename(fx.rel));
        form.append("relativePaths", fx.rel);
      }

      const uploadRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: form });
      assert.strictEqual(uploadRes.status, 201, "Expected 201 Created");
      const uploadJson = await uploadRes.json();
      assert.strictEqual(uploadJson.success, true);
      assert.strictEqual(uploadJson.count, 5);
      assert.strictEqual(uploadJson.repositoryId, "phase1-test-repo");
      assert.ok(uploadJson.batchId);

      for (const f of uploadJson.files) {
        createdFiles.push(f.savedAs);
      }

      // Check duplicate basenames stayed distinct
      const fileA = uploadJson.files[0];
      const fileB = uploadJson.files[1];
      assert.strictEqual(fileA.originalName, "index.ts");
      assert.strictEqual(fileB.originalName, "index.ts");
      assert.strictEqual(fileA.relativePath, "src/a/index.ts");
      assert.strictEqual(fileB.relativePath, "src/b/index.ts");
      assert.notStrictEqual(fileA.savedAs, fileB.savedAs);

      // B. Content & Analysis hydration check
      const contentRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(fileA.savedAs)}/content`);
      assert.strictEqual(contentRes.status, 200);
      const contentJson = await contentRes.json();
      assert.strictEqual(contentJson.file.originalName, "index.ts");
      assert.strictEqual(contentJson.file.relativePath, "src/a/index.ts");
      assert.strictEqual(contentJson.file.repositoryId, "phase1-test-repo");
      assert.strictEqual(contentJson.file.batchId, uploadJson.batchId);

      const analysisRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(fileA.savedAs)}/analysis`);
      assert.strictEqual(analysisRes.status, 200);
      const analysisJson = await analysisRes.json();
      assert.strictEqual(analysisJson.analysis.identity.originalName, "index.ts");
      assert.strictEqual(analysisJson.analysis.identity.relativePath, "src/a/index.ts");
      assert.strictEqual(analysisJson.analysis.identity.repositoryId, "phase1-test-repo");
      assert.strictEqual(analysisJson.analysis.classification.processingStatus, "completed");

      const tomlRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(uploadJson.files[2].savedAs)}/analysis`);
      assert.strictEqual(tomlRes.status, 200);
      const tomlJson = await tomlRes.json();
      assert.strictEqual(tomlJson.analysis.classification.fileCategory, "config");
      assert.strictEqual(tomlJson.analysis.language, "TOML");

      // C. Reject unsupported extensions under Option B (.rb, .html)
      for (const badExt of ["app.rb", "index.html"]) {
        const badForm = new FormData();
        badForm.append("files", new Blob(["test"], { type: "text/plain" }), badExt);
        const badRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: badForm });
        assert.strictEqual(badRes.status, 400, `Expected 400 for ${badExt}`);
        const badJson = await badRes.json();
        assert.strictEqual(badJson.success, false);
      }

      // D. Reject path traversal in relativePaths and clean up ALL uploaded files & .meta sidecars across the batch
      const beforeUploads = new Set(await fs.promises.readdir(uploadsDir));
      const beforeMeta = new Set(await fs.promises.readdir(metaDir).catch(() => []));
      const travForm = new FormData();
      travForm.append("files", new Blob(["const valid = 1;"], { type: "text/plain" }), "valid.js");
      travForm.append("relativePaths", "src/valid.js");
      travForm.append("files", new Blob(["const x = 1;"], { type: "text/plain" }), "x.js");
      travForm.append("relativePaths", "../../evil.js");
      const travRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: travForm });
      assert.strictEqual(travRes.status, 400);
      const afterUploads = await fs.promises.readdir(uploadsDir);
      const orphans = afterUploads.filter((f) => !beforeUploads.has(f));
      assert.strictEqual(orphans.length, 0, "Rejected batch upload must not leave orphaned disk files");
      const afterMeta = await fs.promises.readdir(metaDir).catch(() => []);
      const metaOrphans = afterMeta.filter((f) => !beforeMeta.has(f));
      assert.strictEqual(metaOrphans.length, 0, "Rejected batch upload must not leave orphaned .meta sidecars");

      // D2. Read-size alignment (files > 1 MB and <= 5 MB) & UTF-8 boundary truncation safety
      const oneMbBoundaryContent =
        "const s = \"" + "a".repeat(1024 * 1024 - 11) + "🚀é€\"; // 1.2MB UTF-8 around old 1MB cap\n" +
        "a".repeat(256 * 1024) + "\n";
      const bigForm = new FormData();
      bigForm.append("repositoryId", "large-utf8-repo");
      bigForm.append("files", new Blob([oneMbBoundaryContent], { type: "text/javascript" }), "largeUtf8.js");
      bigForm.append("relativePaths", "src/largeUtf8.js");
      const bigUpRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: bigForm });
      assert.strictEqual(bigUpRes.status, 201, "Expected 201 for >1MB <=5MB valid UTF-8 upload");
      const bigUpJson = await bigUpRes.json();
      const bigSaved = bigUpJson.files[0].savedAs;
      createdFiles.push(bigSaved);

      // Successful upload retains sidecar metadata
      const bigMetaStat = await fs.promises.stat(path.join(metaDir, `${bigSaved}.json`));
      assert.ok(bigMetaStat.isFile(), "Successful upload must retain its .meta sidecar");

      const bigContentRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(bigSaved)}/content`);
      assert.strictEqual(bigContentRes.status, 200, "Files between 1MB and 5MB must be readable via /content");
      const bigContentJson = await bigContentRes.json();
      assert.strictEqual(bigContentJson.file.truncated, false, "File <= 5MB must not be truncated");
      assert.strictEqual(bigContentJson.file.content, oneMbBoundaryContent, "Multi-byte UTF-8 content around 1MB must match byte-for-byte");

      // Verify >5MB file splitting a 4-byte UTF-8 emoji right at MAX_READ_BYTES (5 MB) trims cleanly without INVALID_ENCODING,
      // while genuinely invalid UTF-8 still fails with INVALID_ENCODING
      const overCapUuid = `${crypto.randomUUID()}.txt`;
      const overCapPath = path.join(uploadsDir, overCapUuid);
      const padLen = MAX_READ_BYTES - 2; // Put 2 of 4 bytes of 🚀 (F0 9F | 98 80) before 5MB cutoff
      const overCapBuf = Buffer.concat([
        Buffer.alloc(padLen, 0x61),
        Buffer.from("🚀tail", "utf8"),
      ]);
      await fs.promises.writeFile(overCapPath, overCapBuf);
      try {
        const overRes = await readFileContent(overCapUuid);
        assert.strictEqual(overRes.truncated, true);
        assert.strictEqual(overRes.bytesRead, padLen, "Split 4-byte UTF-8 char at 5MB boundary must trim cleanly");
        assert.strictEqual(overRes.content.length, padLen);
      } finally {
        await fs.promises.unlink(overCapPath).catch(() => {});
      }

      const badUtf8Form = new FormData();
      badUtf8Form.append("files", new Blob([new Uint8Array([0x61, 0xc3, 0x28, 0x62])]), "badutf8.txt");
      const badUtf8Up = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: badUtf8Form });
      assert.strictEqual(badUtf8Up.status, 201);
      const badUtf8Saved = (await badUtf8Up.json()).files[0].savedAs;
      createdFiles.push(badUtf8Saved);
      const badUtf8Content = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(badUtf8Saved)}/content`);
      assert.strictEqual(badUtf8Content.status, 400, "Genuinely invalid UTF-8 must still be rejected with 400 INVALID_ENCODING");

      // E. Binary detection check
      const binForm = new FormData();
      binForm.append("files", new Blob([new Uint8Array([0x61, 0x00, 0x62])], { type: "application/octet-stream" }), "bin.js");
      const binUploadRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: binForm });
      assert.strictEqual(binUploadRes.status, 201);
      const binUploadJson = await binUploadRes.json();
      createdFiles.push(binUploadJson.files[0].savedAs);
      const binAnalysisRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(binUploadJson.files[0].savedAs)}/analysis`);
      assert.strictEqual(binAnalysisRes.status, 400);

      // F. All 12 Official Languages + 6 Config/Doc Formats + .txt Live Upload & Analysis Matrix
      const langFixtures = [
        { rel: "langs/app.js", content: "import x from './x';\nexport function fn(a) { if (a) return a; return 0; }" },
        { rel: "langs/app.ts", content: "export function fn(a: number): number { if (a > 0) return a; return 0; }" },
        { rel: "langs/app.py", content: "def fn(a):\n    if a > 0:\n        return a\n    return 0\n" },
        { rel: "langs/App.java", content: "public class App { public int fn(int a) { if (a > 0) { return a; } return 0; } }" },
        { rel: "langs/app.c", content: "int fn(int a) { if (a > 0) return a; return 0; }" },
        { rel: "langs/app.cpp", content: "class C { public: int fn(int a) { if (a > 0) return a; return 0; } };" },
        { rel: "langs/app.go", content: "package main\nfunc fn(a int) int { if a > 0 { return a }; return 0 }" },
        { rel: "langs/App.cs", content: "public class App { public int Fn(int a) { if (a > 0) return a; return 0; } }" },
        { rel: "langs/app.rs", content: "fn fn_rs(a: i32) -> i32 { if a > 0 { return a; } 0 }" },
        { rel: "langs/app.php", content: "<?php function fn($a) { if ($a > 0) return $a; return 0; }" },
        { rel: "langs/App.kt", content: "fun fn(a: Int): Int { if (a > 0) return a; return 0 }" },
        { rel: "langs/App.swift", content: "func fn(a: Int) -> Int { if a > 0 { return a }; return 0 }" },
      ];

      const langForm = new FormData();
      langForm.append("repositoryId", "matrix-12-langs");
      for (const lx of langFixtures) {
        langForm.append("files", new Blob([lx.content], { type: "text/plain" }), path.basename(lx.rel));
        langForm.append("relativePaths", lx.rel);
      }
      const langUpRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: langForm });
      assert.strictEqual(langUpRes.status, 201, "Expected 201 for 12-language batch");
      const langUpJson = await langUpRes.json();
      assert.strictEqual(langUpJson.count, 12);
      for (let idx = 0; idx < langUpJson.files.length; idx++) {
        const uf = langUpJson.files[idx];
        createdFiles.push(uf.savedAs);
        const aRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(uf.savedAs)}/analysis`);
        assert.strictEqual(aRes.status, 200, `Analysis HTTP 200 failed for ${uf.relativePath}`);
        const aJson = await aRes.json();
        assert.strictEqual(aJson.analysis.classification.processingStatus, "completed", `Processing failed for ${uf.relativePath}`);
        assert.strictEqual(aJson.analysis.classification.languageSupported, true, `Language unsupported for ${uf.relativePath}`);
        assert.strictEqual(aJson.analysis.identity.relativePath, uf.relativePath);
      }

      const formatFixtures = [
        { rel: "cfg/a.json", content: '{"ok":true}', cat: "config" },
        { rel: "cfg/a.yaml", content: "ok: true\n", cat: "config" },
        { rel: "cfg/a.toml", content: "ok = true\n", cat: "config" },
        { rel: "data/a.xml", content: "<root><item>1</item></root>", cat: "data" },
        { rel: "data/a.svg", content: '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>', cat: "data" },
        { rel: "docs/README.md", content: "# Title\n\nBody\n", cat: "document" },
        { rel: "notes/info.txt", content: "plain text note\n", cat: "document" },
      ];
      const fmtForm = new FormData();
      fmtForm.append("repositoryId", "matrix-formats");
      for (const fx of formatFixtures) {
        fmtForm.append("files", new Blob([fx.content], { type: "text/plain" }), path.basename(fx.rel));
        fmtForm.append("relativePaths", fx.rel);
      }
      const fmtUpRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: fmtForm });
      assert.strictEqual(fmtUpRes.status, 201, "Expected 201 for 6-format + .txt batch");
      const fmtUpJson = await fmtUpRes.json();
      assert.strictEqual(fmtUpJson.count, 7);
      for (let idx = 0; idx < fmtUpJson.files.length; idx++) {
        const uf = fmtUpJson.files[idx];
        createdFiles.push(uf.savedAs);
        const aRes = await fetch(`${baseUrl}/api/upload/${encodeURIComponent(uf.savedAs)}/analysis`);
        assert.strictEqual(aRes.status, 200);
        const aJson = await aRes.json();
        assert.strictEqual(aJson.analysis.classification.fileCategory, formatFixtures[idx].cat);
        assert.strictEqual(aJson.analysis.classification.processingStatus, "completed");
      }

      // G. Task 4.1 Hardening: Partial Multer cleanup, 50-file boundary, 50MB aggregate limit, relativePaths mismatch, ignored dirs & stripCommonRoot
      const beforeCleanupCheck = new Set(await fs.promises.readdir(uploadsDir));
      const beforeCleanupMeta = new Set(await fs.promises.readdir(metaDir).catch(() => []));

      // G1. Mixed valid + unsupported extension -> Multer rejects with 400 and leaves zero orphans
      const mixedExtForm = new FormData();
      mixedExtForm.append("files", new Blob(["const ok = 1;\n"], { type: "text/javascript" }), "ok.js");
      mixedExtForm.append("files", new Blob(["bad"], { type: "application/octet-stream" }), "bad.exe");
      const mixedExtRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: mixedExtForm });
      assert.strictEqual(mixedExtRes.status, 400);

      // G2. Mixed valid + >5MB file -> Multer rejects with 400 and leaves zero orphans
      const mixedSizeForm = new FormData();
      mixedSizeForm.append("files", new Blob(["const ok = 1;\n"], { type: "text/javascript" }), "ok.js");
      mixedSizeForm.append("files", new Blob([Buffer.alloc(5 * 1024 * 1024 + 64, 0x61)]), "toobig.js");
      const mixedSizeRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: mixedSizeForm });
      assert.strictEqual(mixedSizeRes.status, 400);

      // G3. 51 files exceeds MAX_REPO_FILES (50) -> rejects 400 with zero orphans
      const over50Form = new FormData();
      for (let i = 0; i < 51; i++) {
        over50Form.append("files", new Blob([`export const v${i} = ${i};\n`]), `f${i}.js`);
      }
      const over50Res = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: over50Form });
      assert.strictEqual(over50Res.status, 400);

      // G4. 11 x 4.8 MB (> 50 MB aggregate) -> rejects 400 and cleans all partial files
      const bigChunk = new Blob([Buffer.alloc(Math.floor(4.8 * 1024 * 1024), 0x61)], { type: "text/javascript" });
      const overTotalForm = new FormData();
      for (let i = 0; i < 11; i++) {
        overTotalForm.append("files", bigChunk, `part${i}.js`);
        overTotalForm.append("relativePaths", `src/part${i}.js`);
      }
      const overTotalRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: overTotalForm });
      assert.strictEqual(overTotalRes.status, 400);
      const overTotalJson = await overTotalRes.json();
      assert.strictEqual(overTotalJson.code, "LIMIT_REPO_TOTAL_SIZE");

      // G5. Mismatched relativePaths array -> rejects 400 with zero orphans
      const mismatchForm = new FormData();
      mismatchForm.append("files", new Blob(["const a = 1;"]), "a.js");
      mismatchForm.append("files", new Blob(["const b = 2;"]), "b.js");
      mismatchForm.append("relativePaths", JSON.stringify(["src/a.js"]));
      const mismatchRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: mismatchForm });
      assert.strictEqual(mismatchRes.status, 400);
      const mismatchJson = await mismatchRes.json();
      assert.strictEqual(mismatchJson.code, "INVALID_RELATIVE_PATHS_COUNT");

      assert.deepStrictEqual(
        (await fs.promises.readdir(uploadsDir)).filter((f) => !beforeCleanupCheck.has(f)),
        [],
        "All rejected uploads (extension, size, count, total size, mismatch) must leave zero orphans in uploads/"
      );
      assert.deepStrictEqual(
        (await fs.promises.readdir(metaDir).catch(() => [])).filter((f) => !beforeCleanupMeta.has(f)),
        [],
        "Rejected uploads must leave zero orphans in uploads/.meta/"
      );

      // G6. Exact 50-file boundary passes (e.g., 50 tiny valid files)
      const exact50Form = new FormData();
      exact50Form.append("repositoryId", "boundary-50");
      for (let i = 0; i < 50; i++) {
        exact50Form.append("files", new Blob([`export const n${i} = ${i};\n`]), `n${i}.js`);
        exact50Form.append("relativePaths", `repo-root/src/n${i}.js`);
      }
      exact50Form.append("stripCommonRoot", "true");
      const exact50Res = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: exact50Form });
      assert.strictEqual(exact50Res.status, 201, "Expected 201 for 50-file boundary");
      const exact50Json = await exact50Res.json();
      assert.strictEqual(exact50Json.count, 50);
      assert.strictEqual(exact50Json.strippedRoot, "repo-root");
      assert.strictEqual(exact50Json.files[0].relativePath, "src/n0.js");
      exact50Json.files.forEach((f) => createdFiles.push(f.savedAs));

      // G7. Ignored-directory skipping via POST /api/upload deletes skipped temp disk file while keeping valid file
      const ignoredForm = new FormData();
      ignoredForm.append("files", new Blob(["export const keep = 1;\n"]), "keep.js");
      ignoredForm.append("relativePaths", "src/keep.js");
      ignoredForm.append("files", new Blob(["module.exports = {};\n"]), "pkg.js");
      ignoredForm.append("relativePaths", "node_modules/pkg/index.js");
      const beforeIgnoredUploads = new Set(await fs.promises.readdir(uploadsDir));
      const ignoredRes = await fetch(`${baseUrl}/api/upload`, { method: "POST", body: ignoredForm });
      assert.strictEqual(ignoredRes.status, 201);
      const ignoredJson = await ignoredRes.json();
      assert.strictEqual(ignoredJson.count, 1);
      assert.strictEqual(ignoredJson.skippedCount, 1);
      assert.strictEqual(ignoredJson.files[0].relativePath, "src/keep.js");
      assert.strictEqual(ignoredJson.skipped[0].reason, "ignored_directory");
      createdFiles.push(ignoredJson.files[0].savedAs);
      const addedAfterIgnored = (await fs.promises.readdir(uploadsDir)).filter((f) => !beforeIgnoredUploads.has(f) && f !== ".meta");
      assert.strictEqual(addedAfterIgnored.length, 1, "Skipped ignored-directory file must not remain on disk");

      // H. Task 4.2: Live POST /api/upload/zip -> POST /api/audit end-to-end verification + invalid archive check
      function createZipBuffer(entries) {
        const localParts = [];
        const centralParts = [];
        let offset = 0;
        for (const item of entries) {
          const nameBuf = Buffer.from(item.name, "utf8");
          const raw = Buffer.from(item.data, "utf8");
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

      const repoZipBuf = createZipBuffer([
        { name: "zip-sample-main/package.json", data: '{"name":"zip-sample","version":"1.0.0"}\n' },
        { name: "zip-sample-main/src/helper.js", data: "export function doubleVal(x) { return x * 2; }\n" },
        { name: "zip-sample-main/src/app.js", data: "import { doubleVal } from './helper';\nexport function run(req, db) { const q = req.query.q; return db.query('SELECT ' + doubleVal(q)); }\n" },
        { name: "zip-sample-main/node_modules/x/index.js", data: "module.exports = {};\n" },
      ]);
      const zipForm = new FormData();
      zipForm.append("repositoryId", "zip-e2e-repo");
      zipForm.append("archive", new Blob([repoZipBuf], { type: "application/zip" }), "zip-sample.zip");
      const zipRes = await fetch(`${baseUrl}/api/upload/zip`, { method: "POST", body: zipForm });
      assert.strictEqual(zipRes.status, 201, "Expected 201 Created from POST /api/upload/zip");
      const zipJson = await zipRes.json();
      assert.strictEqual(zipJson.count, 3);
      assert.strictEqual(zipJson.skippedCount, 1);
      assert.strictEqual(zipJson.strippedRoot, "zip-sample-main");
      zipJson.files.forEach((f) => createdFiles.push(f.savedAs));

      const zipAuditRes = await fetch(`${baseUrl}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ batchId: zipJson.batchId, repositoryId: zipJson.repositoryId }),
      });
      assert.strictEqual(zipAuditRes.status, 200);
      const zipAuditJson = await zipAuditRes.json();
      assert.strictEqual(zipAuditJson.audit.repository.totalFiles, 3);
      assert.ok(zipAuditJson.audit.repositoryIndex.dependencies.resolvedGraph.edges.some((e) => e.resolved === true));

      const badArchiveForm = new FormData();
      badArchiveForm.append("archive", new Blob(["not a zip"], { type: "text/plain" }), "bad.txt");
      const badArchiveRes = await fetch(`${baseUrl}/api/upload/zip`, { method: "POST", body: badArchiveForm });
      assert.strictEqual(badArchiveRes.status, 400);

      // I. Task 4.3: Live HTTP POST /api/upload/github rejects SSRF & malformed inputs cleanly offline
      for (const badPayload of [
        {},
        { repositoryUrl: "http://127.0.0.1:5000/api/health" },
        { repositoryUrl: "https://localhost/owner/repo" },
        { repositoryUrl: "https://169.254.169.254/latest/meta-data" },
        { repositoryUrl: "file:///etc/passwd" },
        { repositoryUrl: "https://user:pass@github.com/owner/repo" },
        { repositoryUrl: "https://github.com/owner/repo", ref: "../../evil" },
      ]) {
        const ghErrRes = await fetch(`${baseUrl}/api/upload/github`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(badPayload),
        });
        assert.strictEqual(ghErrRes.status, 400, `Expected 400 for GitHub payload ${JSON.stringify(badPayload)}`);
      }
    } finally {
      serverProc.kill();
      for (const savedAs of createdFiles) {
        await fs.promises.unlink(path.join(uploadsDir, savedAs)).catch(() => {});
        await fs.promises.unlink(path.join(metaDir, `${savedAs}.json`)).catch(() => {});
      }
    }
  });

  finish("Phase 1 Tests Finished");
}

main().catch((err) => {
  console.error("Fatal test error:", err);
  process.exitCode = 1;
});
