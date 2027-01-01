/**
 * @file registryValidation.test.js
 * Milestone 1 — Declarative Security Registry Validation & Precision Tests
 */

const assert = require("assert");
const { createTestRunner } = require("../../helpers/testRunner");
const {
  REGISTRY_VERSION,
  SecurityRegistry,
  createSecurityRegistry,
  getDefaultRegistry,
} = require("../../../src/security/registry");
const { validateAndNormalizeRule } = require("../../../src/security/registry/ruleSchema");
const { buildImportContext, identifySink } = require("../../../src/services/taintAnalysisService");
const { parseSource, releaseParseResources } = require("../../../src/parsers/treeSitterEngine");

const { runTest, runAsyncTest, finish } = createTestRunner("Security Milestone 1: Registry Validation");

async function main() {
  console.log("=== Running Milestone 1: Security Registry Validation Tests ===");

  runTest("Default registry validates cleanly and exposes v1.0.0 packs", () => {
    const reg = getDefaultRegistry();
    assert.strictEqual(reg.schemaVersion, REGISTRY_VERSION);
    assert.ok(reg.rulesById.size >= 50, `Expected >= 50 rules, got ${reg.rulesById.size}`);
    assert.strictEqual(reg.getFrameworkPacks().length, 8, "Expected all 8 framework packs loaded");
  });

  runTest("All 12 supported languages resolve language security rules", () => {
    const reg = getDefaultRegistry();
    const supported = [
      "javascript", "typescript", "tsx", "python", "java",
      "c", "cpp", "go", "c_sharp", "rust", "php", "kotlin", "swift",
    ];
    for (const lang of supported) {
      const srcs = reg.getRules(lang, "source");
      const sinks = reg.getRules(lang, "sink");
      const sans = reg.getRules(lang, "sanitizer");
      assert.ok(srcs.length > 0, `${lang} missing source rules`);
      assert.ok(sinks.length > 0, `${lang} missing sink rules`);
      assert.ok(sans.length > 0, `${lang} missing sanitizer rules`);
    }
  });

  runTest("Rule schema validation rejects malformed rules & duplicate IDs", () => {
    assert.throws(() => validateAndNormalizeRule(null), /non-null object/);
    assert.throws(() => validateAndNormalizeRule({ kind: "sink", languages: ["js"], match: {} }), /missing.*id/i);
    assert.throws(() => validateAndNormalizeRule({ id: "r1", kind: "invalid", languages: ["js"], match: {} }), /invalid kind/i);
    assert.throws(() => validateAndNormalizeRule({ id: "r2", kind: "sanitizer", languages: ["js"], match: {} }), /neutralizes/i);

    assert.throws(() => {
      new SecurityRegistry({
        languageRules: [[
          { id: "dup.id", kind: "source", category: "web_parameter", languages: ["javascript"], match: { nodeKind: "member", patterns: ["req.query"] } },
          { id: "dup.id", kind: "source", category: "web_parameter", languages: ["javascript"], match: { nodeKind: "member", patterns: ["req.body"] } },
        ]],
      });
    }, /Duplicate security rule id/);
  });

  await runAsyncTest("Import-alias sink binding resolves imported child_process exec alias with highest evidence", async () => {
    const pr = await parseSource("sh('ls');", "javascript");
    try {
      const callNode = pr.tree.rootNode.namedChild(0).namedChild(0);
      const importContext = buildImportContext([
        {
          source: "child_process",
          symbolBindings: [{ importedName: "exec", localName: "sh", isNamespace: false }],
        },
      ]);
      const sink = identifySink(callNode, { grammarId: "javascript", importContext });
      assert.ok(sink, "Imported alias 'sh' for child_process.exec should match sink");
      assert.strictEqual(sink.category, "command_injection");
      assert.strictEqual(sink.cwe, "CWE-78");
      assert.strictEqual(sink.matchEvidence, "import_symbol_binding");
    } finally {
      releaseParseResources(pr);
    }
  });

  await runAsyncTest("Unknown receivers are NOT conservatively matched as sinks via loose substring matching", async () => {
    const pr = await parseSource("myCustomDatabaseWrapperProxy.query(userInput); myMailer.send(body);", "javascript");
    try {
      const root = pr.tree.rootNode;
      const call1 = root.namedChild(0).namedChild(0);
      const call2 = root.namedChild(1).namedChild(0);
      const sink1 = identifySink(call1, { grammarId: "javascript" });
      const sink2 = identifySink(call2, { grammarId: "javascript" });
      assert.strictEqual(sink1, null, "Unrelated identifier containing 'db' must not match exact receiver allowlist");
      assert.strictEqual(sink2, null, "myMailer.send must not match Express res.send allowlist");
    } finally {
      releaseParseResources(pr);
    }
  });

  runTest("Fresh createSecurityRegistry supports custom rules and legacy export views", () => {
    const reg = createSecurityRegistry();
    const legacy = reg.exportLegacyViews();
    assert.ok(Array.isArray(legacy.sourcePatterns.javascript));
    assert.ok(Array.isArray(legacy.sinkPatterns));
    assert.ok(Array.isArray(legacy.sanitizerPatterns));
    assert.ok(legacy.sinkPatterns.some((s) => s.cwe === "CWE-89"));
  });

  runTest("Hardened sanitizers block bare false-positive helpers and allow verified/default imports", () => {
    const reg = createSecurityRegistry();
    // Unimported bare `escape` / `floor` / `filepath.Clean` / `realpath` / Rust `.parse::<String>()` must NOT sanitize
    assert.strictEqual(
      reg.matchSanitizerCall("javascript", { calleeName: "escape", fullName: "escape", receiver: null, args: [{}], rawArgs: [{}] }),
      null
    );
    assert.strictEqual(
      reg.matchSanitizerCall("javascript", { calleeName: "floor", fullName: "floor", receiver: null, args: [{}], rawArgs: [{}] }),
      null
    );
    assert.ok(
      reg.matchSanitizerCall("javascript", { calleeName: "floor", fullName: "Math.floor", receiver: "Math", args: [{}], rawArgs: [{}] })
    );
    assert.strictEqual(
      reg.matchSanitizerCall("go", { calleeName: "Clean", fullName: "filepath.Clean", receiver: "filepath", args: [{}], rawArgs: [{}] }),
      null
    );
    assert.ok(
      reg.matchSanitizerCall("go", { calleeName: "Base", fullName: "filepath.Base", receiver: "filepath", args: [{}], rawArgs: [{}] })
    );
    assert.strictEqual(
      reg.matchSanitizerCall("php", { calleeName: "realpath", fullName: "realpath", receiver: null, args: [{}], rawArgs: [{}] }),
      null
    );
    assert.strictEqual(
      reg.matchSanitizerCall("python", { calleeName: "escape", fullName: "escape", receiver: null, args: [{}], rawArgs: [{}] }),
      null
    );
    assert.ok(
      reg.matchSanitizerCall("python", { calleeName: "escape", fullName: "html.escape", receiver: "html", args: [{}], rawArgs: [{}] })
    );
    assert.strictEqual(
      reg.matchSanitizerCall("rust", {
        calleeName: "parse",
        fullName: "raw.parse",
        receiver: "raw",
        typeArgsText: "::<String>",
        args: [],
        rawArgs: [],
      }),
      null
    );
    assert.ok(
      reg.matchSanitizerCall("rust", {
        calleeName: "parse",
        fullName: "raw.parse",
        receiver: "raw",
        typeArgsText: "::<i32>",
        args: [],
        rawArgs: [],
      })
    );
    // Default import `import esc from "escape-html"; esc(x)` matches
    const defImportCtx = { named: new Map([["esc", { module: "escape-html", imported: "default" }]]), namespaces: new Map() };
    assert.ok(
      reg.matchSanitizerCall(
        "javascript",
        { calleeName: "esc", fullName: "esc", receiver: null, args: [{}], rawArgs: [{}] },
        { importContext: defImportCtx }
      )
    );
  });

  finish();
}

main();
