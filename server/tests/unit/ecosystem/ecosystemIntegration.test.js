const assert = require("assert");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeRepoFile } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("E4 Security & Indexer Ecosystem Integration", {
  includeStack: true,
});

async function main() {
  console.log("=== Running E4 Ecosystem Security & Pipeline Integration Tests ===");

  await test("TypeScript NextRequest annotation detects nextjs entrypoint source & attaches ecosystem provenance", async () => {
    const pkgJson = JSON.stringify({
      name: "next-app",
      dependencies: {
        next: "^14.1.0",
        sqlite3: "^5.1.7",
      },
    });
    const routeEnv = await analyzeRepoFile(
      `import { NextRequest } from "next/server";\nconst sqlite3 = require("sqlite3");\n\nexport async function POST(req: NextRequest) {\n  const id = req.nextUrl.searchParams.get("id");\n  return sqlite3.run("SELECT * FROM items WHERE id=" + id);\n}\n`,
      "app/api/items/route.ts"
    );

    const pkgEnv = await analyzeRepoFile(pkgJson, "package.json");
    const index = buildRepositoryIndex({
      files: [pkgEnv, routeEnv],
    });

    assert.strictEqual(index.ecosystem.schemaVersion, "1.0.0");
    assert.strictEqual(index.ecosystem.vulnerabilityDatabaseAvailable, false);
    assert(index.ecosystem.activeFrameworkIds.includes("react-next"));

    const nextSource = index.taintAnalysis.sources.find((s) => s.framework === "react-next");
    assert(nextSource, "Expected NextRequest entrypoint to emit react-next taint source");
    assert.strictEqual(nextSource.apiOrigin, "framework");
    assert.strictEqual(nextSource.frameworkProvenance?.id, "react-next");

    const secFinding = index.taintAnalysis.findings.find((f) => f.sinkCategory === "sql_injection");
    assert(secFinding, "Expected SQL injection finding in POST(req: NextRequest)");
    assert(secFinding.apiOrigin, "Taint finding must include additive apiOrigin");

    const staticSecFinding = index.staticAnalysis.findings.find(
      (f) => f.category === "security" && f.id === secFinding.id
    );
    assert(staticSecFinding, "Static analysis integrated finding must preserve ecosystem enrichment");
    assert.strictEqual(staticSecFinding.apiOrigin, secFinding.apiOrigin);
  });

  await test("Express package.json + route handler preserves framework provenance & clean JSON serialization", async () => {
    const pkgJson = JSON.stringify({
      name: "express-service",
      dependencies: {
        express: "^4.18.2",
        "child_process": "^1.0.2",
      },
    });
    const controllerEnv = await analyzeRepoFile(
      `const express = require("express");\nconst { exec } = require("child_process");\n\nfunction runCmd(req, res) {\n  const q = req.query.host;\n  exec("ping -c 1 " + q);\n}\nexpress().get("/ping", runCmd);\n`,
      "src/pingController.js"
    );

    const pkgEnv = await analyzeRepoFile(pkgJson, "package.json");
    const index = buildRepositoryIndex({
      files: [pkgEnv, controllerEnv],
    });

    // Verify zero non-serializable helpers leak through JSON serialization
    const serialized = JSON.parse(JSON.stringify(index));
    assert.strictEqual(serialized.ecosystem._helpers, undefined);
    assert.strictEqual(serialized.ecosystem.vulnerabilityDatabaseAvailable, false);
    assert(serialized.ecosystem.activeFrameworkIds.includes("express"));

    const cmdFinding = serialized.taintAnalysis.findings.find((f) => f.sinkCategory === "command_injection");
    assert(cmdFinding, "Expected Express command_injection finding");
    assert.strictEqual(cmdFinding.status, "confirmed");
    assert(cmdFinding.apiOrigin, "Finding must carry apiOrigin");
  });

  await test("FastAPI decorated typed-default params, named exports arrow handlers, multi-hop cross-file taint, top-level sinks & safe paths", async () => {
    const reqTxt = "fastapi>=0.110.0\nsqlite3\n";
    const pyApi = await analyzeRepoFile(
      `from fastapi import FastAPI, Query\nimport sqlite3\napp = FastAPI()\n\n@app.get("/users")\ndef find_user(username: str = Query("")):\n    cursor = sqlite3.connect("db.sqlite").cursor()\n    cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")\n\n@app.get("/safe-users")\ndef find_user_safe(username: str = Query("")):\n    cursor = sqlite3.connect("db.sqlite").cursor()\n    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))\n`,
      "api/users.py"
    );
    const dbHelper = await analyzeRepoFile(
      `function runRawSql(db, sqlText) {\n  return db.query(sqlText);\n}\nfunction getUntrustedQuery(req) {\n  return req.query.q;\n}\nmodule.exports = { runRawSql, getUntrustedQuery };\n`,
      "src/dbHelper.js"
    );
    const exportedRoute = await analyzeRepoFile(
      `const { runRawSql, getUntrustedQuery } = require("./dbHelper");\nexports.searchHandler = (req, res, db) => {\n  const raw = getUntrustedQuery(req);\n  return runRawSql(db, "SELECT * FROM items WHERE k = " + raw);\n};\n`,
      "src/searchRoute.js"
    );

    const files = [
      await analyzeRepoFile(reqTxt, "requirements.txt"),
      pyApi,
      dbHelper,
      exportedRoute,
    ];
    const index = buildRepositoryIndex({ files });

    // FastAPI typed default query param triggers confirmed SQL injection while parameterized remains sanitized
    const pyVuln = index.taintAnalysis.findings.find(
      (f) => f.relativePath === "api/users.py" && f.functionName === "find_user" && f.sinkCategory === "sql_injection"
    );
    const pySafe = index.taintAnalysis.findings.find(
      (f) => f.relativePath === "api/users.py" && f.functionName === "find_user_safe" && f.sinkCategory === "sql_injection"
    );
    assert(pyVuln && pyVuln.status === "confirmed", "FastAPI typed_default_parameter must trigger SQL injection");
    assert(pySafe && pySafe.status === "sanitized", "Parameterized FastAPI query must be sanitized");

    // Multi-hop cross-file propagation: getUntrustedQuery(req) -> raw -> runRawSql(db, raw)
    const crossFinding = index.taintAnalysis.findings.find(
      (f) => f.scope === "interprocedural" && f.sinkCategory === "sql_injection" && f.functionName === "runRawSql"
    );
    assert(crossFinding && crossFinding.status === "confirmed", "Multi-hop cross-file call_result propagation must resolve into callee sink");

    // Provenance check: python-web confirmed in source
    const pyFw = index.ecosystem.frameworks.find((f) => f.id === "python-web");
    assert(pyFw && pyFw.usageStatus === "confirmed_in_source" && pyFw.usedInSource === true);
    assert(index.analysisCompleteness && index.analysisCompleteness.securitySummaryReason);
  });

  await test("Analysis completeness explicitly surfaces limitations for clean/source-free/manifest-only batches and top-level sinks", async () => {
    const cleanScript = await analyzeRepoFile(
      `function add(a, b) {\n  return a + b;\n}\n`,
      "src/math.js"
    );
    const topSinkOnly = await analyzeRepoFile(
      `const fs = require("node:fs");\nfs.readFileSync("config.json", "utf8");\n`,
      "scripts/boot.js"
    );

    const cleanOnlyIdx = buildRepositoryIndex({ files: [cleanScript] });
    assert.strictEqual(cleanOnlyIdx.analysisCompleteness.status, "completed_with_limitations");
    assert(cleanOnlyIdx.analysisCompleteness.limitations.some((l) => l.includes("No recognized untrusted input sources")));

    const topSinkIdx = buildRepositoryIndex({ files: [topSinkOnly] });
    assert(
      topSinkIdx.taintAnalysis.sinks.some((s) => s.callee === "readFileSync" && s.relativePath === "scripts/boot.js"),
      "Top-level script sinks must be retained even when sourcesCount === 0"
    );

    // 1. Manifest-only / doc-only repository: security & static & architecture must explicitly report NOT performed
    const pyprojectOnly = await analyzeRepoFile(
      `[project]\nname = "manifest-bench"\ndependencies = ["fastapi >=0.110.0"]\n`,
      "pyproject.toml"
    );
    const reqOnly = await analyzeRepoFile(`fastapi ==0.110.2\n`, "requirements.txt");
    const readmeOnly = await analyzeRepoFile(`# Benchmark Docs\n\n## Overview\n\nSetup guide.\n`, "README.md");

    const manifestIdx = buildRepositoryIndex({ files: [pyprojectOnly, reqOnly, readmeOnly] });
    assert.strictEqual(manifestIdx.analysisCompleteness.status, "completed_with_limitations");
    assert.strictEqual(manifestIdx.analysisCompleteness.securityAnalysisPerformed, false);
    assert.strictEqual(manifestIdx.analysisCompleteness.staticAnalysisPerformed, false);
    assert.strictEqual(manifestIdx.analysisCompleteness.architectureAnalysisPerformed, false);
    assert(
      manifestIdx.analysisCompleteness.securitySummaryReason.includes("was not performed"),
      "Manifest-only repository must report security analysis was not performed"
    );
    assert(
      manifestIdx.analysisCompleteness.staticSummaryReason.includes("was not performed"),
      "Manifest-only repository must report static analysis was not performed"
    );
    assert(
      manifestIdx.analysisCompleteness.architectureSummaryReason.includes("could not be meaningfully inferred"),
      "Manifest-only repository must explain architecture could not be inferred"
    );
    assert.strictEqual(manifestIdx.ecosystem.diagnostics.some((d) => d.code === "MANIFEST_VERSION_CONFLICT"), false);

    // Metrics scope separation: non-code symbols and config/doc lines remain indexed without claiming app code metrics
    assert(manifestIdx.symbols.totalSymbols > 0);
    assert.strictEqual(manifestIdx.symbols.applicationSymbolsCount, 0);
    assert.strictEqual(manifestIdx.symbols.nonCodeSymbolsCount, manifestIdx.symbols.totalSymbols);
    assert.strictEqual(manifestIdx.inventory.metrics.applicationCode.codeLines, 0);
    assert(manifestIdx.inventory.metrics.codeLines > 0);
    assert(manifestIdx.inventory.metrics.byCategory.config.files === 2);
    assert(manifestIdx.inventory.metrics.byCategory.document.files === 1);

    // 2. Partial source parse failure -> completeness.status === "partial"
    const brokenPy = await analyzeRepoFile(`def broken(:\n    pass\n`, "src/broken.py");
    const partialIdx = buildRepositoryIndex({ files: [brokenPy, cleanScript] });
    assert.strictEqual(partialIdx.analysisCompleteness.status, "partial");

    // 3. Fully analyzed source repository with clean paths -> completeness.status === "completed"
    const fullApp = await analyzeRepoFile(
      `const fs = require("node:fs");\nfunction readSafe(req) {\n  const raw = req.query.name;\n  return fs.readFileSync("/safe/static.json", "utf8");\n}\nmodule.exports = { readSafe };\n`,
      "src/app.js"
    );
    const fullIdx = buildRepositoryIndex({ files: [fullApp] });
    assert.strictEqual(fullIdx.analysisCompleteness.status, "completed");
    assert.strictEqual(fullIdx.analysisCompleteness.securityAnalysisPerformed, true);
    assert.strictEqual(fullIdx.analysisCompleteness.staticAnalysisPerformed, true);
    assert.strictEqual(fullIdx.analysisCompleteness.architectureAnalysisPerformed, true);
    assert(fullIdx.symbols.applicationSymbolsCount > 0);
    assert(fullIdx.inventory.metrics.applicationCode.codeLines > 0);
  });

  await finish();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
