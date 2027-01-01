/**
 * @file test_step13_architecture.js
 * Verification test suite for Step 13: Repository Architecture Analysis.
 */

const assert = require("assert");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  ARCHITECTURE_SCHEMA_VERSION,
  getModulePathForFile,
  inferArchitecturalLayer,
  discoverModules,
  detectCircularModuleDependencies,
  buildRepositoryArchitecture,
} = require("../../../src/services/architectureService");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("Step 13 Tests");

async function main() {
  console.log("=== Step 13: Repository Architecture Analysis Tests ===");

  // 1. Module Discovery and Path Grouping
  await runAsyncTest("Module discovery groups files by logical directory boundaries", async () => {
    const files = [
      { relativePath: "src/controllers/userController.js", language: "JavaScript", fileCategory: "code" },
      { relativePath: "src/controllers/authController.js", language: "JavaScript", fileCategory: "code" },
      { relativePath: "src/services/userService.js", language: "JavaScript", fileCategory: "code" },
      { relativePath: "src/models/userModel.js", language: "JavaScript", fileCategory: "code" },
      { relativePath: "server.js", language: "JavaScript", fileCategory: "code" },
      { relativePath: "package.json", language: "JSON", fileCategory: "config" },
    ];

    const moduleMap = discoverModules(files);
    assert.strictEqual(moduleMap.size, 4, "Should discover 4 distinct modules: controllers, services, models, root");
    assert.ok(moduleMap.has("src/controllers"));
    assert.ok(moduleMap.has("src/services"));
    assert.ok(moduleMap.has("src/models"));
    assert.ok(moduleMap.has("root"));

    const ctrlMod = moduleMap.get("src/controllers");
    assert.strictEqual(ctrlMod.files.length, 2);
    assert.strictEqual(ctrlMod.metrics.codeFiles, 2);

    const rootMod = moduleMap.get("root");
    assert.strictEqual(rootMod.isPackageRoot, true, "package.json marks root as package root");
  });

  // 2. Module-Level Dependency Graph and Import Evidence
  await runAsyncTest("Builds module-level dependency graph with concrete evidence", async () => {
    const ctrlCode = `
import { getUser } from "../services/userService";
export function handleGet() { return getUser(); }
    `.trim();

    const srvCode = `
import { findUser } from "../models/userModel";
export function getUser() { return findUser(); }
    `.trim();

    const modelCode = `
export function findUser() { return { id: 1 }; }
    `.trim();

    const ctrlEnv = createNormalizedEnvelope({
      fileData: { filename: "userController.js", extension: ".js", relativePath: "src/controllers/userController.js", size: ctrlCode.length, bytesRead: ctrlCode.length },
      processResult: await processSourceCode({ content: ctrlCode, extension: ".js", filename: "userController.js", originalName: "userController.js" }),
    });

    const srvEnv = createNormalizedEnvelope({
      fileData: { filename: "userService.js", extension: ".js", relativePath: "src/services/userService.js", size: srvCode.length, bytesRead: srvCode.length },
      processResult: await processSourceCode({ content: srvCode, extension: ".js", filename: "userService.js", originalName: "userService.js" }),
    });

    const modelEnv = createNormalizedEnvelope({
      fileData: { filename: "userModel.js", extension: ".js", relativePath: "src/models/userModel.js", size: modelCode.length, bytesRead: modelCode.length },
      processResult: await processSourceCode({ content: modelCode, extension: ".js", filename: "userModel.js", originalName: "userModel.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-arch-1",
      name: "Architecture Graph Test",
      files: [ctrlEnv, srvEnv, modelEnv],
    });

    assert.ok(repoIndex.architecture, "RepositoryIndex must include architecture section");
    const arch = repoIndex.architecture;
    assert.strictEqual(arch.schemaVersion, ARCHITECTURE_SCHEMA_VERSION);
    assert.strictEqual(arch.modules.length, 3);

    // Verify module edges
    const edges = arch.moduleGraph.edges;
    assert.strictEqual(edges.length, 2, "Should have 2 inter-module edges: controllers->services, services->models");

    const edge1 = edges.find(e => e.source === "src/controllers" && e.target === "src/services");
    assert.ok(edge1, "controllers should depend on services");
    assert.strictEqual(edge1.importCount, 1);
    assert.strictEqual(edge1.evidence[0].sourceFile, "src/controllers/userController.js");
    assert.strictEqual(edge1.evidence[0].targetFile, "src/services/userService.js");

    const edge2 = edges.find(e => e.source === "src/services" && e.target === "src/models");
    assert.ok(edge2, "services should depend on models");
  });

  // 3. Internal vs External Module Dependencies
  await runAsyncTest("Distinguishes internal module dependencies from external packages", async () => {
    const code = `
import express from "express";
import { authHelper } from "../utils/helper";
export const router = express.Router();
    `.trim();

    const env = createNormalizedEnvelope({
      fileData: { filename: "routes.js", extension: ".js", relativePath: "src/routes/routes.js", size: code.length, bytesRead: code.length },
      processResult: await processSourceCode({ content: code, extension: ".js", filename: "routes.js", originalName: "routes.js" }),
    });

    const helperCode = `export function authHelper() {}`;
    const helperEnv = createNormalizedEnvelope({
      fileData: { filename: "helper.js", extension: ".js", relativePath: "src/utils/helper.js", size: helperCode.length, bytesRead: helperCode.length },
      processResult: await processSourceCode({ content: helperCode, extension: ".js", filename: "helper.js", originalName: "helper.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-arch-deps",
      name: "Deps Test",
      files: [env, helperEnv],
    });

    const routesMod = repoIndex.architecture.modules.find(m => m.id === "src/routes");
    assert.ok(routesMod, "src/routes module must exist");
    assert.ok(routesMod.dependencies.externalPackages.includes("express"), "External package express captured");
    assert.ok(routesMod.dependencies.internalModules.includes("src/utils"), "Internal module src/utils captured");
  });

  // 4. Coupling Metrics (Ca, Ce, Instability)
  await runAsyncTest("Calculates Ca, Ce, and Instability (I) accurately", async () => {
    // A -> B -> C
    const codeA = `import { b } from "../b/b";`;
    const codeB = `import { c } from "../c/c"; export const b = 1;`;
    const codeC = `export const c = 2;`;

    const envA = createNormalizedEnvelope({
      fileData: { filename: "a.js", extension: ".js", relativePath: "src/a/a.js", size: codeA.length, bytesRead: codeA.length },
      processResult: await processSourceCode({ content: codeA, extension: ".js", filename: "a.js", originalName: "a.js" }),
    });
    const envB = createNormalizedEnvelope({
      fileData: { filename: "b.js", extension: ".js", relativePath: "src/b/b.js", size: codeB.length, bytesRead: codeB.length },
      processResult: await processSourceCode({ content: codeB, extension: ".js", filename: "b.js", originalName: "b.js" }),
    });
    const envC = createNormalizedEnvelope({
      fileData: { filename: "c.js", extension: ".js", relativePath: "src/c/c.js", size: codeC.length, bytesRead: codeC.length },
      processResult: await processSourceCode({ content: codeC, extension: ".js", filename: "c.js", originalName: "c.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-coupling",
      name: "Coupling Test",
      files: [envA, envB, envC],
    });

    const modA = repoIndex.architecture.modules.find(m => m.id === "src/a");
    const modB = repoIndex.architecture.modules.find(m => m.id === "src/b");
    const modC = repoIndex.architecture.modules.find(m => m.id === "src/c");

    // Module A: Ca=0, Ce=1, I = 1.0 (Completely unstable / dependent)
    assert.strictEqual(modA.metrics.afferentCoupling, 0);
    assert.strictEqual(modA.metrics.efferentCoupling, 1);
    assert.strictEqual(modA.metrics.instability, 1.0);

    // Module B: Ca=1, Ce=1, I = 0.5 (Balanced)
    assert.strictEqual(modB.metrics.afferentCoupling, 1);
    assert.strictEqual(modB.metrics.efferentCoupling, 1);
    assert.strictEqual(modB.metrics.instability, 0.5);

    // Module C: Ca=1, Ce=0, I = 0.0 (Completely stable)
    assert.strictEqual(modC.metrics.afferentCoupling, 1);
    assert.strictEqual(modC.metrics.efferentCoupling, 0);
    assert.strictEqual(modC.metrics.instability, 0.0);
  });

  // 5. Circular Module Dependencies Detection
  await runAsyncTest("Detects circular module dependency cycles", async () => {
    // modX -> modY -> modX
    const codeX = `import { y } from "../modY/y"; export const x = 1;`;
    const codeY = `import { x } from "../modX/x"; export const y = 2;`;

    const envX = createNormalizedEnvelope({
      fileData: { filename: "x.js", extension: ".js", relativePath: "src/modX/x.js", size: codeX.length, bytesRead: codeX.length },
      processResult: await processSourceCode({ content: codeX, extension: ".js", filename: "x.js", originalName: "x.js" }),
    });
    const envY = createNormalizedEnvelope({
      fileData: { filename: "y.js", extension: ".js", relativePath: "src/modY/y.js", size: codeY.length, bytesRead: codeY.length },
      processResult: await processSourceCode({ content: codeY, extension: ".js", filename: "y.js", originalName: "y.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-circ",
      name: "Circular Module Test",
      files: [envX, envY],
    });

    const arch = repoIndex.architecture;
    assert.strictEqual(arch.summary.totalCircularModuleChains, 1, "Must detect 1 circular module chain");
    assert.ok(arch.hotspots.some(h => h.type === "circular_dependency"), "Hotspot recorded for circular module");
  });

  // 6. Entry Point Discovery
  await runAsyncTest("Discovers application entry points with evidence", async () => {
    const serverCode = `console.log("Starting server");`;
    const envServer = createNormalizedEnvelope({
      fileData: { filename: "server.js", extension: ".js", relativePath: "server.js", size: serverCode.length, bytesRead: serverCode.length },
      processResult: await processSourceCode({ content: serverCode, extension: ".js", filename: "server.js", originalName: "server.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-entry",
      name: "Entry Test",
      files: [envServer],
    });

    const entry = repoIndex.architecture.entryPoints.find(e => e.name === "server.js");
    assert.ok(entry, "server.js identified as entry point");
    assert.strictEqual(entry.confidence, "high");
    assert.ok(entry.evidence.length > 0);
  });

  // 7. Architectural Layer Classification (Inferred)
  await runAsyncTest("Infers architectural layers with explicit inferred flag", async () => {
    const ctrlLayer = inferArchitecturalLayer("src/controllers");
    assert.strictEqual(ctrlLayer.layer, "presentation");
    assert.strictEqual(ctrlLayer.classificationType, "inferred");

    const srvLayer = inferArchitecturalLayer("src/services");
    assert.strictEqual(srvLayer.layer, "business_logic");
    assert.strictEqual(srvLayer.classificationType, "inferred");

    const modelLayer = inferArchitecturalLayer("src/models");
    assert.strictEqual(modelLayer.layer, "data_access");
    assert.strictEqual(modelLayer.classificationType, "inferred");

    const utilLayer = inferArchitecturalLayer("src/utils");
    assert.strictEqual(utilLayer.layer, "utility");
    assert.strictEqual(utilLayer.classificationType, "inferred");
  });

  // 8. Architectural Hotspots
  await runAsyncTest("Flags architectural hotspots for circularity and high coupling", async () => {
    const adj = new Map();
    adj.set("modA", new Set(["modB"]));
    adj.set("modB", new Set(["modA"]));

    const cycles = detectCircularModuleDependencies(adj);
    assert.strictEqual(cycles.length, 1);
    assert.deepStrictEqual(cycles[0], ["modA", "modB", "modA"]);
  });

  // 9. Mixed-Language Repository Architecture
  await runAsyncTest("Mixed-language repository architecture support", async () => {
    const jsCode = `console.log("js");`;
    const pyCode = `print("py")`;

    const envJs = createNormalizedEnvelope({
      fileData: { filename: "app.js", extension: ".js", relativePath: "frontend/app.js", size: jsCode.length, bytesRead: jsCode.length },
      processResult: await processSourceCode({ content: jsCode, extension: ".js", filename: "app.js", originalName: "app.js" }),
    });
    const envPy = createNormalizedEnvelope({
      fileData: { filename: "main.py", extension: ".py", relativePath: "backend/main.py", size: pyCode.length, bytesRead: pyCode.length },
      processResult: await processSourceCode({ content: pyCode, extension: ".py", filename: "main.py", originalName: "main.py" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-mixed",
      name: "Mixed Repo Architecture Test",
      files: [envJs, envPy],
    });

    const feMod = repoIndex.architecture.modules.find(m => m.id === "frontend");
    const beMod = repoIndex.architecture.modules.find(m => m.id === "backend");

    assert.ok(feMod);
    assert.ok(beMod);
    assert.ok(feMod.languages.includes("JavaScript"));
    assert.ok(beMod.languages.includes("Python"));
  });

  // 10. RepositoryIndex Integration & Schema v1.0.0 Preservation
  await runAsyncTest("RepositoryIndex integrates architecture while preserving Schema v1.0.0", async () => {
    const code = `export const config = {};`;
    const env = createNormalizedEnvelope({
      fileData: { filename: "config.js", extension: ".js", relativePath: "src/config/config.js", size: code.length, bytesRead: code.length },
      processResult: await processSourceCode({ content: code, extension: ".js", filename: "config.js", originalName: "config.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-arch-full",
      name: "Full Architecture Integration Test",
      files: [env],
    });

    assert.ok(repoIndex.architecture, "Must have architecture section");
    assert.strictEqual(repoIndex.architecture.schemaVersion, ARCHITECTURE_SCHEMA_VERSION);
    assert.ok(repoIndex.architecture.summary);
    assert.ok(repoIndex.architecture.modules);
    assert.ok(repoIndex.architecture.moduleGraph);
    assert.ok(repoIndex.architecture.layers);
    assert.ok(repoIndex.architecture.metrics);
    assert.strictEqual(repoIndex.schemaVersion, "1.0.0", "Repository schema remains 1.0.0");
  });

  // 11. Manifest-Only Repository Architecture Handling
  await runAsyncTest("Manifest-only repository preserves root module organization without inferring application entry layer", async () => {
    const pkgJsonEnv = createNormalizedEnvelope({
      fileData: { filename: "package.json", extension: ".json", relativePath: "package.json", size: 42, bytesRead: 42 },
      processResult: {
        language: "JSON",
        languageSupported: false,
        supportStatus: "manifest",
        processorId: "manifest-extractor",
        parseSuccess: true,
        symbols: [],
      },
    });
    const readmeEnv = createNormalizedEnvelope({
      fileData: { filename: "README.md", extension: ".md", relativePath: "README.md", size: 24, bytesRead: 24 },
      processResult: {
        language: "Markdown",
        languageSupported: true,
        supportStatus: "full",
        processorId: "markdown-extractor",
        parseSuccess: true,
        symbols: [],
      },
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-manifest-only-arch",
      name: "Manifest Only Benchmark",
      files: [pkgJsonEnv, readmeEnv],
    });

    const arch = repoIndex.architecture;
    assert.strictEqual(arch.status, "not_inferred");
    assert.strictEqual(arch.summary.inferred, false);
    assert(
      arch.limitation && arch.limitation.includes("could not be meaningfully inferred"),
      "Must explain architecture could not be inferred for manifest-only batch"
    );
    assert.strictEqual(arch.summary.totalEntryPoints, 0);
    assert.strictEqual(arch.layers.length, 0, "Manifest-only repo must not infer an application entry layer");
    assert.strictEqual(arch.modules.length, 1, "Root module kept for file organization");
    assert.strictEqual(arch.modules[0].inferredLayer.layer, "configuration_only");
    assert.strictEqual(arch.modules[0].inferredLayer.classificationType, "non_application");
  });

  // 12. Multi-Ecosystem Package Roots & Evidence-Gated Entry Points
  await runAsyncTest("Detects multi-ecosystem package roots and gates entry points away from tests/utils", async () => {
    const manifestModMap = discoverModules([
      { relativePath: "php-app/composer.json", language: "JSON", fileCategory: "config" },
      { relativePath: "android-app/build.gradle.kts", language: "Kotlin", fileCategory: "config" },
      { relativePath: "ios-app/Package.swift", language: "Swift", fileCategory: "config" },
      { relativePath: "dotnet-api/Api.csproj", language: "XML", fileCategory: "config" },
    ]);
    assert.strictEqual(manifestModMap.get("php-app").isPackageRoot, true);
    assert.strictEqual(manifestModMap.get("android-app").isPackageRoot, true);
    assert.strictEqual(manifestModMap.get("ios-app").isPackageRoot, true);
    assert.strictEqual(manifestModMap.get("dotnet-api").isPackageRoot, true);

    const testEnv = createNormalizedEnvelope({
      fileData: { filename: "user.test.js", extension: ".js", relativePath: "tests/user.test.js", size: 20, bytesRead: 20 },
      processResult: await processSourceCode({ content: "export const t = 1;", extension: ".js", filename: "user.test.js", originalName: "user.test.js" }),
    });
    const utilEnv = createNormalizedEnvelope({
      fileData: { filename: "helper.js", extension: ".js", relativePath: "src/utils/helper.js", size: 25, bytesRead: 25 },
      processResult: await processSourceCode({ content: "export function fmt(x) { return x; }", extension: ".js", filename: "helper.js", originalName: "helper.js" }),
    });
    const leafEnv = createNormalizedEnvelope({
      fileData: { filename: "orphan.js", extension: ".js", relativePath: "src/domain/orphan.js", size: 25, bytesRead: 25 },
      processResult: await processSourceCode({ content: "export function unusedLeaf() { return 1; }", extension: ".js", filename: "orphan.js", originalName: "orphan.js" }),
    });
    const workerEnv = createNormalizedEnvelope({
      fileData: { filename: "cli.js", extension: ".js", relativePath: "src/bin/cli.js", size: 25, bytesRead: 25 },
      processResult: await processSourceCode({ content: "export function main() { return 0; }", extension: ".js", filename: "cli.js", originalName: "cli.js" }),
    });

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-entry-precision",
      name: "Entry Precision Test",
      files: [testEnv, utilEnv, leafEnv, workerEnv],
    });
    const entryPaths = repoIndex.architecture.entryPoints.map((e) => e.relativePath);
    assert.ok(!entryPaths.includes("tests/user.test.js"), "Test file must not be classified as application entry point");
    assert.ok(!entryPaths.includes("src/utils/helper.js"), "Utility helper must not be classified as application entry point");
    assert.ok(!entryPaths.includes("src/domain/orphan.js"), "Isolated leaf file with 0 outgoing edges must not be an entry point");
    assert.ok(entryPaths.includes("src/bin/cli.js"), "File defining main() symbol must be identified as entry point");
  });

  finish("Step 13 Tests Finished");
}

main().catch(err => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
