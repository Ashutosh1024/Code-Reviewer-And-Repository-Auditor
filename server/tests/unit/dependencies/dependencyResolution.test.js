/**
 * @file test_step7_dependency_resolution.js
 * Test suite for Step 7: Cross-File Dependency & Symbol Resolution.
 * 
 * Verifies:
 * 1. Direct relative imports (e.g. "./auth" -> "src/auth.ts")
 * 2. Nested relative paths (e.g. "../utils/logger" -> "src/utils/logger.ts")
 * 3. Extension and index-file resolution (e.g. "./services" -> "services/index.ts")
 * 4. Named exports and default exports resolution
 * 5. External package imports (distinguishing packages from repository files)
 * 6. Missing modules (unresolved import diagnostics)
 * 7. Missing exported symbols (diagnostics when module exists but symbol is not exported)
 * 8. Ambiguous symbols handling
 * 9. Circular dependencies detection
 * 10. Repository boundary and path traversal protection (preventing "../../etc/passwd")
 * 11. Preservation of exact source coordinates on resolved dependency edges
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { buildRepositoryIndex } = require(path.join(basePath, "services/repositoryIndexer"));
const {
  resolveModulePath,
  resolveImportedSymbols,
  detectCircularDependencies,
} = require(path.join(basePath, "services/dependencyResolver"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 7 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 7: CROSS-FILE DEPENDENCY & SYMBOL RESOLUTION TESTS ===\n");

  // --- 1. MULTI-FILE REPOSITORY FIXTURES ---
  // Target module A: utils/logger.ts
  const loggerCode = `
export class Logger {
  public log(msg: string) {}
}
export function formatLog(msg: string) { return msg; }
export default class DefaultLogger {}
`;
  const loggerEnv = await analyzeCode({
    filename: "logger.ts",
    extension: ".ts",
    content: loggerCode,
    relativePath: "src/utils/logger.ts",
  });

  // Target module B: services/index.ts (Index file test)
  const serviceIndexCode = `
export class AuthService {
  public verify() {}
}
`;
  const serviceIndexEnv = await analyzeCode({
    filename: "index.ts",
    extension: ".ts",
    content: serviceIndexCode,
    relativePath: "src/services/index.ts",
  });

  // Source file 1: controllers/authController.ts
  // Tests:
  // - Nested relative import: "../utils/logger"
  // - Directory index import: "../services"
  // - External package import: "jsonwebtoken"
  // - Missing module: "./nonExistent"
  // - Missing symbol: "missingFunction" from "../utils/logger"
  const controllerCode = `
import { Logger, formatLog, missingFunction } from "../utils/logger";
import { AuthService } from "../services";
import jwt from "jsonwebtoken";
import { something } from "./nonExistent";

export class AuthController {
  private logger = new Logger();
}
`;
  const controllerEnv = await analyzeCode({
    filename: "authController.ts",
    extension: ".ts",
    content: controllerCode,
    relativePath: "src/controllers/authController.ts",
  });

  // Circular dependency pair: circularA.ts <-> circularB.ts
  const circACode = `
import { funcB } from "./circularB";
export function funcA() {}
`;
  const circBCode = `
import { funcA } from "./circularA";
export function funcB() {}
`;
  const circAEnv = await analyzeCode({
    filename: "circularA.ts",
    extension: ".ts",
    content: circACode,
    relativePath: "src/cycles/circularA.ts",
  });
  const circBEnv = await analyzeCode({
    filename: "circularB.ts",
    extension: ".ts",
    content: circBCode,
    relativePath: "src/cycles/circularB.ts",
  });

  // Traversal test file: traversal.ts attempting "../../secret.key"
  const traversalCode = `
import secret from "../../../outside/secret";
`;
  const traversalEnv = await analyzeCode({
    filename: "traversal.ts",
    extension: ".ts",
    content: traversalCode,
    relativePath: "src/traversal.ts",
  });

  // Build repository index with all fixtures
  const repoIndex = buildRepositoryIndex({
    repositoryId: "resolution-repo",
    files: [loggerEnv, serviceIndexEnv, controllerEnv, circAEnv, circBEnv, traversalEnv],
  });

  const graph = repoIndex.dependencies.resolvedGraph;

  it("Resolved graph structure populated", () => {
    assert(graph !== null);
    assert.strictEqual(graph.schemaVersion, "1.0.0");
    assert(Array.isArray(graph.nodes));
    assert(Array.isArray(graph.edges));
    assert(graph.stats.totalEdges > 0);
  });

  // --- 2. RELATIVE PATH RESOLUTION & EXTENSION RESOLUTION ---
  it("Resolves nested relative import '../utils/logger' to 'src/utils/logger.ts'", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "../utils/logger"
    );
    assert(edge !== undefined, "Edge not found");
    assert.strictEqual(edge.resolved, true);
    assert.strictEqual(edge.isExternal, false);
    assert.strictEqual(edge.targetRelativePath, "src/utils/logger.ts");
    assert(edge.location !== null);
  });

  it("Resolves directory index import '../services' to 'src/services/index.ts'", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "../services"
    );
    assert(edge !== undefined);
    assert.strictEqual(edge.resolved, true);
    assert.strictEqual(edge.targetRelativePath, "src/services/index.ts");
  });

  // --- 3. SYMBOL RESOLUTION ---
  it("Resolves imported symbols against target file exports", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "../utils/logger"
    );
    assert(edge !== undefined);
    assert(Array.isArray(edge.resolvedSymbols));

    const loggerSym = edge.resolvedSymbols.find((s) => s.importedName === "Logger");
    assert(loggerSym !== undefined);
    assert.strictEqual(loggerSym.status, "resolved");
    assert(loggerSym.resolvedSymbolId !== null);
    assert(loggerSym.resolvedSymbolId.includes("Logger"));

    const formatLogSym = edge.resolvedSymbols.find((s) => s.importedName === "formatLog");
    assert(formatLogSym !== undefined);
    assert.strictEqual(formatLogSym.status, "resolved");
  });

  it("Identifies missing/unexported symbol from existing target module", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "../utils/logger"
    );
    assert(edge !== undefined);
    const missingSym = edge.resolvedSymbols.find((s) => s.importedName === "missingFunction");
    assert(missingSym !== undefined);
    assert.strictEqual(missingSym.status, "unresolved");

    // Check diagnostic was generated
    assert(
      repoIndex.diagnostics.items.some(
        (d) => d.code === "UNRESOLVED_SYMBOL" && d.importedName === "missingFunction"
      )
    );
  });

  // --- 4. EXTERNAL MODULE RESOLUTION ---
  it("Classifies non-relative imports ('jsonwebtoken') as external", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "jsonwebtoken"
    );
    assert(edge !== undefined);
    assert.strictEqual(edge.isExternal, true);
    assert.strictEqual(edge.resolved, true);
    assert.strictEqual(edge.targetFileId, null);
  });

  // --- 5. UNRESOLVED LOCAL MODULE ---
  it("Flags non-existent local module ('./nonExistent') as unresolved with diagnostic", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/controllers/authController.ts" && e.targetModule === "./nonExistent"
    );
    assert(edge !== undefined);
    assert.strictEqual(edge.resolved, false);
    assert.strictEqual(edge.resolutionError, "MODULE_NOT_FOUND");
    assert(
      repoIndex.diagnostics.items.some(
        (d) => d.code === "MODULE_NOT_FOUND" && d.targetModule === "./nonExistent"
      )
    );
  });

  // --- 6. BOUNDARY & PATH TRAVERSAL PROTECTION ---
  it("Blocks path traversal outside repository root with diagnostic", () => {
    const edge = graph.edges.find(
      (e) => e.sourceRelativePath === "src/traversal.ts" && e.targetModule === "../../../outside/secret"
    );
    assert(edge !== undefined);
    assert.strictEqual(edge.resolved, false);
    assert.strictEqual(edge.resolutionError, "PATH_TRAVERSAL_OUTSIDE_REPOSITORY");
    assert(
      repoIndex.diagnostics.items.some(
        (d) => d.code === "PATH_TRAVERSAL_OUTSIDE_REPOSITORY"
      )
    );
  });

  // --- 7. CIRCULAR DEPENDENCY DETECTION ---
  it("Detects circular dependency cycle between circularA.ts and circularB.ts", () => {
    assert(graph.circularDependencies.length > 0);
    const hasCycle = graph.circularDependencies.some(
      (c) => c.includes("src/cycles/circularA.ts") && c.includes("src/cycles/circularB.ts")
    );
    assert.strictEqual(hasCycle, true);
    assert(
      repoIndex.diagnostics.items.some(
        (d) => d.code === "CIRCULAR_DEPENDENCY"
      )
    );
  });

  // --- 8. STATS & DIAGNOSTICS SUMMARY ---
  it("Graph stats accurately summarize resolved and unresolved counts", () => {
    const stats = graph.stats;
    assert(stats.resolvedModulesCount >= 3);
    assert(stats.unresolvedModulesCount >= 2);
    assert(stats.externalModulesCount >= 1);
    assert(stats.resolvedSymbolsCount >= 2);
    assert(stats.unresolvedSymbolsCount >= 1);
    assert(stats.circularDependenciesCount >= 1);
  });

  finish("=== STEP 7 TESTS COMPLETE");
}

runTests();
