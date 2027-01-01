/**
 * @file test_step14_change_impact.js
 * Verification test suite for Step 14: Change Impact Analysis.
 */

const assert = require("assert");
const { processSourceCode } = require("../../../src/parsers/universalProcessor");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  CHANGE_IMPACT_SCHEMA_VERSION,
  buildReverseFileDependencyMap,
  buildReverseCallMap,
  buildReverseModuleMap,
  analyzeFileImpact,
  analyzeSymbolImpact,
  analyzeModuleImpact,
  computeBlastRadius,
  analyzeChangeImpact,
} = require("../../../src/services/changeImpactService");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("Step 14 Tests");

async function main() {
  console.log("=== Step 14: Change Impact Analysis Tests ===");

  // Helper to build envelopes quickly
  async function makeEnvelope(relPath, code) {
    const filename = relPath.split("/").pop();
    const ext = "." + filename.split(".").pop();
    const rawResult = await processSourceCode({
      content: code,
      extension: ext,
      filename,
      originalName: filename,
    });
    return createNormalizedEnvelope({
      fileData: {
        filename,
        extension: ext,
        relativePath: relPath,
        size: code.length,
        bytesRead: code.length,
      },
      processResult: rawResult,
      metrics: { totalLines: 5, blankLines: 0, commentLines: 0, codeLines: 5 },
    });
  }

  // 1. Direct and Transitive File Dependencies
  await runAsyncTest("Traces direct and transitive file impact with propagation paths", async () => {
    // model -> service -> controller
    const modelCode = `export const User = { id: 1 };`;
    const serviceCode = `import { User } from "../models/userModel"; export function getUser() { return User; }`;
    const controllerCode = `import { getUser } from "../services/userService"; export function handleUser() { return getUser(); }`;

    const envModel = await makeEnvelope("src/models/userModel.js", modelCode);
    const envService = await makeEnvelope("src/services/userService.js", serviceCode);
    const envController = await makeEnvelope("src/controllers/userController.js", controllerCode);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-files",
      name: "File Impact Test",
      files: [envModel, envService, envController],
    });

    const impact = analyzeFileImpact({
      changedFiles: ["src/models/userModel.js"],
      repositoryIndex: repoIndex,
    });

    assert.strictEqual(impact.totalAffectedFiles, 2, "2 files should be affected");
    assert.strictEqual(impact.totalDirectFiles, 1, "1 direct file (userService.js)");
    assert.strictEqual(impact.totalTransitiveFiles, 1, "1 transitive file (userController.js)");

    const directFile = impact.affectedFiles.find(f => f.relativePath === "src/services/userService.js");
    assert.ok(directFile);
    assert.strictEqual(directFile.impactType, "direct");
    assert.strictEqual(directFile.depth, 1);
    assert.deepStrictEqual(directFile.propagationPath, ["src/models/userModel.js", "src/services/userService.js"]);

    const transitiveFile = impact.affectedFiles.find(f => f.relativePath === "src/controllers/userController.js");
    assert.ok(transitiveFile);
    assert.strictEqual(transitiveFile.impactType, "transitive");
    assert.strictEqual(transitiveFile.depth, 2);
    assert.deepStrictEqual(transitiveFile.propagationPath, ["src/models/userModel.js", "src/services/userService.js", "src/controllers/userController.js"]);
  });

  // 2. Function and Caller Impact Tracing
  await runAsyncTest("Traces direct and transitive symbol callers from call graph", async () => {
    // helper -> compute -> runner
    const helperCode = `
export function dbFetch() { return "raw"; }
export function computeData() { return dbFetch(); }
export function runProcess() { return computeData(); }
    `.trim();

    const env = await makeEnvelope("src/pipeline.js", helperCode);
    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-sym",
      name: "Symbol Impact Test",
      files: [env],
    });

    const impact = analyzeSymbolImpact({
      changedSymbols: ["dbFetch"],
      repositoryIndex: repoIndex,
    });

    assert.strictEqual(impact.totalAffectedSymbols, 2, "2 callers affected: computeData, runProcess");
    const directCaller = impact.affectedSymbols.find(s => s.symbolName === "computeData");
    assert.ok(directCaller, "computeData is direct caller");
    assert.strictEqual(directCaller.impactType, "direct");
    assert.strictEqual(directCaller.depth, 1);

    const transitiveCaller = impact.affectedSymbols.find(s => s.symbolName === "runProcess");
    assert.ok(transitiveCaller, "runProcess is transitive caller");
    assert.strictEqual(transitiveCaller.impactType, "transitive");
    assert.strictEqual(transitiveCaller.depth, 2);
    assert.deepStrictEqual(transitiveCaller.propagationPath, ["dbFetch", "computeData", "runProcess"]);
  });

  // 3. Module-Level Impact Tracing
  await runAsyncTest("Traces module-level impact through architecture module graph", async () => {
    const envA = await makeEnvelope("src/models/m.js", `export const m = 1;`);
    const envB = await makeEnvelope("src/services/s.js", `import { m } from "../models/m"; export const s = m + 1;`);
    const envC = await makeEnvelope("src/controllers/c.js", `import { s } from "../services/s"; export const c = s + 1;`);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-mod",
      name: "Module Impact Test",
      files: [envA, envB, envC],
    });

    const impact = analyzeModuleImpact({
      changedModules: ["src/models"],
      repositoryIndex: repoIndex,
    });

    assert.strictEqual(impact.totalAffectedModules, 2, "2 modules affected: services and controllers");
    const directMod = impact.affectedModules.find(m => m.moduleId === "src/services");
    assert.ok(directMod);
    assert.strictEqual(directMod.impactType, "direct");

    const transMod = impact.affectedModules.find(m => m.moduleId === "src/controllers");
    assert.ok(transMod);
    assert.strictEqual(transMod.impactType, "transitive");
  });

  // 4. Circular Dependency Handling (No Infinite Loops)
  await runAsyncTest("Safely traverses circular dependencies without infinite recursion", async () => {
    // circA <-> circB
    const codeA = `import { b } from "./circB"; export const a = 1;`;
    const codeB = `import { a } from "./circA"; export const b = 2;`;

    const envA = await makeEnvelope("src/circA.js", codeA);
    const envB = await makeEnvelope("src/circB.js", codeB);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-circ",
      name: "Circular Impact Test",
      files: [envA, envB],
    });

    const impact = analyzeFileImpact({
      changedFiles: ["src/circA.js"],
      repositoryIndex: repoIndex,
    });

    // circB imports circA -> circB is affected. circA already visited -> BFS terminates cleanly.
    assert.strictEqual(impact.totalAffectedFiles, 1);
    assert.strictEqual(impact.hasCircularDependency, true);
    assert.strictEqual(impact.affectedFiles[0].relativePath, "src/circB.js");
  });

  // 5. Duplicate Prevention (Diamond Dependencies)
  await runAsyncTest("Diamond dependency does not produce duplicate entries", async () => {
    // D is imported by B and C; both B and C are imported by A
    const codeD = `export const d = 1;`;
    const codeB = `import { d } from "./d"; export const b = d;`;
    const codeC = `import { d } from "./d"; export const c = d;`;
    const codeA = `import { b } from "./b"; import { c } from "./c"; export const a = b + c;`;

    const envD = await makeEnvelope("src/d.js", codeD);
    const envB = await makeEnvelope("src/b.js", codeB);
    const envC = await makeEnvelope("src/c.js", codeC);
    const envA = await makeEnvelope("src/a.js", codeA);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-diamond",
      name: "Diamond Test",
      files: [envD, envB, envC, envA],
    });

    const impact = analyzeFileImpact({
      changedFiles: ["src/d.js"],
      repositoryIndex: repoIndex,
    });

    const affectedPaths = impact.affectedFiles.map(f => f.relativePath);
    const uniquePaths = new Set(affectedPaths);
    assert.strictEqual(affectedPaths.length, uniquePaths.size, "Must have no duplicate files in affectedFiles");
    assert.strictEqual(impact.totalAffectedFiles, 3, "B, C, and A affected");
  });

  // 6. Impact Path Evidence
  await runAsyncTest("Preserves concrete evidence for each affected item", async () => {
    const codeA = `export const SecretKey = "abc";`;
    const codeB = `import { SecretKey } from "./a"; export function useSecret() { return SecretKey; }`;

    const envA = await makeEnvelope("src/a.js", codeA);
    const envB = await makeEnvelope("src/b.js", codeB);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-evidence",
      name: "Evidence Test",
      files: [envA, envB],
    });

    const impact = analyzeFileImpact({
      changedFiles: ["src/a.js"],
      repositoryIndex: repoIndex,
    });

    const affectedB = impact.affectedFiles[0];
    assert.ok(affectedB.evidence, "Evidence must be present");
    assert.ok(affectedB.evidence.importedSymbols.includes("SecretKey"));
    assert.strictEqual(affectedB.evidence.importedFrom, "src/a.js");
  });

  // 7. Blast Radius Calculation
  await runAsyncTest("Computes blast radius categories based on affected proportion", async () => {
    const low = computeBlastRadius({ totalAffectedFiles: 1, totalRepoFiles: 20, totalAffectedModules: 1, hasCircular: false });
    assert.strictEqual(low.blastRadius, "low");
    assert.strictEqual(low.isHighBlastRadius, false);

    const high = computeBlastRadius({ totalAffectedFiles: 5, totalRepoFiles: 10, totalAffectedModules: 3, hasCircular: false });
    assert.strictEqual(high.blastRadius, "critical");
    assert.strictEqual(high.isHighBlastRadius, true);
  });

  // 8. Confidence Distinction (Resolved vs Unresolved)
  await runAsyncTest("Distinguishes confirmed vs potential confidence", async () => {
    const code = `
function targetFn() {}
function callingFn() { targetFn(); }
    `.trim();

    const env = await makeEnvelope("src/calls.js", code);
    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-conf",
      name: "Confidence Test",
      files: [env],
    });

    const impact = analyzeSymbolImpact({
      changedSymbols: ["targetFn"],
      repositoryIndex: repoIndex,
    });

    assert.strictEqual(impact.totalAffectedSymbols, 1);
    assert.strictEqual(impact.affectedSymbols[0].confidence, "confirmed");
  });

  // 9. Mixed-Language Repositories
  await runAsyncTest("Change impact supports mixed-language repositories", async () => {
    const pyCode = `import sys\ndef handler(): return 1`;
    const jsCode = `export function run() {}`;

    const envPy = await makeEnvelope("backend/app.py", pyCode);
    const envJs = await makeEnvelope("frontend/index.js", jsCode);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-mixed-impact",
      name: "Mixed Impact Test",
      files: [envPy, envJs],
    });

    const impact = analyzeChangeImpact({
      changes: { files: ["backend/app.py"] },
      repositoryIndex: repoIndex,
    });

    assert.strictEqual(impact.schemaVersion, CHANGE_IMPACT_SCHEMA_VERSION);
    assert.ok(impact.summary);
  });

  // 10. RepositoryIndex Integration & Schema v1.0.0 Preservation
  await runAsyncTest("RepositoryIndex integrates changeImpact while preserving Schema v1.0.0", async () => {
    const code = `export const val = 1;`;
    const env = await makeEnvelope("src/val.js", code);

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-integrated",
      name: "Integrated Impact Test",
      files: [env],
    });

    assert.ok(repoIndex.changeImpact, "RepositoryIndex must include changeImpact");
    assert.strictEqual(typeof repoIndex.changeImpact.analyzeImpact, "function");

    const report = repoIndex.changeImpact.analyzeImpact({ files: ["src/val.js"] });
    assert.strictEqual(report.schemaVersion, CHANGE_IMPACT_SCHEMA_VERSION);
    assert.strictEqual(report.summary.totalAffectedFiles, 0, "No dependents for leaf file");
    assert.strictEqual(repoIndex.schemaVersion, "1.0.0", "Repository schema remains 1.0.0");
  });

  // 11. Precision fixes: overload/same-name call exclusion, canonical callerId visited key, and scaled blast radius
  await runAsyncTest("Excludes unrelated resolved callees, distinguishes same-named callers, and scales blast radius", async () => {
    const repoA = await makeEnvelope(
      "src/userRepo.js",
      `export class UserRepo { save(x) { return x; } }`
    );
    const repoB = await makeEnvelope(
      "src/orderRepo.js",
      `export class OrderRepo { save(x) { return x; } }`
    );
    const ctrlA = await makeEnvelope(
      "src/userCtrl.js",
      `import { UserRepo } from "./userRepo"; export function handle() { const r = new UserRepo(); return r.save(1); }`
    );
    const ctrlB = await makeEnvelope(
      "src/orderCtrl.js",
      `import { OrderRepo } from "./orderRepo"; import { handle as uHandle } from "./userCtrl"; export function handle() { uHandle(); const r = new OrderRepo(); return r.save(2); }`
    );

    const repoIndex = buildRepositoryIndex({
      repositoryId: "repo-impact-precision",
      name: "Impact Precision Test",
      files: [repoA, repoB, ctrlA, ctrlB],
    });

    const userSaveSym = repoIndex.symbols.items.find((s) => s.relativePath === "src/userRepo.js" && s.name === "save");
    assert.ok(userSaveSym, "Expected UserRepo.save symbol");
    const symImpact = analyzeSymbolImpact({
      changedSymbols: [userSaveSym.id],
      repositoryIndex: repoIndex,
    });
    const callerFiles = symImpact.affectedSymbols.map((s) => s.relativePath);
    assert.ok(callerFiles.includes("src/userCtrl.js"), "UserCtrl.handle calls UserRepo.save");
    assert.ok(callerFiles.includes("src/orderCtrl.js"), "Transitive caller OrderCtrl.handle (same name 'handle') must also be tracked via canonical symbolId");
    // Changing UserRepo.save directly must NOT attribute OrderRepo.save's direct call as depth=1 in orderCtrl
    const directCallers = symImpact.affectedSymbols.filter((s) => s.impactType === "direct").map((s) => s.relativePath);
    assert.deepStrictEqual(directCallers, ["src/userCtrl.js"]);

    // Large repo scaling: 8 affected files out of 200 (4%) must not inflate to 'critical'
    const largeLow = computeBlastRadius({ totalAffectedFiles: 8, totalRepoFiles: 200, totalAffectedModules: 1, hasCircular: false });
    assert.strictEqual(largeLow.blastRadius, "low");
    assert.strictEqual(largeLow.isHighBlastRadius, false);

    // Circular dependency elevates 'low' to 'medium'
    const circularMedium = computeBlastRadius({ totalAffectedFiles: 1, totalRepoFiles: 20, totalAffectedModules: 1, hasCircular: true });
    assert.strictEqual(circularMedium.blastRadius, "medium");
  });

  finish("Step 14 Tests Finished");
}

main().catch(err => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
