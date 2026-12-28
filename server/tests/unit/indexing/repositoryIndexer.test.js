/**
 * @file test_step6_repository_indexer.js
 * Test suite for Step 6: Repository Intelligence Engine - Foundation Indexer & Symbol Inventory.
 * 
 * Verifies:
 * 1. Multiple files from different categories (Code, Config, Document, Data, Unsupported)
 * 2. Duplicate file identities and relative paths detection
 * 3. Empty repositories
 * 4. Unsupported and malformed input handling
 * 5. Symbol inventory extraction with stable references and accurate source coordinates
 * 6. Dependency foundation extraction (imports, external/local, line coordinates)
 * 7. Repository-level processing status calculation
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { buildRepositoryIndex, REPO_SCHEMA_VERSION, createSymbolId } = require(path.join(basePath, "services/repositoryIndexer"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 6 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 6: REPOSITORY INDEXER & SYMBOL INVENTORY TESTS ===\n");

  // --- 1. MULTI-CATEGORY REPOSITORY INDEXING ---
  const tsCode = `
import { BaseService } from "./base";
import express from "express";

export class UserService extends BaseService {
  public async getUser(id: string) {
    return { id };
  }
}

export function helper() {}
`;
  const tsEnvelope = await analyzeCode({
    filename: "userService.ts",
    extension: ".ts",
    size: tsCode.length,
    bytesRead: tsCode.length,
    truncated: false,
    content: tsCode,
    relativePath: "src/services/userService.ts",
  });

  const jsonConfig = JSON.stringify({ name: "my-app", version: "1.0.0" }, null, 2);
  const jsonEnvelope = await analyzeCode({
    filename: "package.json",
    extension: ".json",
    size: jsonConfig.length,
    bytesRead: jsonConfig.length,
    truncated: false,
    content: jsonConfig,
    relativePath: "package.json",
  });

  const mdDoc = "# API Docs\n\n## Overview\n\nDetails here.\n";
  const mdEnvelope = await analyzeCode({
    filename: "README.md",
    extension: ".md",
    size: mdDoc.length,
    bytesRead: mdDoc.length,
    truncated: false,
    content: mdDoc,
    relativePath: "README.md",
  });

  const xmlData = `<project><groupId>org.audit</groupId></project>`;
  const xmlEnvelope = await analyzeCode({
    filename: "pom.xml",
    extension: ".xml",
    size: xmlData.length,
    bytesRead: xmlData.length,
    truncated: false,
    content: xmlData,
    relativePath: "pom.xml",
  });

  const unsupp = "random plain text file\n";
  const unsuppEnvelope = await analyzeCode({
    filename: "data.xyz",
    extension: ".xyz",
    size: unsupp.length,
    bytesRead: unsupp.length,
    truncated: false,
    content: unsupp,
    relativePath: "data/data.xyz",
  });

  const repoIndex = buildRepositoryIndex({
    repositoryId: "test-repo-123",
    name: "Sample Project",
    rootPath: "/workspace/my-repo",
    files: [tsEnvelope, jsonEnvelope, mdEnvelope, xmlEnvelope, unsuppEnvelope],
  });

  it("Repo: schemaVersion is 1.0.0", () => {
    assert.strictEqual(repoIndex.schemaVersion, REPO_SCHEMA_VERSION);
  });
  it("Repo: metadata correctly populated", () => {
    assert.strictEqual(repoIndex.repository.id, "test-repo-123");
    assert.strictEqual(repoIndex.repository.name, "Sample Project");
    assert.strictEqual(repoIndex.repository.rootPath, "/workspace/my-repo");
    assert.strictEqual(repoIndex.repository.status, "completed");
  });
  it("Repo: inventory aggregates all 5 files across categories", () => {
    assert.strictEqual(repoIndex.inventory.totalFiles, 5);
    assert.strictEqual(repoIndex.inventory.categoryCounts.code, 1);
    assert.strictEqual(repoIndex.inventory.categoryCounts.config, 1);
    assert.strictEqual(repoIndex.inventory.categoryCounts.document, 1);
    assert.strictEqual(repoIndex.inventory.categoryCounts.data, 1);
    assert.strictEqual(repoIndex.inventory.categoryCounts.unknown, 1);
  });
  it("Repo: metrics aggregated across repository files", () => {
    assert(repoIndex.inventory.metrics.totalLines > 20);
    assert(repoIndex.inventory.metrics.codeLines > 10);
    assert(repoIndex.inventory.metrics.totalBytes > 100);
  });

  // --- 2. SYMBOL INVENTORY & COORDINATE PRESERVATION ---
  it("Repo: symbol inventory extracted with stable identifiers and coordinates", () => {
    const symbols = repoIndex.symbols.items;
    assert(symbols.length > 0);

    const userClass = symbols.find((s) => s.name === "UserService");
    assert(userClass !== undefined);
    assert.strictEqual(userClass.kind, "class");
    assert.strictEqual(userClass.isExported, true);
    assert.strictEqual(userClass.extends, "BaseService");
    assert.strictEqual(userClass.relativePath, "src/services/userService.ts");
    assert(userClass.id.includes("UserService"));
    assert(userClass.line >= 1);
    assert(userClass.location !== null);
    assert.strictEqual(userClass.location.startLine, userClass.line);

    const getUserMethod = symbols.find((s) => s.name === "getUser");
    assert(getUserMethod !== undefined);
    assert.strictEqual(getUserMethod.kind, "method");
    assert.strictEqual(getUserMethod.isAsync, true);

    const helperFn = symbols.find((s) => s.name === "helper");
    assert(helperFn !== undefined);
    assert.strictEqual(helperFn.kind, "function");
  });

  it("Repo: document and configuration symbols preserved in inventory", () => {
    const symbols = repoIndex.symbols.items;
    assert(symbols.some((s) => s.name.includes("API Docs")));
    assert(symbols.some((s) => s.name === "name" && s.relativePath === "package.json"));
  });

  // --- 3. DEPENDENCY FOUNDATION ---
  it("Repo: dependency foundation captures local and external imports", () => {
    const deps = repoIndex.dependencies.items;
    assert(deps.length >= 2);

    const localDep = deps.find((d) => d.targetModule === "./base");
    assert(localDep !== undefined);
    assert.strictEqual(localDep.isExternal, false);
    assert.strictEqual(localDep.sourceRelativePath, "src/services/userService.ts");
    assert(localDep.location !== null);

    const extDep = deps.find((d) => d.targetModule === "express");
    assert(extDep !== undefined);
    assert.strictEqual(extDep.isExternal, true);
  });

  // --- 4. DUPLICATE FILE IDENTITIES & PATHS ---
  const dupFile1 = { ...tsEnvelope, identity: { ...tsEnvelope.identity, filename: "dup-id", relativePath: "common/path.ts" } };
  const dupFile2 = { ...tsEnvelope, identity: { ...tsEnvelope.identity, filename: "dup-id", relativePath: "common/path.ts" } };

  const dupIndex = buildRepositoryIndex({
    repositoryId: "dup-repo",
    files: [dupFile1, dupFile2],
  });

  it("Repo: detects duplicate file IDs and relative paths with diagnostics", () => {
    assert.strictEqual(dupIndex.inventory.totalFiles, 2);
    assert(dupIndex.diagnostics.totalDiagnostics >= 2);
    assert(dupIndex.diagnostics.items.some((d) => d.code === "DUPLICATE_FILE_ID"));
    assert(dupIndex.diagnostics.items.some((d) => d.code === "DUPLICATE_RELATIVE_PATH"));
  });

  // --- 5. EMPTY REPOSITORY ---
  const emptyIndex = buildRepositoryIndex({
    repositoryId: "empty-repo",
    files: [],
  });

  it("Repo: handles empty repository gracefully", () => {
    assert.strictEqual(emptyIndex.inventory.totalFiles, 0);
    assert.strictEqual(emptyIndex.repository.status, "empty");
    assert.strictEqual(emptyIndex.symbols.totalSymbols, 0);
    assert.strictEqual(emptyIndex.dependencies.totalDeclarations, 0);
  });

  // --- 6. MALFORMED / NULL FILE ENTRIES ---
  const validFile = { ...tsEnvelope, code: { ...tsEnvelope.code, imports: [] }, structure: { ...tsEnvelope.structure, imports: [] } };
  const malformedIndex = buildRepositoryIndex({
    repositoryId: "malformed-repo",
    files: [null, undefined, "not-an-object", validFile],
  });

  it("Repo: ignores malformed entries and records error diagnostics", () => {
    assert.strictEqual(malformedIndex.inventory.totalFiles, 1);
    const malformedDiags = malformedIndex.diagnostics.items.filter((d) => d.code === "MALFORMED_FILE_ENTRY");
    assert.strictEqual(malformedDiags.length, 3);
  });

  // --- 7. TRUNCATED / PARTIAL REPOSITORY STATUS ---
  const partialEnvelope = { ...tsEnvelope, truncated: true };
  const partialIndex = buildRepositoryIndex({
    repositoryId: "partial-repo",
    files: [partialEnvelope],
  });

  it("Repo: flags repository status as partial when files are truncated", () => {
    assert.strictEqual(partialIndex.repository.status, "partial");
  });

  finish("=== STEP 6 TESTS COMPLETE");
}

runTests();
