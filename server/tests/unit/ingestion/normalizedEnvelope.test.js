/**
 * @file test_step5_normalized_envelope.js
 * Test suite for Step 5: Normalized Repository Representation (Schema v1.0.0).
 * 
 * Verifies:
 * 1. Schema v1.0.0 validation for all processor categories (Code, Config, Documentation, Unsupported)
 * 2. Source location coordinate standardization (1-based lines, 0-based columns, offsets)
 * 3. Support status ('full', 'partial', 'manifest', 'unsupported') and processing status ('completed', 'partial')
 * 4. Truncated and partial analysis envelope attributes
 * 5. Malformed files and syntax diagnostics normalization
 * 6. Backward compatibility with existing API contracts (structure.imports, metrics, etc.)
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { validateNormalizedEnvelope, CURRENT_SCHEMA_VERSION } = require(path.join(basePath, "parsers/normalizedEnvelope"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 5 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 5: NORMALIZED REPOSITORY REPRESENTATION TESTS ===\n");

  // --- 1. CODE FILE (TypeScript) ---
  const tsContent = `
import { Router } from "express";
export class ApiRouter {
  public route(): void {}
}
`;
  const tsEnvelope = await analyzeCode({
    filename: "router.ts",
    extension: ".ts",
    size: tsContent.length,
    bytesRead: tsContent.length,
    truncated: false,
    content: tsContent,
    relativePath: "src/routes/router.ts",
  });

  const tsValidation = validateNormalizedEnvelope(tsEnvelope);
  it("TypeScript: envelope adheres to schema v1.0.0", () => {
    assert.strictEqual(tsValidation.valid, true, `Validation errors: ${tsValidation.errors.join(", ")}`);
  });
  it("TypeScript: schemaVersion is 1.0.0", () => {
    assert.strictEqual(tsEnvelope.schemaVersion, CURRENT_SCHEMA_VERSION);
  });
  it("TypeScript: classification is 'code' with supportStatus 'full'", () => {
    assert.strictEqual(tsEnvelope.classification.fileCategory, "code");
    assert.strictEqual(tsEnvelope.classification.supportStatus, "full");
    assert.strictEqual(tsEnvelope.classification.processingStatus, "completed");
  });
  it("TypeScript: relativePath preserved in identity", () => {
    assert.strictEqual(tsEnvelope.identity.relativePath, "src/routes/router.ts");
  });
  it("TypeScript: code payload is populated while config and doc are null", () => {
    assert(tsEnvelope.code !== null);
    assert.strictEqual(tsEnvelope.configuration, null);
    assert.strictEqual(tsEnvelope.documentation, null);
    assert.strictEqual(tsEnvelope.code.classes.length, 1);
  });
  it("TypeScript: backward compatibility top-level fields present", () => {
    assert.strictEqual(tsEnvelope.language, "TypeScript");
    assert(Array.isArray(tsEnvelope.structure.classes));
    assert.strictEqual(tsEnvelope.metrics.codeLines > 0, true);
  });

  // --- 2. CONFIGURATION FILE (JSON) ---
  const jsonContent = JSON.stringify({ app: "auditor", port: 5000, active: true }, null, 2);
  const jsonEnvelope = await analyzeCode({
    filename: "config.json",
    extension: ".json",
    size: jsonContent.length,
    bytesRead: jsonContent.length,
    truncated: false,
    content: jsonContent,
    relativePath: "config/config.json",
  });

  const jsonValidation = validateNormalizedEnvelope(jsonEnvelope);
  it("JSON: envelope adheres to schema v1.0.0", () => {
    assert.strictEqual(jsonValidation.valid, true, `Validation errors: ${jsonValidation.errors.join(", ")}`);
  });
  it("JSON: classification is 'config' with supportStatus 'full'", () => {
    assert.strictEqual(jsonEnvelope.classification.fileCategory, "config");
    assert.strictEqual(jsonEnvelope.classification.supportStatus, "full");
    assert.strictEqual(jsonEnvelope.classification.processingStatus, "completed");
  });
  it("JSON: configuration payload populated while code and doc are null", () => {
    assert(jsonEnvelope.configuration !== null);
    assert.strictEqual(jsonEnvelope.code, null);
    assert.strictEqual(jsonEnvelope.documentation, null);
    assert.strictEqual(jsonEnvelope.configuration.format, "json");
    assert.strictEqual(jsonEnvelope.configuration.data.totalKeys, 3);
  });

  // --- 3. DOCUMENTATION FILE (Markdown) ---
  const mdContent = "# Project Title\n\nIntroduction paragraph.\n\n## Setup\n\nRun `npm install`.\n";
  const mdEnvelope = await analyzeCode({
    filename: "README.md",
    extension: ".md",
    size: mdContent.length,
    bytesRead: mdContent.length,
    truncated: false,
    content: mdContent,
    relativePath: "README.md",
  });

  const mdValidation = validateNormalizedEnvelope(mdEnvelope);
  it("Markdown: envelope adheres to schema v1.0.0", () => {
    assert.strictEqual(mdValidation.valid, true, `Validation errors: ${mdValidation.errors.join(", ")}`);
  });
  it("Markdown: classification is 'document' with supportStatus 'full'", () => {
    assert.strictEqual(mdEnvelope.classification.fileCategory, "document");
    assert.strictEqual(mdEnvelope.classification.supportStatus, "full");
    assert.strictEqual(mdEnvelope.classification.processingStatus, "completed");
  });
  it("Markdown: documentation payload populated with headings and sections", () => {
    assert(mdEnvelope.documentation !== null);
    assert.strictEqual(mdEnvelope.code, null);
    assert.strictEqual(mdEnvelope.configuration, null);
    assert.strictEqual(mdEnvelope.documentation.headings.length, 2);
    assert.strictEqual(mdEnvelope.documentation.headings[0].title, "Project Title");
  });

  // --- 4. DATA & MARKUP FILE (XML) ---
  const xmlContent = `<project><groupId>com.example</groupId><artifactId>auditor</artifactId></project>`;
  const xmlEnvelope = await analyzeCode({
    filename: "pom.xml",
    extension: ".xml",
    size: xmlContent.length,
    bytesRead: xmlContent.length,
    truncated: false,
    content: xmlContent,
    relativePath: "pom.xml",
  });

  const xmlValidation = validateNormalizedEnvelope(xmlEnvelope);
  it("XML: envelope adheres to schema v1.0.0", () => {
    assert.strictEqual(xmlValidation.valid, true, `Validation errors: ${xmlValidation.errors.join(", ")}`);
  });
  it("XML: classification is 'data' with supportStatus 'full'", () => {
    assert.strictEqual(xmlEnvelope.classification.fileCategory, "data");
    assert.strictEqual(xmlEnvelope.classification.supportStatus, "full");
    assert.strictEqual(xmlEnvelope.classification.processingStatus, "completed");
  });
  it("XML: dedicated data payload populated while code, config and doc are null", () => {
    assert(xmlEnvelope.data !== null);
    assert.strictEqual(xmlEnvelope.code, null);
    assert.strictEqual(xmlEnvelope.configuration, null);
    assert.strictEqual(xmlEnvelope.documentation, null);
    assert.strictEqual(xmlEnvelope.data.format, "xml");
    assert(xmlEnvelope.data.elementsCount >= 2);
  });

  // --- 5. TRUNCATED FILE & SAFETY ATTRIBUTES ---
  const truncEnvelope = await analyzeCode({
    filename: "bigfile.ts",
    extension: ".ts",
    size: 2048000,
    bytesRead: 1048576,
    truncated: true,
    content: "export const x = 1;",
  });

  it("Truncated: safety attributes reflect partial analysis", () => {
    assert.strictEqual(truncEnvelope.safety.truncated, true);
    assert.strictEqual(truncEnvelope.safety.partial, true);
    assert.strictEqual(truncEnvelope.classification.processingStatus, "partial");
    assert.strictEqual(truncEnvelope.truncated, true);
    assert.strictEqual(truncEnvelope.partial, true);
  });

  // --- 5. MALFORMED FILE & DIAGNOSTICS ---
  const malformedJson = '{\n  "broken": unquoted_value\n';
  const malformedEnvelope = await analyzeCode({
    filename: "bad.json",
    extension: ".json",
    size: malformedJson.length,
    bytesRead: malformedJson.length,
    truncated: false,
    content: malformedJson,
  });

  it("Malformed: diagnostics normalized with severity and source locations", () => {
    assert.strictEqual(malformedEnvelope.diagnostics.parseSuccess, false);
    assert(malformedEnvelope.diagnostics.diagnosticsCount > 0);
    const diag = malformedEnvelope.diagnostics.items[0];
    assert.strictEqual(diag.severity, "error");
    assert(diag.line >= 1);
    assert(diag.location.startLine >= 1);
  });

  // --- 6. UNSUPPORTED FILE FALLBACK ---
  const unsupportedEnvelope = await analyzeCode({
    filename: "data.xyz",
    extension: ".xyz",
    size: 50,
    bytesRead: 50,
    truncated: false,
    content: "raw data line 1\nraw data line 2\n",
  });

  it("Unsupported: supportStatus is 'unsupported' and classification is 'unknown'", () => {
    assert.strictEqual(unsupportedEnvelope.classification.supportStatus, "unsupported");
    assert.strictEqual(unsupportedEnvelope.classification.languageSupported, false);
    assert.strictEqual(unsupportedEnvelope.classification.fileCategory, "unknown");
    assert.strictEqual(unsupportedEnvelope.classification.processingStatus, "completed");
    assert.strictEqual(unsupportedEnvelope.metrics.totalLines, 3);
  });

  // --- 7. EMPTY FILE ---
  const emptyEnvelope = await analyzeCode({
    filename: "empty.py",
    extension: ".py",
    size: 0,
    bytesRead: 0,
    truncated: false,
    content: "",
  });

  it("Empty file: handled gracefully with 0 lines and clean structures", () => {
    assert.strictEqual(emptyEnvelope.metrics.totalLines, 0);
    assert.strictEqual(emptyEnvelope.diagnostics.diagnosticsCount, 0);
    assert.strictEqual(emptyEnvelope.classification.supportStatus, "full");
  });

  // --- 8. MANIFEST SUPPORT STATUS & STATUS VALIDATION ---
  const reqContent = "fastapi>=0.110.0\nuvicorn==0.29.0\n";
  const reqEnvelope = await analyzeCode({
    filename: "requirements.txt",
    extension: ".txt",
    size: reqContent.length,
    bytesRead: reqContent.length,
    truncated: false,
    content: reqContent,
    relativePath: "requirements.txt",
  });

  const gradleKtsContent = `plugins {\n  kotlin("jvm") version "1.9.22"\n}\ndependencies {\n  implementation("org.springframework.boot:spring-boot-starter-web:3.2.5")\n}\n`;
  const gradleEnvelope = await analyzeCode({
    filename: "build.gradle.kts",
    extension: ".kts",
    size: gradleKtsContent.length,
    bytesRead: gradleKtsContent.length,
    truncated: false,
    content: gradleKtsContent,
    relativePath: "build.gradle.kts",
  });

  it("Manifest-only analysis sets supportStatus 'manifest' and passes envelope validation", () => {
    assert.strictEqual(reqEnvelope.classification.supportStatus, "manifest");
    assert.strictEqual(reqEnvelope.classification.fileCategory, "config");
    const reqCheck = validateNormalizedEnvelope(reqEnvelope);
    assert.strictEqual(reqCheck.valid, true, `Validation errors: ${reqCheck.errors.join(", ")}`);

    assert.strictEqual(gradleEnvelope.classification.supportStatus, "manifest");
    assert.strictEqual(gradleEnvelope.classification.fileCategory, "config");
    const gradleCheck = validateNormalizedEnvelope(gradleEnvelope);
    assert.strictEqual(gradleCheck.valid, true, `Validation errors: ${gradleCheck.errors.join(", ")}`);
  });

  it("Validator accepts full, partial, manifest, unsupported and rejects unknown supportStatus", () => {
    for (const status of ["full", "partial", "manifest", "unsupported"]) {
      const clone = {
        ...tsEnvelope,
        classification: { ...tsEnvelope.classification, supportStatus: status },
      };
      const res = validateNormalizedEnvelope(clone);
      assert.strictEqual(res.valid, true, `Expected supportStatus '${status}' to be valid: ${res.errors.join(", ")}`);
    }

    for (const badStatus of ["invalid_status", "unknown", "", null]) {
      const clone = {
        ...tsEnvelope,
        classification: { ...tsEnvelope.classification, supportStatus: badStatus },
      };
      const res = validateNormalizedEnvelope(clone);
      assert.strictEqual(res.valid, false, `Expected supportStatus '${String(badStatus)}' to be rejected`);
      assert.ok(
        res.errors.some((e) => e.includes("supportStatus")),
        `Expected supportStatus error for '${String(badStatus)}'`
      );
    }
  });

  finish("=== STEP 5 TESTS COMPLETE");
}

runTests();
