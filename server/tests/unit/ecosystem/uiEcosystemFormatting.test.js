/**
 * @file uiEcosystemFormatting.test.js
 * Unit tests for plain-English Ecosystem UI formatters and RepositoryAuditPanel deduplication.
 */

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const { createTestRunner } = require("../../helpers/testRunner");

const { runAsyncTest, finish } = createTestRunner("UI Ecosystem Formatting Suite");

async function main() {
  const formatterPath = path.resolve(
    __dirname,
    "../../../../client/src/utils/ecosystemFormatters.ts"
  );
  const formatters = await import(pathToFileURL(formatterPath).href);

  await runAsyncTest("formatEcosystemDisplayName formats all supported ecosystems cleanly", async () => {
    assert.strictEqual(formatters.formatEcosystemDisplayName("npm"), "Node.js / npm");
    assert.strictEqual(formatters.formatEcosystemDisplayName("pypi"), "Python / PyPI");
    assert.strictEqual(formatters.formatEcosystemDisplayName("go"), "Go Modules");
    assert.strictEqual(formatters.formatEcosystemDisplayName("maven"), "Java / Maven");
    assert.strictEqual(formatters.formatEcosystemDisplayName("gradle"), "Java & Kotlin / Gradle");
    assert.strictEqual(formatters.formatEcosystemDisplayName("cargo"), "Rust / Cargo");
    assert.strictEqual(formatters.formatEcosystemDisplayName("composer"), "PHP / Composer");
    assert.strictEqual(formatters.formatEcosystemDisplayName("nuget"), ".NET / NuGet");
    assert.strictEqual(formatters.formatEcosystemDisplayName("swiftpm"), "Swift Package Manager");
  });

  await runAsyncTest("formatCompletenessLabel maps completeness statuses to readable labels", async () => {
    assert.strictEqual(formatters.formatCompletenessLabel("completed"), "Completed");
    assert.strictEqual(
      formatters.formatCompletenessLabel("completed_with_limitations"),
      "Completed with limitations"
    );
    assert.strictEqual(formatters.formatCompletenessLabel("partial"), "Partially analyzed");
    assert.strictEqual(formatters.formatCompletenessLabel("failed"), "Failed");
  });

  await runAsyncTest("describeManifestFile distinguishes manifests from lockfiles and status labels", async () => {
    const manifest = formatters.describeManifestFile({
      manifestType: "package.json",
      relativePath: "package.json",
      isLockfile: false,
      status: "parsed",
    });
    assert.strictEqual(manifest.isLockfile, false);
    assert.strictEqual(manifest.kindLabel, "Dependency declaration file (manifest)");
    assert.strictEqual(manifest.statusLabel, "Parsed");
    assert.ok(manifest.explanation && manifest.explanation.length > 10);

    const lockfile = formatters.describeManifestFile({
      manifestType: "package-lock.json",
      relativePath: "package-lock.json",
      isLockfile: true,
      status: "partial",
    });
    assert.strictEqual(lockfile.isLockfile, true);
    assert.strictEqual(lockfile.kindLabel, "Resolved version file (lockfile)");
    assert.strictEqual(lockfile.statusLabel, "Partially parsed");

    const malformed = formatters.describeManifestFile({
      manifestType: "Cargo.toml",
      relativePath: "Cargo.toml",
      isLockfile: false,
      status: "error",
    });
    assert.strictEqual(malformed.statusLabel, "Could not parse cleanly");
  });

  await runAsyncTest("formatPackageUsage avoids '0 files' and clarifies missing source imports", async () => {
    const unused = formatters.formatPackageUsage([]);
    assert.strictEqual(unused.foundInSource, false);
    assert.strictEqual(unused.statusLabel, "Not found in analyzed source");
    assert.ok(!unused.statusLabel.includes("0 files"), "must never emit confusing '0 files' text");
    assert.ok(unused.detailText.includes("Not found in the analyzed source files"));

    const single = formatters.formatPackageUsage(["src/app.js"]);
    assert.strictEqual(single.foundInSource, true);
    assert.strictEqual(single.statusLabel, "Found in source (1 file)");

    const multiple = formatters.formatPackageUsage(["src/app.js", "src/routes.js"]);
    assert.strictEqual(multiple.foundInSource, true);
    assert.strictEqual(multiple.statusLabel, "Found in source (2 files)");
  });

  await runAsyncTest("describeFrameworkDetection distinguishes confirmed source usage from manifest-only inference", async () => {
    const confirmed = formatters.describeFrameworkDetection({
      id: "express",
      name: "Express",
      usedInSource: true,
      declaredInManifest: true,
      usageStatus: "confirmed_in_source",
      confidence: "high",
      evidence: ["src/server.js", "package.json"],
    });
    assert.strictEqual(confirmed.isConfirmedInSource, true);
    assert.strictEqual(confirmed.usageLabel, "Found in source");
    assert.strictEqual(confirmed.confidenceLabel, "High (confirmed in source)");
    assert.ok(confirmed.purpose && confirmed.purpose.length > 5);

    const inferred = formatters.describeFrameworkDetection({
      id: "fastapi",
      name: "FastAPI",
      usedInSource: false,
      declaredInManifest: true,
      usageStatus: "declared_only_inferred",
      confidence: "low",
      evidence: ["requirements.txt"],
    });
    assert.strictEqual(inferred.isConfirmedInSource, false);
    assert.strictEqual(inferred.usageLabel, "Declared (not verified in source)");
    assert.strictEqual(inferred.confidenceLabel, "Inferred (manifest only)");
  });

  await runAsyncTest("translateEcosystemDiagnostic translates internal diagnostic codes into plain English", async () => {
    const codes = [
      "MANIFEST_VERSION_CONFLICT",
      "MALFORMED_MANIFEST",
      "UNDECLARED_EXTERNAL_IMPORT",
      "UNUSED_DECLARED_DEPENDENCY",
    ];
    for (const code of codes) {
      const result = formatters.translateEcosystemDiagnostic({
        code,
        message: `Test diagnostic for ${code}`,
        severity: code === "UNUSED_DECLARED_DEPENDENCY" ? "info" : "warning",
        occurrences: [{ file: "package.json" }, { file: "src/index.js" }],
      });
      assert.strictEqual(result.rawCode, code);
      assert.ok(result.title && !result.title.includes("_"), `Title should be readable, got: ${result.title}`);
      assert.ok(result.summary && result.summary.length > 10);
      assert.ok(result.whyItMatters && result.whyItMatters.length > 10);
      assert.ok(result.suggestedNextStep && result.suggestedNextStep.length > 10);
      assert.strictEqual(
        result.attentionLabel,
        result.needsAttention ? "Requires attention" : "Informational"
      );
      assert.deepStrictEqual(result.affectedFiles, ["package.json", "src/index.js"]);
    }
  });

  await runAsyncTest("RepositoryAuditPanel.tsx renders unique non-duplicated sections", async () => {
    const panelPath = path.resolve(
      __dirname,
      "../../../../client/src/components/RepositoryAuditPanel.tsx"
    );
    const panelSrc = fs.readFileSync(panelPath, "utf8");

    const countOccurrences = (needle) => panelSrc.split(needle).length - 1;
    assert.strictEqual(countOccurrences('title="Suppressed Security Findings (Inline / Baseline)"'), 1);
    assert.strictEqual(countOccurrences('title="Detected Sources"'), 1);
    assert.strictEqual(countOccurrences('title="Detected Sinks"'), 1);
    assert.strictEqual(
      countOccurrences("Project Technologies, Dependencies &amp; Frameworks") +
        countOccurrences("Project Technologies, Dependencies & Frameworks"),
      1
    );
    assert.strictEqual(
      countOccurrences("Ecosystem, Manifests &amp; Frameworks") +
        countOccurrences("Ecosystem, Manifests & Frameworks"),
      0,
      "Old duplicate technical heading should no longer appear"
    );
  });

  await runAsyncTest("formatAnalysisSectionState distinguishes not-assessed, limited, and assessed states cleanly", async () => {
    const manifestOnlySec = formatters.formatAnalysisSectionState({
      kind: "security",
      completeness: { codeFilesCount: 0, securityAnalysisPerformed: false },
      findingsCount: 0,
    });
    assert.strictEqual(manifestOnlySec.assessed, false);
    assert.strictEqual(manifestOnlySec.badgeLabel, "Not assessed");
    assert(manifestOnlySec.headline.includes("was not performed"));
    assert(manifestOnlySec.explanation.includes("no application source-code files"));

    const manifestOnlyStatic = formatters.formatAnalysisSectionState({
      kind: "static",
      completeness: { codeFilesCount: 0, staticAnalysisPerformed: false },
      findingsCount: 0,
    });
    assert.strictEqual(manifestOnlyStatic.assessed, false);
    assert.strictEqual(manifestOnlyStatic.badgeLabel, "Not assessed");
    assert(manifestOnlyStatic.headline.includes("was not performed"));

    const manifestOnlyArch = formatters.formatAnalysisSectionState({
      kind: "architecture",
      completeness: { codeFilesCount: 0, architectureAnalysisPerformed: false },
      architectureStatus: "not_inferred",
    });
    assert.strictEqual(manifestOnlyArch.assessed, false);
    assert.strictEqual(manifestOnlyArch.badgeLabel, "Not inferred");
    assert(manifestOnlyArch.explanation.includes("could not be meaningfully inferred"));

    const limitedSec = formatters.formatAnalysisSectionState({
      kind: "security",
      completeness: {
        status: "completed_with_limitations",
        codeFilesCount: 2,
        securityAnalysisPerformed: true,
        securitySummaryReason: "Identified 2 sink(s) with 0 matched untrusted sources.",
      },
      findingsCount: 0,
    });
    assert.strictEqual(limitedSec.assessed, true);
    assert.strictEqual(limitedSec.badgeLabel, "Completed with limitations");

    const cleanSec = formatters.formatAnalysisSectionState({
      kind: "security",
      completeness: { status: "completed", codeFilesCount: 2, securityAnalysisPerformed: true },
      findingsCount: 0,
    });
    assert.strictEqual(cleanSec.assessed, true);
    assert.strictEqual(cleanSec.badgeLabel, "Assessed");
  });

  await runAsyncTest("formatRepositoryMetricScope distinguishes application source metrics from config/doc indexed totals", async () => {
    const manifestScope = formatters.formatRepositoryMetricScope({
      metrics: {
        totalFiles: 15,
        totalLines: 320,
        codeLines: 271,
        commentLines: 10,
        blankLines: 39,
        applicationCode: { files: 0, totalLines: 0, codeLines: 0, commentLines: 0, blankLines: 0 },
        byCategory: {
          code: { files: 0, totalLines: 0, codeLines: 0, symbols: 0 },
          config: { files: 14, totalLines: 290, codeLines: 251, symbols: 42 },
          document: { files: 1, totalLines: 30, codeLines: 20, symbols: 6 },
        },
      },
      categoryCounts: { code: 0, config: 14, document: 1 },
      symbolBreakdown: { code: 0, config: 42, document: 6, data: 0, unknown: 0 },
      totalSymbols: 48,
      applicationSymbols: 0,
      codeFilesCount: 0,
    });
    assert.strictEqual(manifestScope.hasApplicationCode, false);
    assert.strictEqual(manifestScope.appCodeLines, 0);
    assert(manifestScope.symbolsScopeNote.includes("0 application symbols"));
    assert(manifestScope.metricsScopeNote.includes("manifests, configuration, and documentation only"));
    assert.strictEqual(manifestScope.categories.length, 2);

    const appScope = formatters.formatRepositoryMetricScope({
      metrics: {
        totalFiles: 3,
        totalLines: 100,
        codeLines: 80,
        applicationCode: { files: 2, totalLines: 70, codeLines: 60 },
        byCategory: {
          code: { files: 2, totalLines: 70, codeLines: 60, symbols: 10 },
          config: { files: 1, totalLines: 30, codeLines: 20, symbols: 5 },
        },
      },
      totalSymbols: 15,
      applicationSymbols: 10,
      codeFilesCount: 2,
    });
    assert.strictEqual(appScope.hasApplicationCode, true);
    assert.strictEqual(appScope.appCodeLines, 60);
    assert(appScope.symbolsScopeNote.includes("App code: 10"));
  });

  finish("UI Ecosystem Formatting Suite");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
