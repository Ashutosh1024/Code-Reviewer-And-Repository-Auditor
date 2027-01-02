/**
 * @file run.js
 * Centralized zero-dependency backend test runner.
 * Spawns each suite in an isolated Node.js child process sequentially.
 */

const path = require("path");
const { spawnSync } = require("child_process");

const SUITES = [
  // Ingestion
  { file: "unit/ingestion/extractors.test.js", kind: "unit", suite: "ingestion", phase: "foundation" },
  { file: "unit/ingestion/normalizedEnvelope.test.js", kind: "unit", suite: "ingestion", phase: "foundation" },
  { file: "unit/ingestion/ingestionService.test.js", kind: "unit", suite: "ingestion", phase: "phase4" },
  { file: "unit/ingestion/zipIngestion.test.js", kind: "unit", suite: "ingestion", phase: "phase4" },
  { file: "unit/ingestion/githubIngestion.test.js", kind: "unit", suite: "ingestion", phase: "phase4" },

  // Indexing & Parsing
  { file: "unit/indexing/repositoryIndexer.test.js", kind: "unit", suite: "indexing", phase: "foundation" },
  { file: "unit/indexing/parserExtraction.test.js", kind: "unit", suite: "indexing", phase: "phase2" },

  // Dependencies & Call Graph
  { file: "unit/dependencies/dependencyResolution.test.js", kind: "unit", suite: "dependencies", phase: "foundation" },
  { file: "unit/dependencies/callGraph.test.js", kind: "unit", suite: "dependencies", phase: "foundation" },
  { file: "unit/dependencies/crossLanguageResolution.test.js", kind: "unit", suite: "dependencies", phase: "phase2" },

  // Control Flow Graph (CFG)
  { file: "unit/cfg/cfgFoundation.test.js", kind: "unit", suite: "cfg", phase: "foundation" },
  { file: "unit/cfg/cfgUnwrapping.test.js", kind: "unit", suite: "cfg", phase: "phase2" },
  { file: "unit/cfg/cfgBranches.test.js", kind: "unit", suite: "cfg", phase: "phase2" },
  { file: "unit/cfg/cfgComplete.test.js", kind: "unit", suite: "cfg", phase: "phase2" },

  // Data Flow Graph (DFG)
  { file: "unit/dfg/dfgFoundation.test.js", kind: "unit", suite: "dfg", phase: "foundation" },
  { file: "unit/dfg/dfgComplete.test.js", kind: "unit", suite: "dfg", phase: "phase2" },

  // Taint Analysis
  { file: "unit/taint/taintFoundation.test.js", kind: "unit", suite: "taint", phase: "foundation" },
  { file: "unit/taint/taintComplete.test.js", kind: "unit", suite: "taint", phase: "phase2" },

  // Complete Security Engine (Milestones 1-6)
  { file: "unit/security/registryValidation.test.js", kind: "unit", suite: "security", phase: "phase3" },
  { file: "unit/security/taintIntraExtended.test.js", kind: "unit", suite: "security", phase: "phase3" },
  { file: "unit/security/taintInterprocedural.test.js", kind: "unit", suite: "security", phase: "phase3" },
  { file: "unit/security/frameworkEcosystem.test.js", kind: "unit", suite: "security", phase: "phase3" },
  { file: "unit/security/advancedDataFlowTaint.test.js", kind: "unit", suite: "security", phase: "phase3" },
  { file: "unit/security/securityRegressionPrecision.test.js", kind: "unit", suite: "security", phase: "phase3" },

  // Language Ecosystem Metadata Layer (E1-E4)
  { file: "unit/ecosystem/manifestIntelligence.test.js", kind: "unit", suite: "ecosystem", phase: "phase3" },
  { file: "unit/ecosystem/apiOriginResolution.test.js", kind: "unit", suite: "ecosystem", phase: "phase3" },
  { file: "unit/ecosystem/ecosystemIntegration.test.js", kind: "unit", suite: "ecosystem", phase: "phase3" },
  { file: "unit/ecosystem/uiEcosystemFormatting.test.js", kind: "unit", suite: "ecosystem", phase: "phase3" },

  // Static Analysis
  { file: "unit/static-analysis/staticFoundation.test.js", kind: "unit", suite: "static-analysis", phase: "foundation" },
  { file: "unit/static-analysis/staticComplete.test.js", kind: "unit", suite: "static-analysis", phase: "phase2" },

  // Repository Insights (Architecture & Change Impact)
  { file: "unit/repository-insights/architecture.test.js", kind: "unit", suite: "repository-insights", phase: "foundation" },
  { file: "unit/repository-insights/changeImpact.test.js", kind: "unit", suite: "repository-insights", phase: "foundation" },

  // Integration (isolated process / HTTP server / disk uploads)
  { file: "integration/phase1IngestionApi.test.js", kind: "integration", suite: "ingestion", phase: "phase1" },
  { file: "integration/repositoryAuditApi.test.js", kind: "integration", suite: "audit", phase: "phase3" },
];

const VALID_SUITES = new Set([
  "ingestion",
  "indexing",
  "dependencies",
  "cfg",
  "dfg",
  "taint",
  "security",
  "ecosystem",
  "static-analysis",
  "repository-insights",
  "audit",
]);

function parseArgs(argv) {
  const opts = { kind: null, suite: null, phase: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--unit") {
      opts.kind = "unit";
    } else if (arg === "--integration") {
      opts.kind = "integration";
    } else if (arg === "--suite" && argv[i + 1]) {
      opts.suite = argv[++i];
    } else if (arg.startsWith("--suite=")) {
      opts.suite = arg.slice("--suite=".length);
    } else if (arg === "--phase" && argv[i + 1]) {
      opts.phase = argv[++i];
    } else if (arg.startsWith("--phase=")) {
      opts.phase = arg.slice("--phase=".length);
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node tests/run.js [--unit | --integration] [--suite <name>] [--phase <phase1|phase2|phase3|phase4|foundation>]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(1);
    }
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.suite && !VALID_SUITES.has(opts.suite)) {
    console.error(`Invalid suite '${opts.suite}'. Supported suites: ${Array.from(VALID_SUITES).join(", ")}`);
    process.exitCode = 1;
    return;
  }

  const selected = SUITES.filter((entry) => {
    if (opts.kind && entry.kind !== opts.kind) return false;
    if (opts.suite && entry.suite !== opts.suite) return false;
    if (opts.phase && entry.phase !== opts.phase) return false;
    return true;
  });

  if (selected.length === 0) {
    console.error("No matching test suites selected.");
    process.exitCode = 1;
    return;
  }

  const serverRoot = path.resolve(__dirname, "..");
  const results = [];

  console.log(`Running ${selected.length} backend test suite(s)...\n`);

  for (const entry of selected) {
    const absFile = path.join(__dirname, entry.file);
    console.log(`>>> [${entry.kind.toUpperCase()}] ${entry.file}`);
    const res = spawnSync(process.execPath, [absFile], {
      cwd: serverRoot,
      stdio: "inherit",
    });

    const ok = res.status === 0;
    results.push({ ...entry, ok, exitCode: res.status });
    console.log("");
  }

  const passedSuites = results.filter((r) => r.ok).length;
  const failedSuites = results.length - passedSuites;

  console.log("=== Backend Test Runner Summary ===");
  for (const r of results) {
    console.log(`  ${r.ok ? "[PASS]" : "[FAIL]"} ${r.file} (exit=${r.exitCode})`);
  }
  console.log(`\nSuites: ${passedSuites} passed, ${failedSuites} failed, ${results.length} total.`);

  if (failedSuites > 0) {
    process.exitCode = 1;
  }
}

main();
