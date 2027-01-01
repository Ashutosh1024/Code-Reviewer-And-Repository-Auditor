/**
 * @file architectureService.js
 * Repository Intelligence Engine - Step 13: Repository Architecture Analysis
 * 
 * Analyzes the repository as an integrated software system:
 * 1. Module Discovery: groups files into logical modules, directories, and package boundaries.
 * 2. Dependency Architecture: builds module-to-module dependency graph, tracks internal/external dependencies, detects circular modules.
 * 3. Architectural Structure: discovers entry points and infers architectural layers (presentation, business logic, data access, utility).
 * 4. Coupling Analysis: computes Afferent Coupling (Ca), Efferent Coupling (Ce), and Instability (I).
 * 5. Hotspot Detection: flags architectural risk hotspots (circular dependencies, high coupling, bottleneck modules, layer violations).
 * 6. Explicit boundary semantics: distinguishes detected concrete facts from inferred architectural classifications.
 */

const path = require("path");

const ARCHITECTURE_SCHEMA_VERSION = "1.0.0";

// Common entry point filename patterns
const ENTRY_POINT_PATTERNS = [
  /^(server|app|index|main|start|bundle)\.(js|jsx|ts|tsx|mjs|cjs|py|go|rs|rb|php|swift)$/i,
  /^main\.(go|rs|py|c|cpp|kt|java|swift)$/i,
  /^__main__\.py$/i,
  /^(?:Program\.cs|Application\.java|Main\.java|Main\.kt|manage\.py|wsgi\.py|asgi\.py|artisan)$/i,
];

function isTestFilePath(relativePath) {
  const filename = path.basename(relativePath || "");
  return (
    /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?)\//i.test(relativePath || "") ||
    /\.(?:test|spec|mock)\.[^.\/]+$/i.test(filename)
  );
}

function isUtilityPath(relativePath) {
  return /(?:^|\/)(?:utils?|helpers?|common|shared|constants?|lib)\//i.test(relativePath || "");
}

// Inferred architectural layer rules based on directory names and roles
const LAYER_CLASSIFICATION_RULES = [
  {
    layer: "presentation",
    keywords: ["controller", "controllers", "route", "routes", "endpoint", "endpoints", "handler", "handlers", "view", "views", "page", "pages", "component", "components", "api"],
    description: "User-facing controllers, API endpoints, or UI presentation layer.",
  },
  {
    layer: "business_logic",
    keywords: ["service", "services", "usecase", "usecases", "domain", "core", "logic", "manager", "managers"],
    description: "Core business logic, domain rules, and workflow services.",
  },
  {
    layer: "data_access",
    keywords: ["model", "models", "entity", "entities", "repository", "repositories", "db", "database", "dao", "schema", "schemas", "migration", "migrations"],
    description: "Database models, schemas, and persistence layer.",
  },
  {
    layer: "utility",
    keywords: ["util", "utils", "helper", "helpers", "common", "shared", "lib", "config", "constants"],
    description: "Cross-cutting utilities, configuration, and shared helpers.",
  },
  {
    layer: "entry",
    keywords: ["root", "cmd", "bin"],
    description: "Application bootstrap, CLI entry points, and root orchestrators.",
  },
];

/**
 * Normalizes directory paths to forward-slash module identifiers.
 * @param {string} relativePath 
 * @returns {string}
 */
function getModulePathForFile(relativePath) {
  if (!relativePath || typeof relativePath !== "string") return "root";
  const normalized = relativePath.replace(/\\/g, "/");
  const dirname = path.dirname(normalized);
  if (!dirname || dirname === "." || dirname === "/") {
    return "root";
  }
  return dirname;
}

/**
 * Infers architectural layer classification from module path and dependencies.
 * 
 * @param {string} modulePath 
 * @param {string[]} internalDeps 
 * @returns {object} Inferred layer metadata
 */
function inferArchitecturalLayer(modulePath, internalDeps = [], options = {}) {
  if (options && options.codeFiles === 0) {
    return {
      layer: "configuration_only",
      confidence: "high",
      classificationType: "non_application",
      evidence: ["Directory contains only manifests, configuration, or documentation (0 application code files)"],
      description: "Configuration, manifest, or documentation files; not an application architecture layer.",
    };
  }

  const parts = modulePath.toLowerCase().split(/[\/_.-]/);

  for (const rule of LAYER_CLASSIFICATION_RULES) {
    for (const kw of rule.keywords) {
      if (parts.includes(kw) || parts.some(p => p.startsWith(kw) || p.endsWith(kw))) {
        return {
          layer: rule.layer,
          confidence: "high",
          classificationType: "inferred",
          evidence: [`Directory name '${modulePath}' matches architectural pattern '${kw}'`],
          description: rule.description,
        };
      }
    }
  }

  // Dependency-driven inference fallback:
  // If this module is heavily depended on by presentation or business logic, it could be utility or data
  if (modulePath === "root") {
    return {
      layer: "entry",
      confidence: "medium",
      classificationType: "inferred",
      evidence: ["Module is located at repository root"],
      description: "Application root orchestration layer.",
    };
  }

  return {
    layer: "general",
    confidence: "low",
    classificationType: "inferred",
    evidence: ["No definitive directory naming or structural layer convention matched"],
    description: "General module without explicit architectural layer categorization.",
  };
}

/**
 * Discovers and groups all repository files into logical modules.
 * 
 * @param {Array<object>} fileEntries 
 * @returns {Map<string, object>} Map of moduleId -> ModuleObject
 */
function discoverModules(fileEntries) {
  const moduleMap = new Map();

  for (const fileEntry of fileEntries) {
    const rawFile = fileEntry.envelope || fileEntry;
    const relPath = fileEntry.relativePath || (rawFile.identity && rawFile.identity.relativePath) || fileEntry.filename || "file";
    const moduleId = getModulePathForFile(relPath);

    if (!moduleMap.has(moduleId)) {
      const parts = moduleId.split("/");
      const name = parts[parts.length - 1];
      moduleMap.set(moduleId, {
        id: moduleId,
        name: name === "root" ? "root" : name,
        path: moduleId === "root" ? "." : moduleId,
        files: [],
        languages: new Set(),
        isPackageRoot: false,
        manifest: null,
        metrics: {
          fileCount: 0,
          codeFiles: 0,
          totalLines: 0,
          codeLines: 0,
          commentLines: 0,
          afferentCoupling: 0,
          efferentCoupling: 0,
          instability: 0.5,
          internalDependenciesCount: 0,
          externalDependenciesCount: 0,
        },
        dependencies: {
          internalModules: new Set(),
          externalPackages: new Set(),
        },
        inferredLayer: null,
      });
    }

    const mod = moduleMap.get(moduleId);
    mod.files.push(relPath);
    mod.metrics.fileCount++;

    const lang = fileEntry.language || (rawFile.classification && rawFile.classification.language);
    if (lang) mod.languages.add(lang);

    const metrics = (rawFile.metrics) || fileEntry.metrics || {};
    mod.metrics.totalLines += (metrics.totalLines || 0);
    mod.metrics.codeLines += (metrics.codeLines || 0);
    mod.metrics.commentLines += (metrics.commentLines || 0);

    const category = fileEntry.fileCategory || (rawFile.classification && rawFile.classification.fileCategory);
    if (category === "code") mod.metrics.codeFiles++;

    // Check for package root manifests across all supported ecosystems
    const filename = path.basename(relPath).toLowerCase();
    if (
      [
        "package.json",
        "go.mod",
        "cargo.toml",
        "pom.xml",
        "pyproject.toml",
        "composer.json",
        "build.gradle",
        "build.gradle.kts",
        "package.swift",
      ].includes(filename) ||
      /\.csproj$/i.test(filename)
    ) {
      mod.isPackageRoot = true;
      mod.manifest = filename;
    }
  }

  return moduleMap;
}

/**
 * Detects circular module dependency chains in the module graph using DFS.
 * 
 * @param {Map<string, Set<string>>} adj 
 * @returns {Array<string[]>} List of circular module paths
 */
function detectCircularModuleDependencies(adj) {
  const cycles = [];
  const visited = new Set();
  const recursionStack = new Set();
  const currentPath = [];

  function dfs(node) {
    visited.add(node);
    recursionStack.add(node);
    currentPath.push(node);

    const neighbors = adj.get(node) || [];
    for (const neighbor of neighbors) {
      if (!visited.has(neighbor)) {
        dfs(neighbor);
      } else if (recursionStack.has(neighbor)) {
        const cycleStartIndex = currentPath.indexOf(neighbor);
        if (cycleStartIndex !== -1) {
          const cycle = currentPath.slice(cycleStartIndex).concat(neighbor);
          // Canonical representation check to avoid permutation duplicates
          const cycleKey = cycle.slice(0, -1).sort().join("|");
          if (!cycles.some(c => c.slice(0, -1).sort().join("|") === cycleKey)) {
            cycles.push(cycle);
          }
        }
      }
    }

    currentPath.pop();
    recursionStack.delete(node);
  }

  for (const node of adj.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }

  return cycles;
}

/**
 * Builds the comprehensive Repository Architecture model.
 * 
 * @param {object} params
 * @param {Array<object>} params.files - Repository files list
 * @param {object} [params.resolvedGraph] - Resolved dependency graph from Step 7
 * @param {object} [params.callGraph] - Call graph from Step 8
 * @returns {object} Architecture Analysis Section
 */
function buildRepositoryArchitecture({ files = [], resolvedGraph = null, callGraph = null, ecosystem = null }) {
  const diagnostics = [];

  // 1. Discover Modules
  const moduleMap = discoverModules(files);

  // File to Module lookup map
  const fileToModule = new Map();
  for (const [modId, mod] of moduleMap.entries()) {
    for (const f of mod.files) {
      fileToModule.set(f, modId);
    }
  }

  // 2. Build Module-to-Module Dependencies from resolvedGraph edges
  const moduleEdgeMap = new Map(); // "sourceMod->targetMod" -> { source, target, importCount, evidence: [] }
  const moduleAdj = new Map(); // sourceMod -> Set<targetMod>

  const edges = (resolvedGraph && resolvedGraph.edges) || [];
  const incomingDepCountPerFile = new Map();
  const outgoingDepCountPerFile = new Map();

  for (const edge of edges) {
    const srcFile = edge.sourceRelativePath;
    const srcMod = fileToModule.get(srcFile) || getModulePathForFile(srcFile);

    if (!moduleMap.has(srcMod)) continue;
    const sourceModuleObj = moduleMap.get(srcMod);
    if (srcFile) outgoingDepCountPerFile.set(srcFile, (outgoingDepCountPerFile.get(srcFile) || 0) + 1);

    // External dependency
    if (edge.isExternal && edge.targetModule) {
      sourceModuleObj.dependencies.externalPackages.add(edge.targetModule);
      sourceModuleObj.metrics.externalDependenciesCount++;
      continue;
    }

    // Local / internal dependency
    if (edge.resolved && edge.targetRelativePath) {
      const tgtFile = edge.targetRelativePath;
      const tgtMod = fileToModule.get(tgtFile) || getModulePathForFile(tgtFile);

      incomingDepCountPerFile.set(tgtFile, (incomingDepCountPerFile.get(tgtFile) || 0) + 1);

      if (srcMod === tgtMod) {
        // Intra-module internal dependency
        sourceModuleObj.metrics.internalDependenciesCount++;
      } else if (moduleMap.has(tgtMod)) {
        // Inter-module dependency
        sourceModuleObj.dependencies.internalModules.add(tgtMod);

        if (!moduleAdj.has(srcMod)) moduleAdj.set(srcMod, new Set());
        moduleAdj.get(srcMod).add(tgtMod);

        const edgeKey = `${srcMod}-->${tgtMod}`;
        if (!moduleEdgeMap.has(edgeKey)) {
          moduleEdgeMap.set(edgeKey, {
            source: srcMod,
            target: tgtMod,
            importCount: 0,
            evidence: [],
          });
        }

        const modEdge = moduleEdgeMap.get(edgeKey);
        modEdge.importCount++;
        modEdge.evidence.push({
          sourceFile: srcFile,
          targetFile: tgtFile,
          targetModule: edge.targetModule,
          importedSymbols: (edge.importedSymbols || []).map(s => s.name || s),
        });
      }
    }
  }

  // 3. Compute Coupling Metrics (Ca, Ce, Instability I)
  for (const modEdge of moduleEdgeMap.values()) {
    const src = moduleMap.get(modEdge.source);
    const tgt = moduleMap.get(modEdge.target);

    if (src) src.metrics.efferentCoupling++;
    if (tgt) tgt.metrics.afferentCoupling++;
  }

  for (const mod of moduleMap.values()) {
    const ca = mod.metrics.afferentCoupling;
    const ce = mod.metrics.efferentCoupling;
    if (ca + ce === 0) {
      mod.metrics.instability = 0.5; // neutral / isolated
    } else {
      mod.metrics.instability = parseFloat((ce / (ca + ce)).toFixed(2));
    }
  }

  // 4. Circular Module Dependencies Detection
  const circularModuleChains = detectCircularModuleDependencies(moduleAdj);
  for (const cycle of circularModuleChains) {
    diagnostics.push({
      severity: "warning",
      code: "CIRCULAR_MODULE_DEPENDENCY",
      message: `Circular module dependency detected: ${cycle.join(" -> ")}`,
      cycle,
    });
  }

  // 5. Inferred Architectural Layers
  const totalCodeFiles = Array.from(moduleMap.values()).reduce(
    (sum, mod) => sum + ((mod.metrics && mod.metrics.codeFiles) || 0),
    0
  );
  const architectureNotInferred = totalCodeFiles === 0;
  const architectureLimitation = architectureNotInferred
    ? "Application architecture could not be meaningfully inferred because no application source-code files were analyzed."
    : null;

  if (architectureNotInferred) {
    diagnostics.push({
      severity: "info",
      code: "ARCHITECTURE_NOT_INFERRED",
      message: architectureLimitation,
    });
  }

  const layerBuckets = new Map();
  if (!architectureNotInferred) {
    for (const rule of LAYER_CLASSIFICATION_RULES) {
      layerBuckets.set(rule.layer, {
        name: rule.layer,
        modules: [],
        description: rule.description,
        classificationType: "inferred",
      });
    }
  }

  for (const mod of moduleMap.values()) {
    const codeFiles = (mod.metrics && mod.metrics.codeFiles) || 0;
    const layerInfo = inferArchitecturalLayer(
      mod.id,
      Array.from(mod.dependencies.internalModules),
      { codeFiles }
    );
    mod.inferredLayer = layerInfo;

    if (architectureNotInferred || codeFiles === 0) {
      continue;
    }

    if (!layerBuckets.has(layerInfo.layer)) {
      layerBuckets.set(layerInfo.layer, {
        name: layerInfo.layer,
        modules: [],
        description: layerInfo.description,
        classificationType: "inferred",
      });
    }
    layerBuckets.get(layerInfo.layer).modules.push(mod.id);
  }

  // Track outgoing calls per file & manifest entry targets for higher-precision entry-point discovery
  const outgoingCallCountPerFile = new Map();
  for (const c of (callGraph && (callGraph.edges || callGraph.calls)) || []) {
    const callerRel = c.sourceRelativePath || c.callerRelativePath || "";
    if (callerRel) outgoingCallCountPerFile.set(callerRel, (outgoingCallCountPerFile.get(callerRel) || 0) + 1);
  }

  const manifestEntryTargets = new Set();
  for (const mf of (ecosystem && Array.isArray(ecosystem.manifests)) ? ecosystem.manifests : []) {
    const baseDir = path.posix.dirname(mf.relativePath || "");
    for (const candidate of [...(mf.entryPoints || [])]) {
      const normalized = path.posix.normalize(baseDir === "." ? candidate : path.posix.join(baseDir, candidate)).replace(/^\.\//, "");
      manifestEntryTargets.add(normalized);
    }
  }
  for (const fileEntry of files) {
    const rawFile = fileEntry.envelope || fileEntry;
    const relPath = fileEntry.relativePath || (rawFile.identity && rawFile.identity.relativePath) || fileEntry.filename || "";
    if (path.basename(relPath).toLowerCase() === "package.json") {
      const manifestObj = rawFile.manifest || fileEntry.manifestData || (rawFile.code && rawFile.code.manifest);
      const rawJsonText = rawFile.code && typeof rawFile.code.rawContent === "string" ? rawFile.code.rawContent : null;
      let pkg = manifestObj && typeof manifestObj === "object" ? manifestObj : null;
      if (!pkg && rawJsonText) {
        try { pkg = JSON.parse(rawJsonText); } catch (_e) { pkg = null; }
      }
      if (pkg) {
        const baseDir = path.posix.dirname(relPath);
        const candidates = [];
        if (typeof pkg.main === "string") candidates.push(pkg.main);
        if (typeof pkg.module === "string") candidates.push(pkg.module);
        if (typeof pkg.bin === "string") candidates.push(pkg.bin);
        else if (pkg.bin && typeof pkg.bin === "object") candidates.push(...Object.values(pkg.bin).filter((v) => typeof v === "string"));
        for (const cPath of candidates) {
          const joined = path.posix.normalize(baseDir === "." ? cPath : path.posix.join(baseDir, cPath)).replace(/^\.\//, "");
          manifestEntryTargets.add(joined);
        }
      }
    }
  }

  // 6. Discover Entry Points
  const entryPoints = [];
  for (const fileEntry of files) {
    const rawFile = fileEntry.envelope || fileEntry;
    const relPath = fileEntry.relativePath || (rawFile.identity && rawFile.identity.relativePath) || fileEntry.filename || "";
    const filename = path.basename(relPath);

    let isEntry = false;
    let confidence = "medium";
    const evidence = [];

    const isCode = (fileEntry.fileCategory || (rawFile.classification && rawFile.classification.fileCategory)) === "code";
    const isTest = isTestFilePath(relPath);
    const isUtil = isUtilityPath(relPath);

    // Explicitly declared entry target in package manifest
    const normRel = relPath.replace(/^\.\//, "");
    if (manifestEntryTargets.has(normRel)) {
      isEntry = true;
      confidence = "high";
      evidence.push(`Declared as entry target in package manifest ('${normRel}')`);
    }

    // Check filename pattern
    if (ENTRY_POINT_PATTERNS.some((p) => p.test(filename)) && !isTest) {
      isEntry = true;
      confidence = "high";
      evidence.push(`Filename matches standard entry pattern '${filename}'`);
    }

    // Check explicit `main` function symbol or web framework route entrypoint
    const fileSymbols = (rawFile.symbols) || (rawFile.code && rawFile.code.symbols) || [];
    const hasMainSymbol = Array.isArray(fileSymbols) && fileSymbols.some((s) => s && s.name === "main" && (s.kind === "function" || s.kind === "method"));
    const taintList = (rawFile.taintAnalysis) || (rawFile.code && rawFile.code.taintAnalysis) || [];
    const hasFrameworkEntrypoint = Array.isArray(taintList) && taintList.some(
      (t) => Array.isArray(t.sources) && t.sources.some((src) => src && (src.type === "http_request" || (src.ruleId && src.ruleId.includes("entrypoint"))))
    );
    if (isCode && !isTest && (hasMainSymbol || hasFrameworkEntrypoint)) {
      isEntry = true;
      confidence = "high";
      if (hasMainSymbol) evidence.push("Defines a 'main' entry symbol");
      if (hasFrameworkEntrypoint) evidence.push("Defines a framework HTTP route entrypoint");
    }

    // Check if in root with non-test, non-utility application code
    const isRoot = getModulePathForFile(relPath) === "root";
    if (isRoot && isCode && !isTest && !isUtil && !isEntry) {
      isEntry = true;
      confidence = "medium";
      evidence.push("Root-level application code file");
    }

    // Unimported file fallback ONLY when the file actively orchestrates outgoing dependencies or calls
    const incomingCount = incomingDepCountPerFile.get(relPath) || 0;
    const outgoingDeps = outgoingDepCountPerFile.get(relPath) || 0;
    const outgoingCalls = outgoingCallCountPerFile.get(relPath) || 0;
    if (incomingCount === 0 && isCode && !isTest && !isUtil && !isEntry && (outgoingDeps > 0 || outgoingCalls > 0)) {
      isEntry = true;
      confidence = "low";
      evidence.push("File has 0 incoming imports and orchestrates outgoing calls or dependencies");
    }

    if (isEntry) {
      entryPoints.push({
        fileId: fileEntry.fileId || (rawFile.identity && rawFile.identity.fileId) || relPath,
        relativePath: relPath,
        name: filename,
        module: getModulePathForFile(relPath),
        confidence,
        evidence,
      });
    }
  }

  // 7. Architectural Hotspot Detection
  const hotspots = [];

  // Hotspot A: Circular Module Chains
  circularModuleChains.forEach((chain, idx) => {
    hotspots.push({
      id: `hotspot_circular_module_${idx + 1}`,
      type: "circular_dependency",
      severity: "warning",
      modules: chain.slice(0, -1),
      description: `Circular module dependency detected: ${chain.join(" -> ")}`,
      evidence: chain,
      remediation: "Decouple modules using dependency inversion, interfaces, or an intermediary events/common module.",
    });
  });

  // Hotspot B: High Coupling Modules (Ca + Ce >= 5)
  for (const mod of moduleMap.values()) {
    const totalCoupling = mod.metrics.afferentCoupling + mod.metrics.efferentCoupling;
    if (totalCoupling >= 5) {
      hotspots.push({
        id: `hotspot_high_coupling_${mod.id.replace(/[^\w.-]/g, "_")}`,
        type: "high_coupling",
        severity: "medium",
        module: mod.id,
        description: `Module '${mod.id}' is highly coupled with ${totalCoupling} module connections (Ca=${mod.metrics.afferentCoupling}, Ce=${mod.metrics.efferentCoupling}).`,
        evidence: { afferent: mod.metrics.afferentCoupling, efferent: mod.metrics.efferentCoupling, instability: mod.metrics.instability },
        remediation: "Consider decomposing this module into smaller cohesive sub-modules or abstracting shared dependencies.",
      });
    }

    // Hotspot C: Potential Bottleneck (Ca >= 4 and instability < 0.25)
    if (mod.metrics.afferentCoupling >= 4 && mod.metrics.instability <= 0.25) {
      hotspots.push({
        id: `hotspot_bottleneck_${mod.id.replace(/[^\w.-]/g, "_")}`,
        type: "bottleneck_module",
        severity: "low",
        module: mod.id,
        description: `Module '${mod.id}' is a core hub depended on by ${mod.metrics.afferentCoupling} modules. Breaking changes here have broad blast radius.`,
        evidence: { afferentCoupling: mod.metrics.afferentCoupling },
        remediation: "Ensure strict interface stability and high test coverage for this foundational module.",
      });
    }
  }

  // 8. Overall Repository Architecture Metrics
  const moduleList = Array.from(moduleMap.values()).map(m => ({
    id: m.id,
    name: m.name,
    path: m.path,
    files: m.files,
    languages: Array.from(m.languages),
    isPackageRoot: m.isPackageRoot,
    manifest: m.manifest,
    metrics: m.metrics,
    dependencies: {
      internalModules: Array.from(m.dependencies.internalModules),
      externalPackages: Array.from(m.dependencies.externalPackages),
    },
    inferredLayer: m.inferredLayer,
  }));

  const totalAfferent = moduleList.reduce((acc, m) => acc + m.metrics.afferentCoupling, 0);
  const totalEfferent = moduleList.reduce((acc, m) => acc + m.metrics.efferentCoupling, 0);
  const count = moduleList.length || 1;

  const sortedByCa = [...moduleList].sort((a, b) => b.metrics.afferentCoupling - a.metrics.afferentCoupling);
  const sortedByCe = [...moduleList].sort((a, b) => b.metrics.efferentCoupling - a.metrics.efferentCoupling);

  return {
    schemaVersion: ARCHITECTURE_SCHEMA_VERSION,
    status: architectureNotInferred ? "not_inferred" : "inferred",
    limitation: architectureLimitation,
    summary: {
      totalModules: moduleList.length,
      codeModules: moduleList.filter((m) => (m.metrics && m.metrics.codeFiles) > 0).length,
      configOnlyModules: moduleList.filter((m) => !m.metrics || m.metrics.codeFiles === 0).length,
      inferred: !architectureNotInferred,
      totalFiles: files.length,
      totalModuleDependencies: moduleEdgeMap.size,
      totalCircularModuleChains: circularModuleChains.length,
      totalEntryPoints: entryPoints.length,
      totalHotspots: hotspots.length,
    },
    modules: moduleList,
    moduleGraph: {
      nodes: moduleList.map(m => ({ id: m.id, name: m.name, layer: m.inferredLayer?.layer || "general" })),
      edges: Array.from(moduleEdgeMap.values()),
    },
    layers: Array.from(layerBuckets.values()).filter(l => l.modules.length > 0),
    entryPoints,
    hotspots,
    metrics: {
      averageAfferentCoupling: parseFloat((totalAfferent / count).toFixed(2)),
      averageEfferentCoupling: parseFloat((totalEfferent / count).toFixed(2)),
      averageInstability: parseFloat((moduleList.reduce((acc, m) => acc + m.metrics.instability, 0) / count).toFixed(2)),
      mostDependedOnModule: sortedByCa[0]?.id || null,
      mostDependentModule: sortedByCe[0]?.id || null,
    },
    diagnostics,
  };
}

module.exports = {
  ARCHITECTURE_SCHEMA_VERSION,
  ENTRY_POINT_PATTERNS,
  LAYER_CLASSIFICATION_RULES,
  getModulePathForFile,
  inferArchitecturalLayer,
  discoverModules,
  detectCircularModuleDependencies,
  buildRepositoryArchitecture,
};
