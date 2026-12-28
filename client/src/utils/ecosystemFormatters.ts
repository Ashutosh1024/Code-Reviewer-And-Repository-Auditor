export interface HumanManifestDescription {
  kindLabel: string;
  isLockfile: boolean;
  explanation: string;
  statusLabel: string;
}

export interface HumanFrameworkDescription {
  displayName: string;
  purpose: string;
  usageLabel: string;
  isConfirmedInSource: boolean;
  confidenceLabel: string;
  evidenceSummary: string;
}

export interface HumanDiagnosticDescription {
  title: string;
  summary: string;
  whyItMatters: string;
  attentionLabel: "Requires attention" | "Informational";
  needsAttention: boolean;
  suggestedNextStep: string;
  affectedFiles: string[];
  rawCode: string;
}

const ECOSYSTEM_LABELS: Record<string, string> = {
  npm: "Node.js / npm",
  pypi: "Python / PyPI",
  go: "Go Modules",
  maven: "Java / Maven",
  gradle: "Java & Kotlin / Gradle",
  cargo: "Rust / Cargo",
  composer: "PHP / Composer",
  nuget: ".NET / NuGet",
  swiftpm: "Swift Package Manager",
  vcpkg: "C & C++ / vcpkg",
  conan: "C & C++ / Conan",
};

const MANIFEST_EXPLANATIONS: Record<string, { lockfile: boolean; text: string }> = {
  "package.json": {
    lockfile: false,
    text: "Declares the npm packages and version ranges this Node.js project intends to use.",
  },
  "package-lock.json": {
    lockfile: true,
    text: "Records the exact dependency tree and resolved package versions installed by npm.",
  },
  "npm-shrinkwrap.json": {
    lockfile: true,
    text: "Locks the exact installed npm dependency versions for reproducible builds.",
  },
  "requirements.txt": {
    lockfile: false,
    text: "Lists the Python packages and version pins required by this project.",
  },
  "pyproject.toml": {
    lockfile: false,
    text: "Defines Python project metadata, dependencies, and optional/build groups.",
  },
  "go.mod": {
    lockfile: false,
    text: "Defines the Go module path, Go toolchain version, and direct/indirect module dependencies.",
  },
  "cargo.toml": {
    lockfile: false,
    text: "Declares Rust crates and build dependencies managed by Cargo.",
  },
  "pom.xml": {
    lockfile: false,
    text: "Defines the Apache Maven project coordinates, properties, and Java/JVM dependencies.",
  },
  "build.gradle": {
    lockfile: false,
    text: "Gradle build script declaring JVM/Kotlin plugins and external dependencies.",
  },
  "build.gradle.kts": {
    lockfile: false,
    text: "Kotlin DSL Gradle build script declaring plugins and external dependencies.",
  },
  "settings.gradle": {
    lockfile: false,
    text: "Gradle settings file defining project structure and module names.",
  },
  "settings.gradle.kts": {
    lockfile: false,
    text: "Kotlin DSL Gradle settings file defining project modules.",
  },
  "composer.json": {
    lockfile: false,
    text: "Declares PHP Composer dependencies and PSR-4 autoloading namespaces.",
  },
  "package.swift": {
    lockfile: false,
    text: "Swift Package Manager manifest declaring targets and external Swift packages.",
  },
  "vcpkg.json": {
    lockfile: false,
    text: "Declares C/C++ libraries managed by vcpkg.",
  },
  "conanfile.txt": {
    lockfile: false,
    text: "Lists C/C++ packages required via Conan.",
  },
};

const FRAMEWORK_PURPOSES: Record<string, string> = {
  express: "Web framework and HTTP router for building Node.js servers and APIs.",
  "react-next": "Frontend UI and full-stack React/Next.js web application framework.",
  "python-web": "Python web framework (Flask, Django, or FastAPI) for HTTP routes and APIs.",
  spring: "Java/Kotlin Spring Web / Spring Boot framework for controllers and REST APIs.",
  aspnet: ".NET ASP.NET Core / Entity Framework stack for web endpoints and data access.",
  "go-web": "Go web server framework (Gin, Echo, Fiber, or GORM) for HTTP routing and DB access.",
  "rust-web": "Rust web framework (Actix-web, Axum, Rocket, or SQLx) for HTTP services.",
  laravel: "PHP Laravel framework for MVC web routing, controllers, and database access.",
};

export function formatEcosystemDisplayName(ecosystem: string): string {
  const key = (ecosystem || "").trim().toLowerCase();
  return ECOSYSTEM_LABELS[key] || ecosystem || "Unknown technology";
}

export function formatCompletenessLabel(status?: string | null): string {
  switch (status) {
    case "completed":
      return "Completed";
    case "completed_with_limitations":
      return "Completed with limitations";
    case "partial":
      return "Partially analyzed";
    case "failed":
      return "Failed";
    default:
      return status || "Completed";
  }
}

export function describeManifestFile(manifest: {
  manifestType?: string;
  relativePath?: string;
  isLockfile?: boolean;
  status?: string;
}): HumanManifestDescription {
  const key = (manifest.manifestType || "").toLowerCase();
  const baseMatch =
    MANIFEST_EXPLANATIONS[key] ||
    (key.endsWith(".csproj")
      ? {
          lockfile: false,
          text: ".NET project file declaring NuGet packages, target framework, and SDK type.",
        }
      : key.endsWith(".gradle")
      ? {
          lockfile: false,
          text: "Gradle build file declaring JVM or Kotlin project dependencies.",
        }
      : null);

  const isLockfile = Boolean(manifest.isLockfile || (baseMatch && baseMatch.lockfile));
  const kindLabel = isLockfile
    ? "Resolved version file (lockfile)"
    : "Dependency declaration file (manifest)";

  let statusLabel = "Parsed";
  if (manifest.status === "partial") statusLabel = "Partially parsed";
  else if (manifest.status === "error") statusLabel = "Could not parse cleanly";

  return {
    kindLabel,
    isLockfile,
    explanation:
      (baseMatch && baseMatch.text) ||
      (isLockfile
        ? "Records exact resolved package versions for reproducible installs."
        : "Declares external packages intended for this project."),
    statusLabel,
  };
}

export function formatPackageUsage(usedInFiles?: string[]): {
  statusLabel: string;
  detailText: string;
  foundInSource: boolean;
} {
  const files = Array.isArray(usedInFiles) ? usedInFiles : [];
  if (files.length > 0) {
    return {
      statusLabel: `Found in source (${files.length} file${files.length === 1 ? "" : "s"})`,
      detailText: files.join(", "),
      foundInSource: true,
    };
  }
  return {
    statusLabel: "Not found in analyzed source",
    detailText:
      "Not found in the analyzed source files. This does not prove it is unused — it may still be invoked dynamically, at runtime, or by build/CLI tooling.",
    foundInSource: false,
  };
}

export function describeFrameworkDetection(fw: {
  id: string;
  displayName?: string;
  confidence?: string;
  provenance?: string;
  declaredInManifest?: boolean;
  usedInSource?: boolean;
  usageStatus?: string;
  evidenceSources?: { manifests?: string[]; imports?: string[] };
  evidence?: string[];
}): HumanFrameworkDescription {
  const isConfirmedInSource = Boolean(
    fw.usedInSource ||
      fw.usageStatus === "confirmed_in_source" ||
      fw.provenance === "code_import" ||
      fw.provenance === "manifest+code_import"
  );

  let evidenceSummary = "Detected in analyzed repository evidence.";
  if (fw.provenance === "manifest+code_import") {
    evidenceSummary = "Declared in a dependency file and confirmed imported/used in analyzed source files.";
  } else if (isConfirmedInSource) {
    evidenceSummary = "Confirmed directly through imports or annotations in analyzed source files.";
  } else {
    evidenceSummary =
      "Declared in a dependency file only — actual usage was not confirmed in the analyzed source files.";
  }

  let confidenceLabel = "Inferred";
  if (isConfirmedInSource && fw.confidence === "high") confidenceLabel = "High (confirmed in source)";
  else if (isConfirmedInSource) confidenceLabel = "Medium (source import)";
  else confidenceLabel = "Inferred (manifest only)";

  return {
    displayName: fw.displayName || fw.id,
    purpose: FRAMEWORK_PURPOSES[fw.id] || "Detected application framework or runtime library.",
    usageLabel: isConfirmedInSource ? "Found in source" : "Declared (not verified in source)",
    isConfirmedInSource,
    confidenceLabel,
    evidenceSummary,
  };
}

export function translateEcosystemDiagnostic(diag: {
  code?: string;
  severity?: string;
  message: string;
  relativePath?: string;
  packageName?: string;
  sourceFile?: string;
  occurrences?: Array<{ version?: string; file?: string }>;
}): HumanDiagnosticDescription {
  const code = diag.code || "ECOSYSTEM_INFO";
  const pkg = diag.packageName || "dependency";
  const affectedFiles = Array.from(
    new Set(
      [
        diag.relativePath,
        diag.sourceFile,
        ...(Array.isArray(diag.occurrences) ? diag.occurrences.map((o) => o.file) : []),
      ].filter((v): v is string => Boolean(v))
    )
  );

  if (code === "MANIFEST_VERSION_CONFLICT") {
    const versionDetails = Array.isArray(diag.occurrences)
      ? diag.occurrences.map((o) => `${o.file || "manifest"} (${o.version || "*"})`).join(" vs ")
      : "";
    return {
      title: `Version conflict for ${pkg}`,
      summary: `Different dependency files specify conflicting version requirements for ${pkg}${versionDetails ? `: ${versionDetails}` : ""}.`,
      whyItMatters:
        "Package managers or environments may install different versions depending on which file is used.",
      attentionLabel: "Requires attention",
      needsAttention: true,
      suggestedNextStep: `Align the requested version constraint for ${pkg} across your dependency files.`,
      affectedFiles,
      rawCode: code,
    };
  }

  if (code === "MALFORMED_MANIFEST") {
    return {
      title: `Invalid syntax in ${diag.relativePath || "dependency file"}`,
      summary: `Could not parse ${diag.relativePath || "this manifest file"} completely, so some package details may be missing.`,
      whyItMatters:
        "Broken JSON, XML, or build file syntax prevents accurate dependency and framework detection.",
      attentionLabel: "Requires attention",
      needsAttention: true,
      suggestedNextStep: `Check syntax in ${diag.relativePath || "the manifest file"} and re-run the audit.`,
      affectedFiles,
      rawCode: code,
    };
  }

  if (code === "UNDECLARED_EXTERNAL_IMPORT") {
    const fileLabel = diag.relativePath || "a source file";
    return {
      title: `Imported package not listed in dependency files: ${pkg}`,
      summary: `${pkg} was imported in ${fileLabel}, but no matching entry was found in the project's dependency files.`,
      whyItMatters:
        "Missing package declarations can cause installation failures on other machines unless it is a toolchain or framework-provided module.",
      attentionLabel: "Requires attention",
      needsAttention: true,
      suggestedNextStep: `If ${pkg} is a third-party library, add it to your project's dependency file; if it is a language SDK or build tool module, you can ignore this note.`,
      affectedFiles,
      rawCode: code,
    };
  }

  if (code === "UNUSED_DECLARED_DEPENDENCY") {
    return {
      title: `Declared package not seen in analyzed source: ${pkg}`,
      summary: `${pkg} is declared as a dependency, but was not directly imported by the analyzed source files.`,
      whyItMatters:
        "This does not prove the package is unused — it may still be loaded dynamically, used by scripts/tooling, or imported by files outside this batch.",
      attentionLabel: "Informational",
      needsAttention: false,
      suggestedNextStep:
        "No action needed unless you intentionally want to audit and prune unused dependencies.",
      affectedFiles,
      rawCode: code,
    };
  }

  return {
    title: diag.relativePath ? `Configuration note (${diag.relativePath})` : "Project configuration note",
    summary: diag.message,
    whyItMatters: "Reported during ecosystem and dependency inspection.",
    attentionLabel: diag.severity === "error" || diag.severity === "warning" ? "Requires attention" : "Informational",
    needsAttention: diag.severity === "error" || diag.severity === "warning",
    suggestedNextStep: "Inspect the referenced file if unexpected.",
    affectedFiles,
    rawCode: code,
  };
}

export interface HumanAnalysisSectionState {
  assessed: boolean;
  badgeLabel: string;
  headline: string;
  explanation: string;
}

export interface MetricCategoryRow {
  key: "code" | "config" | "document" | "data" | "unknown";
  label: string;
  files: number;
  codeLines: number;
  totalLines: number;
  symbols: number;
}

export interface HumanRepositoryMetricScope {
  hasApplicationCode: boolean;
  symbolsLabel: string;
  symbolsScopeNote: string;
  metricsHeading: string;
  metricsScopeNote: string;
  appSlocLabel: string;
  slocLabel: string;
  appCodeLines: number;
  categories: MetricCategoryRow[];
}

export function formatAnalysisSectionState(params: {
  kind: "security" | "static" | "architecture";
  completeness?: {
    status?: string;
    codeFilesCount?: number;
    securityAnalysisPerformed?: boolean;
    staticAnalysisPerformed?: boolean;
    architectureAnalysisPerformed?: boolean;
    securitySummaryReason?: string;
    staticSummaryReason?: string;
    architectureSummaryReason?: string;
  } | null;
  findingsCount?: number;
  architectureStatus?: string | null;
  architectureLimitation?: string | null;
}): HumanAnalysisSectionState {
  const { kind, completeness, findingsCount = 0, architectureStatus, architectureLimitation } = params;
  const noCodeFiles =
    completeness?.codeFilesCount === 0 ||
    (kind === "security" && completeness?.securityAnalysisPerformed === false) ||
    (kind === "static" && completeness?.staticAnalysisPerformed === false) ||
    (kind === "architecture" &&
      (completeness?.architectureAnalysisPerformed === false || architectureStatus === "not_inferred"));

  const hasLimitations =
    completeness?.status === "completed_with_limitations" || completeness?.status === "partial";

  if (kind === "security") {
    if (noCodeFiles) {
      return {
        assessed: false,
        badgeLabel: "Not assessed",
        headline: "Not assessed — Security taint analysis was not performed.",
        explanation:
          completeness?.securitySummaryReason ||
          "Security taint analysis was not performed because this batch contained no application source-code files.",
      };
    }
    if (findingsCount === 0) {
      return {
        assessed: true,
        badgeLabel: hasLimitations ? "Completed with limitations" : "Assessed",
        headline: hasLimitations
          ? "No active vulnerabilities detected in analyzed paths (completed with limitations)."
          : "No active confirmed or potential security taint vulnerabilities detected.",
        explanation:
          completeness?.securitySummaryReason ||
          "Analyzed application source paths without active unsanitized taint findings.",
      };
    }
    return {
      assessed: true,
      badgeLabel: hasLimitations ? "Completed with limitations" : "Assessed",
      headline: `Detected ${findingsCount} active security finding${findingsCount === 1 ? "" : "s"}.`,
      explanation: completeness?.securitySummaryReason || "",
    };
  }

  if (kind === "static") {
    if (noCodeFiles) {
      return {
        assessed: false,
        badgeLabel: "Not assessed",
        headline: "Not assessed — Bug and code quality analysis was not performed.",
        explanation:
          completeness?.staticSummaryReason ||
          "Bug and code quality static analysis was not performed because this batch contained no application source-code files.",
      };
    }
    if (findingsCount === 0) {
      return {
        assessed: true,
        badgeLabel: hasLimitations ? "Completed with limitations" : "Assessed",
        headline: hasLimitations
          ? "No bug or code quality findings detected (analysis completed with limitations)."
          : "No bug or code quality findings detected.",
        explanation: completeness?.staticSummaryReason || "",
      };
    }
    return {
      assessed: true,
      badgeLabel: hasLimitations ? "Completed with limitations" : "Assessed",
      headline: `Detected ${findingsCount} bug/quality finding${findingsCount === 1 ? "" : "s"}.`,
      explanation: completeness?.staticSummaryReason || "",
    };
  }

  if (noCodeFiles) {
    return {
      assessed: false,
      badgeLabel: "Not inferred",
      headline: "Not inferred — Application architecture could not be inferred.",
      explanation:
        architectureLimitation ||
        completeness?.architectureSummaryReason ||
        "Application architecture could not be meaningfully inferred because no application source-code files were analyzed.",
    };
  }
  return {
    assessed: true,
    badgeLabel: hasLimitations ? "Inferred with limitations" : "Inferred",
    headline: "Application architecture inferred from analyzed source modules.",
    explanation: completeness?.architectureSummaryReason || "",
  };
}

export function formatRepositoryMetricScope(params: {
  metrics?: {
    totalFiles?: number;
    totalLines?: number;
    codeLines?: number;
    commentLines?: number;
    blankLines?: number;
    applicationCode?: {
      files?: number;
      totalLines?: number;
      codeLines?: number;
      commentLines?: number;
      blankLines?: number;
    };
    byCategory?: Record<
      string,
      { files?: number; totalLines?: number; codeLines?: number; commentLines?: number; blankLines?: number; symbols?: number }
    >;
  } | null;
  categoryCounts?: Record<string, number> | null;
  symbolBreakdown?: Record<string, number> | null;
  totalSymbols?: number;
  applicationSymbols?: number | null;
  codeFilesCount?: number;
}): HumanRepositoryMetricScope {
  const { metrics, categoryCounts, symbolBreakdown, totalSymbols = 0, applicationSymbols, codeFilesCount } = params;
  const codeFiles =
    codeFilesCount ?? metrics?.applicationCode?.files ?? categoryCounts?.code ?? 0;
  const hasApplicationCode = codeFiles > 0;
  const appCodeLines =
    metrics?.applicationCode?.codeLines ?? (hasApplicationCode ? metrics?.codeLines ?? 0 : 0);

  const appSym = applicationSymbols ?? symbolBreakdown?.code ?? (hasApplicationCode ? totalSymbols : 0);
  const nonCodeSym = Math.max(0, totalSymbols - appSym);

  const categoryDefs: Array<{ key: MetricCategoryRow["key"]; label: string }> = [
    { key: "code", label: "Application Source" },
    { key: "config", label: "Config & Manifests" },
    { key: "document", label: "Documentation" },
    { key: "data", label: "Data Files" },
    { key: "unknown", label: "Other Files" },
  ];

  const categories: MetricCategoryRow[] = [];
  for (const def of categoryDefs) {
    const bucket = metrics?.byCategory?.[def.key];
    const fileCount = bucket?.files ?? categoryCounts?.[def.key] ?? 0;
    const symCount = bucket?.symbols ?? symbolBreakdown?.[def.key] ?? 0;
    if (fileCount > 0 || symCount > 0) {
      categories.push({
        key: def.key,
        label: def.label,
        files: fileCount,
        codeLines: bucket?.codeLines ?? 0,
        totalLines: bucket?.totalLines ?? 0,
        symbols: symCount,
      });
    }
  }

  let symbolsScopeNote = "No symbols indexed.";
  if (totalSymbols > 0) {
    symbolsScopeNote = hasApplicationCode
      ? `App code: ${appSym.toLocaleString()} · Config/Docs/Data: ${nonCodeSym.toLocaleString()}`
      : "0 application symbols · all from manifests, config, or docs";
  }

  const metricsScopeNote = hasApplicationCode
    ? "Repository-wide totals include source code, manifests, config, and documentation."
    : "Totals cover manifests, configuration, and documentation only (0 application code lines).";

  return {
    hasApplicationCode,
    symbolsLabel: hasApplicationCode ? "All Indexed Symbols" : "Indexed Symbols (Config/Docs)",
    symbolsScopeNote,
    metricsHeading: hasApplicationCode
      ? "Repository & Code Metrics"
      : "Indexed Content Metrics (No App Code)",
    metricsScopeNote,
    appSlocLabel: "Application Source SLOC",
    slocLabel: hasApplicationCode ? "All Indexed Non-Blank Lines" : "Indexed Config/Doc Lines",
    appCodeLines,
    categories,
  };
}
