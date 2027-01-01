"use client";

import { useState, useRef, useEffect, ReactNode } from "react";
import { API_ENDPOINTS, buildApiUrl, safeParseJson } from "../utils/apiConfig";
import {
  formatEcosystemDisplayName,
  formatCompletenessLabel,
  describeManifestFile,
  formatPackageUsage,
  describeFrameworkDetection,
  translateEcosystemDiagnostic,
  formatAnalysisSectionState,
  formatRepositoryMetricScope,
} from "../utils/ecosystemFormatters";

export interface SourceLocation {
  startLine: number;
  startColumn?: number;
  endLine?: number;
  endColumn?: number;
  byteOffsetStart?: number;
  byteOffsetEnd?: number;
}

export interface TaintSourceInfo {
  type?: string;
  category?: string;
  expression?: string;
  line?: number;
  location?: SourceLocation;
}

export interface TaintSinkInfo {
  category: string;
  callee: string;
  receiver?: string | null;
  line: number;
  location?: SourceLocation;
}

export interface TaintPropagationStep {
  type: string;
  variable?: string;
  expression?: string;
  sanitizer?: string;
  neutralizes?: string[];
  callee?: string;
  sinkCategory?: string;
  relativePath?: string;
  fromFunction?: string;
  toFunction?: string;
  line?: number;
}

export interface EcosystemPackageRef {
  name: string;
  declaredVersion?: string | null;
  lockedVersion?: string | null;
  manifestDeclared?: boolean;
  dependencyDepth?: string | null;
}

export interface FrameworkProvenanceInfo {
  id: string;
  confidence: string;
  provenance: string;
  evidence?: string[];
}

export interface AuditSecurityFinding {
  id: string;
  ruleId?: string | null;
  cwe?: string | null;
  owasp?: string | null;
  scope?: string;
  framework?: string | null;
  apiOrigin?: string | null;
  packageRef?: EcosystemPackageRef | null;
  ecosystemConfidence?: string | null;
  frameworkProvenance?: FrameworkProvenanceInfo | null;
  remediation?: string | null;
  fingerprint?: string | null;
  suppressed?: boolean;
  suppressionReason?: string;
  functionSymbolId: string;
  functionName: string;
  fileId: string;
  relativePath: string;
  sinkCategory: string;
  severity: string;
  status: string;
  confidence: string;
  message: string;
  source?: TaintSourceInfo | null;
  sink?: TaintSinkInfo | null;
  propagationPath?: TaintPropagationStep[];
  isSanitized: boolean;
}

export interface DetectedSourceRecord {
  id: string;
  ruleId?: string | null;
  expression: string;
  type?: string;
  sourceType?: string;
  category: string;
  framework?: string | null;
  confidence?: string | null;
  apiOrigin?: string | null;
  packageRef?: EcosystemPackageRef | null;
  fileId: string;
  relativePath: string;
  functionSymbolId?: string | null;
  functionName?: string | null;
  line: number;
  column?: number;
  location?: SourceLocation | null;
}

export interface DetectedSinkRecord {
  id: string;
  ruleId?: string | null;
  callee: string;
  receiver?: string | null;
  expression?: string;
  category: string;
  severity?: string | null;
  cwe?: string | null;
  owasp?: string | null;
  framework?: string | null;
  confidence?: string | null;
  matchEvidence?: string | null;
  apiOrigin?: string | null;
  packageRef?: EcosystemPackageRef | null;
  fileId: string;
  relativePath: string;
  functionSymbolId?: string | null;
  functionName?: string | null;
  line: number;
  column?: number;
  location?: SourceLocation | null;
}

export interface EcosystemProfile {
  schemaVersion?: string;
  detectedEcosystems?: string[];
  repositoryModules?: Array<{
    ecosystem: string;
    moduleName?: string;
    packageName?: string;
    relativePath?: string;
    sourceFile?: string;
    psr4Prefixes?: string[];
    psr4Autoload?: Record<string, string | string[]>;
    goVersion?: string | null;
    targetFramework?: string | null;
    targetFrameworks?: string[];
    sdk?: string | null;
    plugins?: string[];
  }>;
  manifests?: Array<{
    ecosystem: string;
    manifestType: string;
    relativePath: string;
    status?: string;
    isLockfile?: boolean;
    packageCount: number;
    diagnostics?: Array<{ severity?: string; code?: string; message: string }>;
  }>;
  packages?: Array<{
    name: string;
    version: string;
    declaredVersion?: string | null;
    lockedVersion?: string | null;
    dependencyDepth?: string | null;
    versionSource?: string | null;
    scope: string;
    ecosystem: string;
    sourceFile: string | null;
    lockfileSource?: string | null;
    usedInFiles?: string[];
  }>;
  frameworks?: Array<{
    id: string;
    displayName: string;
    confidence: string;
    provenance: string;
    declaredInManifest?: boolean;
    usedInSource?: boolean;
    usageStatus?: string;
    evidenceSources?: { manifests?: string[]; imports?: string[] };
    evidence?: string[];
  }>;
  activeFrameworkIds?: string[];
  diagnostics?: Array<{
    severity?: string;
    code?: string;
    message: string;
    relativePath?: string;
    packageName?: string;
    sourceFile?: string;
    occurrences?: Array<{ version?: string; file?: string }>;
  }>;
  vulnerabilityDatabaseAvailable?: boolean;
}

export interface AnalysisCompletenessInfo {
  status: string;
  securityAnalysisPerformed?: boolean;
  staticAnalysisPerformed?: boolean;
  architectureAnalysisPerformed?: boolean;
  securitySummaryReason?: string;
  staticSummaryReason?: string;
  architectureSummaryReason?: string;
  codeFilesCount?: number;
  analyzedFunctionsCount?: number;
  sourcesCount?: number;
  sinksCount?: number;
  unresolvedModulesCount?: number;
  unresolvedCallsCount?: number;
  limitations?: string[];
}

export interface AuditStaticFinding {
  id: string;
  ruleId: string;
  category: string;
  severity: string;
  confidence: string;
  fileId: string;
  relativePath: string;
  functionSymbolId?: string;
  functionName?: string;
  language?: string | null;
  grammarId?: string | null;
  title: string;
  description: string;
  evidence?: string;
  remediation?: string;
  location?: SourceLocation;
}

export interface AuditFileSummary {
  fileId: string;
  savedAs: string;
  originalName: string;
  relativePath: string;
  repositoryId?: string | null;
  batchId?: string | null;
  language: string;
  fileCategory: string;
  supportStatus: string;
  processingStatus: string;
  partial: boolean;
  metrics: {
    totalLines: number;
    blankLines: number;
    commentLines: number;
    codeLines: number;
  };
  symbolCount: number;
  importCount: number;
  diagnosticsCount: number;
  staticFindingsCount: number;
  taintFindingsCount: number;
}

export interface DependencyEdge {
  sourceFileId: string;
  sourceRelativePath: string;
  targetModule: string;
  targetFileId: string | null;
  targetRelativePath: string | null;
  isExternal: boolean;
  resolved: boolean;
  resolutionError?: string | null;
  importType?: string;
  importedSymbols?: Array<string | { name?: string }>;
  apiOrigin?: string | null;
  manifestStatus?: string | null;
  packageRef?: EcosystemPackageRef | null;
  line?: number;
}

export interface CallGraphEdge {
  sourceFileId: string;
  sourceRelativePath: string;
  callerSymbolId?: string | null;
  callerName: string;
  calleeName: string;
  calleeSymbolId?: string | null;
  targetFileId?: string | null;
  targetRelativePath?: string | null;
  isMemberCall?: boolean;
  isConstructorCall?: boolean;
  receiver?: string | null;
  status: string;
  resolutionMethod?: string;
  apiOrigin?: string | null;
  packageRef?: EcosystemPackageRef | null;
  framework?: string | null;
  line?: number;
}

export interface ArchitectureModule {
  id: string;
  name: string;
  path: string;
  files: string[];
  languages: string[];
  metrics: {
    fileCount: number;
    totalLines: number;
    afferentCoupling: number;
    efferentCoupling: number;
    instability: number;
    internalDependenciesCount: number;
    externalDependenciesCount: number;
  };
  dependencies: {
    internalModules: string[];
    externalPackages: string[];
  };
  inferredLayer?: {
    layer: string;
    description?: string;
  };
}

export interface ArchitectureLayer {
  name: string;
  modules: string[];
  description?: string;
  classificationType?: string;
}

export interface ArchitectureEntryPoint {
  fileId: string;
  relativePath: string;
  name: string;
  module: string;
  confidence: string;
  evidence: string[];
}

export interface ArchitectureHotspot {
  id: string;
  type: string;
  severity: string;
  module?: string;
  modules?: string[];
  description: string;
  evidence?: unknown;
  remediation?: string;
}

export interface ArchitectureModuleEdge {
  source: string;
  target: string;
  importCount: number;
  evidence?: Array<{
    sourceFile: string;
    targetFile: string;
    targetModule: string;
    importedSymbols?: string[];
  }>;
}

export interface AuditDiagnosticItem {
  severity?: string;
  code?: string;
  message: string;
  fileId?: string;
  relativePath?: string;
  line?: number;
  targetModule?: string;
}

export interface ControlFlowFunctionSummary {
  functionSymbolId: string;
  functionName: string;
  fileId: string;
  relativePath: string;
  status: string;
  metrics: {
    totalNodes: number;
    totalEdges: number;
    branchCount: number;
    loopCount: number;
    unreachableBlocksCount: number;
  };
  entryNodeId?: string;
  exitNodeId?: string;
  nodes?: Array<{
    id: string;
    type: string;
    label?: string;
    location?: SourceLocation | null;
  }>;
  edges?: Array<{
    source: string;
    target: string;
    type: string;
  }>;
  diagnostics?: AuditDiagnosticItem[];
}

export interface RepositoryControlFlowData {
  schemaVersion: string;
  stats: {
    totalFunctionsAnalyzed: number;
    successfullyGeneratedCount: number;
    emptyFunctionsCount: number;
    totalBranches: number;
    totalLoops: number;
  };
  functions: ControlFlowFunctionSummary[];
  diagnostics?: AuditDiagnosticItem[];
}

export interface DataFlowFinding {
  severity: string;
  code: string;
  kind: string;
  confidence: string;
  variable: string;
  message: string;
  line: number;
  location?: SourceLocation | null;
}

export interface DataFlowFunctionSummary {
  schemaVersion?: string;
  functionSymbolId: string;
  functionName: string;
  fileId: string;
  relativePath: string;
  languageSupportStatus?: string;
  stats: {
    totalVariables: number;
    parametersCount: number;
    definitionsCount: number;
    readsCount: number;
    defUseEdgesCount: number;
    findingsCount: number;
  };
  variables?: string[];
  parameters?: Array<{ variable?: string; name?: string; line?: number }>;
  findings?: DataFlowFinding[];
}

export interface RepositoryDataFlowData {
  schemaVersion: string;
  stats: {
    totalFunctionsAnalyzed: number;
    totalDefinitions: number;
    totalReads: number;
    totalDefUseEdges: number;
    totalFindings: number;
  };
  functions: DataFlowFunctionSummary[];
  diagnostics?: AuditDiagnosticItem[];
}

export interface IndexedSymbolItem {
  id: string;
  name: string;
  qualifiedName?: string;
  kind: string;
  fileId: string;
  relativePath: string;
  line: number;
  location?: SourceLocation | null;
  extra?: string | number | null;
}

export interface ChangeImpactAffectedFile {
  fileId: string;
  relativePath: string;
  module?: string;
  impactType: "direct" | "transitive" | string;
  depth: number;
  confidence: string;
  propagationPath: string[];
  evidence?: {
    importedFrom?: string;
    importedSymbols?: string[];
    triggeredBySymbol?: string;
    line?: number;
  };
}

export interface ChangeImpactAffectedSymbol {
  symbolId: string;
  symbolName: string;
  kind?: string;
  fileId: string;
  relativePath: string;
  impactType: "direct" | "transitive" | string;
  depth: number;
  confidence: string;
  propagationPath: string[];
  evidence?: {
    calledFunction?: string;
    resolutionStatus?: string;
  };
}

export interface ChangeImpactAffectedModule {
  moduleId: string;
  impactType: "direct" | "transitive" | string;
  depth: number;
  propagationPath: string[];
  evidence?: {
    importCount?: number;
  };
}

export interface ChangeImpactReport {
  schemaVersion: string;
  impactId: string;
  repository: {
    id: string;
    name: string;
    batchId: string | null;
    analyzedAt: string;
    durationMs: number;
    totalFiles: number;
    succeededFiles: number;
    failedFiles: number;
  };
  changeTarget: {
    files: string[];
    symbols: string[];
    modules: string[];
  };
  summary: {
    totalAffectedFiles: number;
    totalAffectedSymbols: number;
    totalAffectedModules: number;
    blastRadius: "low" | "medium" | "high" | "critical" | string;
    isHighBlastRadius: boolean;
    affectedRatio: number;
    hasCircularDependency: boolean;
  };
  affectedFiles: ChangeImpactAffectedFile[];
  affectedSymbols: ChangeImpactAffectedSymbol[];
  affectedModules: ChangeImpactAffectedModule[];
  diagnostics: AuditDiagnosticItem[];
  fileErrors?: AuditFileError[];
}

export interface AuditFileError {
  fileId: string;
  originalName?: string;
  relativePath?: string;
  code: string;
  message: string;
}

export interface RepositoryAuditReport {
  schemaVersion: string;
  auditId: string;
  status: string;
  repository: {
    id: string;
    name: string;
    batchId: string | null;
    auditedAt: string;
    durationMs: number;
    status: string;
    analysisCompleteness?: AnalysisCompletenessInfo | null;
    totalFiles: number;
    succeededFiles: number;
    failedFiles: number;
  };
  files?: AuditFileSummary[];
  summary: {
    totalFiles: number;
    succeededFiles: number;
    failedFiles: number;
    categoryCounts?: Record<string, number>;
    languageCounts?: Record<string, number>;
    metrics?: {
      totalFiles: number;
      totalLines: number;
      codeLines: number;
      commentLines: number;
      blankLines: number;
      totalBytes?: number;
      applicationCode?: {
        files: number;
        totalLines: number;
        codeLines: number;
        commentLines: number;
        blankLines: number;
      };
      byCategory?: Record<
        string,
        {
          files: number;
          totalLines: number;
          codeLines: number;
          commentLines: number;
          blankLines: number;
          symbols: number;
        }
      >;
    };
    totalSymbols?: number;
    applicationSymbols?: number;
    nonCodeSymbols?: number;
    symbolBreakdown?: Record<string, number> | null;
    dependencies?: {
      totalEdges: number;
      resolvedModulesCount: number;
      unresolvedModulesCount: number;
      externalModulesCount: number;
      resolvedSymbolsCount: number;
      unresolvedSymbolsCount: number;
      circularDependenciesCount: number;
    };
    callGraph?: {
      totalCalls: number;
      resolvedCalls: number;
      unresolvedCalls: number;
      externalCalls: number;
      ambiguousCalls: number;
      recursiveCyclesCount: number;
    };
    controlFlow?: RepositoryControlFlowData["stats"] | null;
    dataFlow?: RepositoryDataFlowData["stats"] | null;
    taintAnalysis: {
      totalFunctionsAnalyzed: number;
      totalSourcesIdentified: number;
      totalSinksIdentified: number;
      totalFindings: number;
      findingsBySeverity?: Record<string, number>;
      findingsByStatus?: Record<string, number>;
    };
    staticAnalysis: {
      totalFunctionsAnalyzed: number;
      totalFindings: number;
      byCategory?: Record<string, number>;
      bySeverity?: Record<string, number>;
      byConfidence?: Record<string, number>;
    };
    architecture?: {
      totalModules: number;
      codeModules?: number;
      configOnlyModules?: number;
      inferred?: boolean;
      totalFiles: number;
      totalModuleDependencies: number;
      totalCircularModuleChains: number;
      totalEntryPoints: number;
      totalHotspots: number;
    };
    ecosystem?: EcosystemProfile | null;
    analysisCompleteness?: AnalysisCompletenessInfo | null;
  };
  ecosystem?: EcosystemProfile | null;
  analysisCompleteness?: AnalysisCompletenessInfo | null;
  findings: {
    security: AuditSecurityFinding[];
    suppressedSecurity?: AuditSecurityFinding[];
    sources?: DetectedSourceRecord[];
    sinks?: DetectedSinkRecord[];
    static: AuditStaticFinding[];
    byCategoryGroups?: Record<string, AuditStaticFinding[]>;
    bySeverityGroups?: Record<string, AuditStaticFinding[]>;
    byFileGroups?: Record<string, AuditStaticFinding[]>;
    byLanguageGroups?: Record<string, AuditStaticFinding[]>;
  };
  diagnostics: {
    totalDiagnostics: number;
    items: AuditDiagnosticItem[];
  };
  fileErrors: AuditFileError[];
  repositoryIndex?: {
    inventory?: {
      totalFiles: number;
      categoryCounts?: Record<string, number>;
      languageCounts?: Record<string, number>;
      files?: Array<{
        fileId: string;
        symbolCount: number;
        symbolIds?: string[];
        importCount: number;
        diagnosticsCount: number;
      }>;
    };
    symbols?: {
      totalSymbols: number;
      applicationSymbolsCount?: number;
      nonCodeSymbolsCount?: number;
      byCategory?: Record<string, number>;
      items?: IndexedSymbolItem[];
    };
    taintAnalysis?: {
      sources?: DetectedSourceRecord[];
      sinks?: DetectedSinkRecord[];
    };
    dependencies?: {
      resolvedGraph?: {
        edges?: DependencyEdge[];
        circularDependencies?: string[][];
      };
    };
    ecosystem?: EcosystemProfile | null;
    callGraph?: {
      edges?: CallGraphEdge[];
      recursiveCycles?: string[][];
    };
    controlFlow?: RepositoryControlFlowData | null;
    dataFlow?: RepositoryDataFlowData | null;
    staticAnalysis?: {
      stats?: RepositoryAuditReport["summary"]["staticAnalysis"];
      findings?: AuditStaticFinding[];
    } | null;
    architecture?: {
      status?: string;
      limitation?: string | null;
      modules?: ArchitectureModule[];
      moduleGraph?: {
        edges?: ArchitectureModuleEdge[];
      };
      layers?: ArchitectureLayer[];
      entryPoints?: ArchitectureEntryPoint[];
      hotspots?: ArchitectureHotspot[];
      metrics?: {
        averageAfferentCoupling?: number;
        averageEfferentCoupling?: number;
        averageInstability?: number;
        mostDependedOnModule?: string | null;
        mostDependentModule?: string | null;
      };
    };
    diagnostics?: {
      totalDiagnostics?: number;
      items?: AuditDiagnosticItem[];
    };
  };
}

interface RepositoryAuditPanelProps {
  audit: RepositoryAuditReport;
  uploadedFileIds?: string[];
  onNavigateToLocation?: (fileId: string, line?: number | null) => void;
}

function getStatusBadgeClass(status: string): string {
  switch (status) {
    case "completed":
      return "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70";
    case "completed_with_diagnostics":
    case "partial":
      return "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 border-amber-200 dark:border-amber-800/70";
    case "failed":
      return "bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300 border-rose-200 dark:border-rose-800/70";
    default:
      return "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300 border-zinc-200 dark:border-zinc-700";
  }
}

function getSeverityBadgeClass(severity: string): string {
  switch ((severity || "").toLowerCase()) {
    case "critical":
    case "high":
    case "error":
      return "bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200/70 dark:border-rose-800/60";
    case "medium":
    case "warning":
      return "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200/70 dark:border-amber-800/60";
    case "low":
      return "bg-sky-100 text-sky-800 dark:bg-sky-950/60 dark:text-sky-300 border border-sky-200/70 dark:border-sky-800/60";
    case "info":
      return "bg-blue-100 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300 border border-blue-200/70 dark:border-blue-800/60";
    default:
      return "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300 border border-zinc-200/70 dark:border-zinc-700";
  }
}

function formatStepDescription(step: TaintPropagationStep): string {
  if (step.type === "source_introduced") {
    return `Source: ${step.expression || "untrusted input"}`;
  }
  if (step.type === "sanitizer_applied") {
    return `Sanitizer: ${step.sanitizer || "sanitizer"}${
      step.neutralizes && step.neutralizes.length > 0
        ? ` (neutralizes ${step.neutralizes.join(", ")})`
        : ""
    }`;
  }
  if (step.type === "unrecognized_call") {
    return `Unresolved wrapper: ${step.expression || "call"}`;
  }
  if (step.type === "sink_reached") {
    return `Sink: ${step.callee || step.sinkCategory || "sink"}`;
  }
  if (step.type === "interprocedural_call") {
    return `Call: ${step.fromFunction || "caller"}() → ${step.toFunction || "callee"}()`;
  }
  if (step.type === "interprocedural_return") {
    return `Return: ${step.fromFunction || "callee"}()${step.toFunction ? ` → ${step.toFunction}()` : ""}`;
  }
  if (step.variable) {
    return `${step.type}: ${step.variable}`;
  }
  return `${step.type}${step.expression ? `: ${step.expression}` : ""}`;
}

interface ExpandableGroupProps {
  title: string;
  count: number;
  defaultOpen?: boolean;
  badgeTone?: "neutral" | "amber" | "emerald" | "rose";
  children: ReactNode;
}

function ExpandableGroup({
  title,
  count,
  defaultOpen = false,
  badgeTone = "neutral",
  children,
}: ExpandableGroupProps) {
  const [isOpen, setIsOpen] = useState<boolean>(defaultOpen);

  const badgeClasses: Record<string, string> = {
    neutral: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300",
    amber: "bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300",
    emerald: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300",
    rose: "bg-rose-100 text-rose-800 dark:bg-rose-950/70 dark:text-rose-300",
  };

  return (
    <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 dark:border-zinc-800 dark:bg-zinc-900/40">
      <button
        type="button"
        aria-expanded={isOpen}
        onClick={() => setIsOpen((prev) => !prev)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left text-xs font-semibold text-zinc-800 hover:bg-zinc-100/70 dark:text-zinc-200 dark:hover:bg-zinc-800/40 rounded-xl transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
      >
        <div className="flex items-center gap-2.5">
          <svg
            aria-hidden="true"
            className={`h-3.5 w-3.5 text-zinc-500 transition-transform ${isOpen ? "rotate-90" : ""}`}
            fill="none"
            stroke="currentColor"
            viewBox="0 0 24 24"
          >
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
          </svg>
          <span>{title}</span>
          <span className={`rounded-full px-2 py-0.5 text-[11px] font-mono ${badgeClasses[badgeTone]}`}>
            {count}
          </span>
        </div>
        <span className="text-[11px] font-normal text-zinc-500 dark:text-zinc-400">
          {isOpen ? "Hide details" : "Show details"}
        </span>
      </button>
      {isOpen && (
        <div className="border-t border-zinc-200 p-4 dark:border-zinc-800">{children}</div>
      )}
    </div>
  );
}

export default function RepositoryAuditPanel({
  audit,
  uploadedFileIds,
  onNavigateToLocation,
}: RepositoryAuditPanelProps) {
  const securityFindings = audit.findings?.security ?? [];
  const suppressedSecurityFindings = audit.findings?.suppressedSecurity ?? [];
  const detectedSources = audit.findings?.sources ?? audit.repositoryIndex?.taintAnalysis?.sources ?? [];
  const detectedSinks = audit.findings?.sinks ?? audit.repositoryIndex?.taintAnalysis?.sinks ?? [];
  const ecosystem = audit.ecosystem ?? audit.summary?.ecosystem ?? null;
  const analysisCompleteness =
    audit.analysisCompleteness ?? audit.summary?.analysisCompleteness ?? null;
  const staticFindings = audit.findings?.static ?? [];
  const fileSummaries = audit.files ?? [];
  const fileErrors = audit.fileErrors ?? [];
  const diagnosticItems = audit.diagnostics?.items ?? [];

  const uploadedIdSet = new Set<string>(
    uploadedFileIds ?? fileSummaries.map((f) => f.savedAs)
  );

  // Deduplicate security findings that staticAnalysisService re-emits via integrateTaintFindings
  const securityIdSet = new Set(securityFindings.map((f) => f.id).filter(Boolean));
  const remediationByFindingId = new Map<string, string>();
  for (const sf of staticFindings) {
    if (sf.id && sf.remediation) {
      remediationByFindingId.set(sf.id, sf.remediation);
    }
  }

  const activeSecurityFindings = securityFindings.filter(
    (f) => !f.isSanitized && f.status !== "sanitized"
  );
  const sanitizedSecurityFindings = securityFindings.filter(
    (f) => Boolean(f.isSanitized || f.status === "sanitized")
  );

  // Keep only non-security static findings (direct bug/quality rules + integrated CFG/DFG rules)
  const bugAndQualityFindings = staticFindings.filter(
    (f) => f.category !== "security" && !securityIdSet.has(f.id)
  );
  const bugFindings = bugAndQualityFindings.filter((f) => f.category === "bug");
  const qualityFindings = bugAndQualityFindings.filter((f) => f.category === "quality");

  // Deduplicated severity counts across active security findings + bug/quality findings
  const severityCounts: Record<string, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    warning: 0,
    low: 0,
    info: 0,
  };
  for (const f of activeSecurityFindings) {
    const key = (f.severity || "info").toLowerCase();
    severityCounts[key] = (severityCounts[key] || 0) + 1;
  }
  for (const f of bugAndQualityFindings) {
    const key = (f.severity || "info").toLowerCase();
    severityCounts[key] = (severityCounts[key] || 0) + 1;
  }

  const totalFiles = audit.repository?.totalFiles ?? audit.summary?.totalFiles ?? 0;
  const succeededFiles = audit.repository?.succeededFiles ?? audit.summary?.succeededFiles ?? 0;
  const failedFiles = audit.repository?.failedFiles ?? audit.summary?.failedFiles ?? 0;

  const languageEntries = Object.entries(audit.summary?.languageCounts ?? {});
  const categoryEntries = Object.entries(audit.summary?.categoryCounts ?? {}).filter(
    ([, count]) => count > 0
  );
  const repoMetrics = audit.summary?.metrics;
  const totalSymbols = audit.summary?.totalSymbols ?? 0;

  const depStats = audit.summary?.dependencies;
  const depEdges = audit.repositoryIndex?.dependencies?.resolvedGraph?.edges ?? [];
  const depCycles = audit.repositoryIndex?.dependencies?.resolvedGraph?.circularDependencies ?? [];

  const callStats = audit.summary?.callGraph;
  const callEdges = audit.repositoryIndex?.callGraph?.edges ?? [];
  const callCycles = audit.repositoryIndex?.callGraph?.recursiveCycles ?? [];

  const archSummary = audit.summary?.architecture;
  const archData = audit.repositoryIndex?.architecture;
  const archModules = archData?.modules ?? [];
  const archLayers = archData?.layers ?? [];
  const archEntryPoints = archData?.entryPoints ?? [];
  const archHotspots = archData?.hotspots ?? [];
  const archModuleEdges = archData?.moduleGraph?.edges ?? [];

  const cfgData = audit.repositoryIndex?.controlFlow ?? null;
  const cfgStats = audit.summary?.controlFlow ?? cfgData?.stats ?? null;
  const cfgFunctions = cfgData?.functions ?? [];
  const cfgDiagnostics = cfgData?.diagnostics ?? [];

  const dfgData = audit.repositoryIndex?.dataFlow ?? null;
  const dfgStats = audit.summary?.dataFlow ?? dfgData?.stats ?? null;
  const dfgFunctions = dfgData?.functions ?? [];
  const dfgDiagnostics = dfgData?.diagnostics ?? [];

  const indexedSymbols = audit.repositoryIndex?.symbols?.items ?? [];

  const [selectedImpactFiles, setSelectedImpactFiles] = useState<string[]>([]);
  const [selectedImpactSymbols, setSelectedImpactSymbols] = useState<string[]>([]);
  const [selectedImpactModules, setSelectedImpactModules] = useState<string[]>([]);
  const [isAnalyzingImpact, setIsAnalyzingImpact] = useState<boolean>(false);
  const [impactError, setImpactError] = useState<string | null>(null);
  const [impactResult, setImpactResult] = useState<ChangeImpactReport | null>(null);
  const impactAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      impactAbortRef.current?.abort();
    };
  }, []);

  const toggleSelection = (
    value: string,
    setter: React.Dispatch<React.SetStateAction<string[]>>
  ) => {
    setter((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value]
    );
  };

  const hasImpactSelection =
    selectedImpactFiles.length > 0 ||
    selectedImpactSymbols.length > 0 ||
    selectedImpactModules.length > 0;

  const handleAnalyzeChangeImpact = async () => {
    if (!hasImpactSelection || isAnalyzingImpact) return;

    const batchId = audit.repository?.batchId ?? null;
    const repositoryId = audit.repository?.id ?? null;
    const fileIds =
      uploadedFileIds && uploadedFileIds.length > 0
        ? uploadedFileIds
        : fileSummaries.map((f) => f.savedAs);

    impactAbortRef.current?.abort();
    const controller = new AbortController();
    impactAbortRef.current = controller;

    setIsAnalyzingImpact(true);
    setImpactError(null);

    try {
      const response = await fetch(buildApiUrl(API_ENDPOINTS.impact), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          batchId,
          repositoryId,
          fileIds,
          repositoryName: audit.repository?.name || undefined,
          changes: {
            files: selectedImpactFiles,
            symbols: selectedImpactSymbols,
            modules: selectedImpactModules,
          },
        }),
      });

      const data = await safeParseJson<{
        success: boolean;
        impact?: ChangeImpactReport;
        error?: string;
      }>(response);

      if (controller.signal.aborted) return;

      if (response.ok && data && data.success && data.impact) {
        setImpactResult(data.impact);
      } else {
        setImpactError(
          (data && data.error) ||
            `Failed to compute change impact (status ${response.status}).`
        );
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") return;
      setImpactError(
        err instanceof Error
          ? err.message
          : "Unable to reach change impact endpoint."
      );
    } finally {
      if (impactAbortRef.current === controller) {
        setIsAnalyzingImpact(false);
      }
    }
  };

  const securityState = formatAnalysisSectionState({
    kind: "security",
    completeness: analysisCompleteness,
    findingsCount: activeSecurityFindings.length,
  });
  const staticState = formatAnalysisSectionState({
    kind: "static",
    completeness: analysisCompleteness,
    findingsCount: bugAndQualityFindings.length,
  });
  const archState = formatAnalysisSectionState({
    kind: "architecture",
    completeness: analysisCompleteness,
    architectureStatus: archData?.status ?? null,
    architectureLimitation: archData?.limitation ?? null,
  });
  const metricScope = formatRepositoryMetricScope({
    metrics: repoMetrics,
    categoryCounts: audit.summary?.categoryCounts ?? null,
    symbolBreakdown: audit.summary?.symbolBreakdown ?? null,
    totalSymbols,
    applicationSymbols: audit.summary?.applicationSymbols ?? null,
    codeFilesCount: analysisCompleteness?.codeFilesCount ?? audit.summary?.categoryCounts?.code,
  });

  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [findingSearch, setFindingSearch] = useState<string>("");

  const normalizedSearch = findingSearch.trim().toLowerCase();
  const matchesFindingFilter = (sev: string, fields: Array<string | null | undefined>): boolean => {
    if (severityFilter !== "all" && (sev || "").toLowerCase() !== severityFilter) {
      return false;
    }
    if (!normalizedSearch) return true;
    return fields.some((val) => typeof val === "string" && val.toLowerCase().includes(normalizedSearch));
  };

  const filteredActiveSecurityFindings = activeSecurityFindings.filter((f) =>
    matchesFindingFilter(f.severity, [f.sinkCategory, f.relativePath, f.fileId, f.functionName, f.message, f.cwe, f.framework])
  );
  const filteredBugAndQualityFindings = bugAndQualityFindings.filter((f) =>
    matchesFindingFilter(f.severity, [f.ruleId, f.category, f.title, f.description, f.relativePath, f.fileId, f.functionName])
  );

  const canNavigateToFile = (fileId?: string | null): boolean =>
    Boolean(onNavigateToLocation && fileId && uploadedIdSet.has(fileId));

  const sectionNavItems = [
    { id: "report-overview", label: "Overview" },
    { id: "report-security", label: `Security (${activeSecurityFindings.length})` },
    { id: "report-quality", label: `Quality (${bugAndQualityFindings.length})` },
    { id: "report-deps", label: "Deps & Calls" },
    { id: "report-arch", label: "Architecture" },
    { id: "report-files", label: `Files (${fileSummaries.length})` },
    ...(ecosystem ? [{ id: "report-ecosystem", label: "Ecosystem" }] : []),
    ...((cfgStats || dfgStats || cfgFunctions.length > 0 || dfgFunctions.length > 0)
      ? [{ id: "report-graphs", label: "CFG & DFG" }]
      : []),
    { id: "report-impact", label: "Change Impact" },
  ];

  return (
    <div className="space-y-8 rounded-2xl border border-zinc-200 bg-white p-6 sm:p-8 shadow-xs dark:border-zinc-800 dark:bg-zinc-950/70">
      {/* Report Title Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200 pb-5 dark:border-zinc-800">
        <div>
          <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-100">
            Repository Intelligence Report
          </h3>
          <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
            Audit ID: <span className="font-mono">{audit.auditId}</span> · Completed in{" "}
            <span className="font-mono">{audit.repository?.durationMs ?? 0} ms</span>
            {audit.repository?.auditedAt
              ? ` · ${new Date(audit.repository.auditedAt).toLocaleString()}`
              : ""}
          </p>
        </div>
        <span
          className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-semibold ${getStatusBadgeClass(
            audit.status
          )}`}
        >
          Status:{" "}
          {analysisCompleteness
            ? formatCompletenessLabel(analysisCompleteness.status)
            : audit.status}
        </span>
      </div>

      {/* Quick Section Navigation & Findings Filter Bar */}
      <div className="space-y-3 rounded-xl border border-zinc-200 bg-zinc-50/80 p-3.5 dark:border-zinc-800 dark:bg-zinc-900/50">
        <nav aria-label="Audit report sections" className="flex flex-wrap items-center gap-1.5">
          {sectionNavItems.map((nav) => (
            <a
              key={nav.id}
              href={`#${nav.id}`}
              className="rounded-lg border border-zinc-200 bg-white px-2.5 py-1 text-[11px] font-medium text-zinc-700 hover:border-blue-400 hover:text-blue-600 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-300 dark:hover:border-blue-600 dark:hover:text-blue-400 transition-colors"
            >
              {nav.label}
            </a>
          ))}
        </nav>
        {(activeSecurityFindings.length > 0 || bugAndQualityFindings.length > 0) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-200 pt-2.5 dark:border-zinc-800">
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-zinc-500 dark:text-zinc-400 mr-1">Filter severity:</span>
              {["all", "critical", "high", "medium", "warning", "low", "info"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-md px-2 py-0.5 uppercase font-medium transition-colors ${
                    severityFilter === sev
                      ? "bg-blue-600 text-white"
                      : "bg-white text-zinc-600 border border-zinc-200 hover:bg-zinc-100 dark:bg-zinc-950 dark:text-zinc-300 dark:border-zinc-800 dark:hover:bg-zinc-800"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <input
                type="search"
                value={findingSearch}
                onChange={(e) => setFindingSearch(e.target.value)}
                placeholder="Search findings, rules, files..."
                aria-label="Search security and static findings"
                className="w-56 rounded-lg border border-zinc-300 bg-white px-2.5 py-1 text-xs text-zinc-800 placeholder:text-zinc-400 focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />
              {(severityFilter !== "all" || normalizedSearch.length > 0) && (
                <button
                  type="button"
                  onClick={() => {
                    setSeverityFilter("all");
                    setFindingSearch("");
                  }}
                  className="text-[11px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                >
                  Reset
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Analysis Completeness / Limitations Notice */}
      {analysisCompleteness &&
        (analysisCompleteness.status !== "completed" ||
          (analysisCompleteness.limitations && analysisCompleteness.limitations.length > 0)) && (
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 px-4 py-3 text-xs text-zinc-700 dark:border-zinc-800 dark:bg-zinc-900/60 dark:text-zinc-300 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                Analysis Coverage: {formatCompletenessLabel(analysisCompleteness.status)}
              </span>
              {analysisCompleteness.securitySummaryReason && (
                <span className="text-[11px] text-zinc-600 dark:text-zinc-400">
                  {analysisCompleteness.securitySummaryReason}
                </span>
              )}
            </div>
            {analysisCompleteness.limitations && analysisCompleteness.limitations.length > 0 && (
              <ul className="list-disc pl-5 space-y-0.5 text-[11px] text-zinc-600 dark:text-zinc-400">
                {analysisCompleteness.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            )}
          </div>
        )}

      {/* SECTION 1: EXECUTIVE OVERVIEW */}
      <section id="report-overview" className="scroll-mt-24 space-y-4">
        <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
          1. Executive Overview
        </h4>

        {/* Core Counts */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Total Files</div>
            <div className="mt-1 text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              {totalFiles}
            </div>
          </div>
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Succeeded</div>
            <div className="mt-1 text-xl font-bold font-mono text-emerald-600 dark:text-emerald-400">
              {succeededFiles}
            </div>
          </div>
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Failed</div>
            <div className="mt-1 text-xl font-bold font-mono text-rose-600 dark:text-rose-400">
              {failedFiles}
            </div>
          </div>
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Active Security</div>
            <div className="mt-1 text-xl font-bold font-mono text-rose-600 dark:text-rose-400">
              {activeSecurityFindings.length}
            </div>
          </div>
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Bugs &amp; Quality</div>
            <div className="mt-1 text-xl font-bold font-mono text-amber-600 dark:text-amber-400">
              {bugAndQualityFindings.length}
            </div>
          </div>
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900/60">
            <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
              {metricScope.symbolsLabel}
            </div>
            <div className="mt-1 text-xl font-bold font-mono text-blue-600 dark:text-blue-400">
              {totalSymbols.toLocaleString()}
            </div>
            <div className="mt-0.5 text-[10px] text-zinc-500 dark:text-zinc-400">
              {metricScope.symbolsScopeNote}
            </div>
          </div>
        </div>

        {/* Severity Distribution, Languages/Categories, Line Metrics */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {/* Deduplicated Finding Severity Distribution */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                Finding Severity Distribution
              </span>
              <span className="text-[10px] text-zinc-500">Deduplicated</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(severityCounts).map(([sev, count]) => (
                <div
                  key={sev}
                  className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs ${getSeverityBadgeClass(
                    sev
                  )}`}
                >
                  <span className="uppercase font-semibold">{sev}</span>
                  <span className="font-mono font-bold">{count}</span>
                </div>
              ))}
              {sanitizedSecurityFindings.length > 0 && (
                <div className="flex items-center gap-1.5 rounded-lg border border-emerald-300/60 bg-emerald-100 px-2.5 py-1 text-xs text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/50 dark:text-emerald-300">
                  <span className="uppercase font-semibold">Sanitized</span>
                  <span className="font-mono font-bold">{sanitizedSecurityFindings.length}</span>
                </div>
              )}
            </div>
          </div>

          {/* Language & File Category Distribution */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2.5">
            <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              Languages &amp; Categories
            </div>
            <div className="flex flex-wrap gap-1.5">
              {languageEntries.length === 0 ? (
                <span className="text-xs text-zinc-500">No language data.</span>
              ) : (
                languageEntries.map(([lang, count]) => (
                  <span
                    key={lang}
                    className="rounded-md border border-zinc-200 bg-white px-2 py-0.5 text-[11px] font-medium text-zinc-700 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200"
                  >
                    {lang}: <strong className="font-mono">{count}</strong>
                  </span>
                ))
              )}
            </div>
            {categoryEntries.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {categoryEntries.map(([cat, count]) => (
                  <span
                    key={cat}
                    className="rounded bg-zinc-200/80 px-2 py-0.5 text-[10px] uppercase tracking-wide text-zinc-600 dark:bg-zinc-800/80 dark:text-zinc-400"
                  >
                    {cat}: <strong className="font-mono">{count}</strong>
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Repository Line & Content Metrics */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              {metricScope.metricsHeading}
            </div>
            {repoMetrics ? (
              <div className="space-y-2">
                <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
                  <div className="flex justify-between text-zinc-500 dark:text-zinc-400">
                    <span>{metricScope.appSlocLabel}</span>
                    <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                      {metricScope.appCodeLines.toLocaleString()}
                    </strong>
                  </div>
                  <div className="flex justify-between text-zinc-500 dark:text-zinc-400">
                    <span>{metricScope.slocLabel}</span>
                    <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                      {repoMetrics.codeLines.toLocaleString()}
                    </strong>
                  </div>
                  <div className="flex justify-between text-zinc-500 dark:text-zinc-400">
                    <span>Total Lines (All Files)</span>
                    <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                      {repoMetrics.totalLines.toLocaleString()}
                    </strong>
                  </div>
                  <div className="flex justify-between text-zinc-500 dark:text-zinc-400">
                    <span>Comments / Blank</span>
                    <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                      {repoMetrics.commentLines.toLocaleString()} / {repoMetrics.blankLines.toLocaleString()}
                    </strong>
                  </div>
                </div>
                {metricScope.categories.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 border-t border-zinc-200 pt-1.5 dark:border-zinc-800">
                    {metricScope.categories.map((cat) => (
                      <span
                        key={cat.key}
                        className="rounded bg-zinc-200/70 px-1.5 py-0.5 text-[10px] text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                      >
                        {cat.label}: <strong className="font-mono">{cat.files}</strong> files ·{" "}
                        <strong className="font-mono">{cat.symbols}</strong> sym
                      </span>
                    ))}
                  </div>
                )}
                <p className="text-[10px] text-zinc-500 dark:text-zinc-400">
                  {metricScope.metricsScopeNote}
                </p>
              </div>
            ) : (
              <p className="text-xs text-zinc-500">Metrics unavailable.</p>
            )}
          </div>
        </div>
      </section>

      {/* SECTION 2: SECURITY & TAINT RISKS */}
      <section id="report-security" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
            2. Security &amp; Taint Risks ({activeSecurityFindings.length} Active /{" "}
            {sanitizedSecurityFindings.length} Sanitized)
          </h4>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                !securityState.assessed
                  ? "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                  : "bg-blue-100 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300"
              }`}
            >
              {securityState.badgeLabel}
            </span>
            {audit.summary?.taintAnalysis && (
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
                Functions: {audit.summary.taintAnalysis.totalFunctionsAnalyzed} · Sources:{" "}
                {audit.summary.taintAnalysis.totalSourcesIdentified} · Sinks:{" "}
                {audit.summary.taintAnalysis.totalSinksIdentified}
              </div>
            )}
          </div>
        </div>

        {/* Active Security Findings */}
        {activeSecurityFindings.length === 0 ? (
          <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400 space-y-1">
            <p className="font-medium text-zinc-800 dark:text-zinc-200">
              {securityState.headline}
            </p>
            {securityState.explanation && (
              <p className="text-[11px]">{securityState.explanation}</p>
            )}
          </div>
        ) : filteredActiveSecurityFindings.length === 0 ? (
          <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400">
            No active security findings match the current filter.
          </div>
        ) : (
            <ul className="space-y-2.5">
            {filteredActiveSecurityFindings.map((finding, idx) => {
              const line = finding.sink?.line ?? null;
              const remediation = finding.remediation || remediationByFindingId.get(finding.id);

              return (
                <li
                  key={finding.id || `sec-active-${idx}`}
                  className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 text-xs dark:border-zinc-800 dark:bg-zinc-900/60 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-2 py-0.5 font-semibold uppercase ${getSeverityBadgeClass(
                          finding.severity
                        )}`}
                      >
                        {finding.severity}
                      </span>
                      <span className="rounded bg-amber-100 px-2 py-0.5 font-medium text-amber-800 dark:bg-amber-950/60 dark:text-amber-300">
                        {finding.status} ({finding.confidence} confidence)
                      </span>
                      <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">
                        {finding.sinkCategory}
                      </span>
                      {finding.cwe && (
                        <span className="rounded border border-zinc-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                          {finding.cwe}
                        </span>
                      )}
                      {finding.scope === "interprocedural" && (
                        <span className="rounded border border-indigo-300 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-300">
                          interprocedural
                        </span>
                      )}
                      {finding.framework && (
                        <span className="rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] text-cyan-700 dark:border-cyan-800 dark:bg-cyan-950/50 dark:text-cyan-300">
                          {finding.framework}
                          {finding.ecosystemConfidence ? ` (${finding.ecosystemConfidence})` : ""}
                        </span>
                      )}
                      {finding.apiOrigin && (
                        <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                          origin: {finding.apiOrigin}
                        </span>
                      )}
                      {finding.packageRef?.name && (
                        <span className="rounded border border-emerald-300 bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300">
                          pkg: {finding.packageRef.name}
                          {finding.packageRef.lockedVersion || finding.packageRef.declaredVersion
                            ? `@${finding.packageRef.lockedVersion || finding.packageRef.declaredVersion}`
                            : ""}
                        </span>
                      )}
                    </div>
                    {canNavigateToFile(finding.fileId) && (
                      <button
                        type="button"
                        onClick={() => onNavigateToLocation?.(finding.fileId, line)}
                        className="rounded-md border border-blue-300 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-800/70 dark:bg-blue-950/60 dark:text-blue-300 dark:hover:bg-blue-900/60"
                      >
                        Open {finding.relativePath || finding.fileId}
                        {line ? `:${line}` : ""}
                      </button>
                    )}
                  </div>

                  <p className="text-zinc-800 dark:text-zinc-200">{finding.message}</p>

                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                    <span>
                      File: <strong className="font-mono">{finding.relativePath || finding.fileId}</strong>
                    </span>
                    <span>
                      Function: <strong className="font-mono">{finding.functionName}</strong>
                    </span>
                    {line !== null && (
                      <span>
                        Line: <strong className="font-mono">{line}</strong>
                      </span>
                    )}
                    <span className="font-mono text-[10px] text-zinc-400 break-all">ID: {finding.id}</span>
                  </div>

                  <div className="rounded-lg border border-zinc-200 bg-white/80 p-2.5 text-[11px] dark:border-zinc-800 dark:bg-zinc-950/50 space-y-1">
                    <div>
                      <span className="font-semibold text-zinc-700 dark:text-zinc-300">Source: </span>
                      <span className="font-mono text-rose-600 dark:text-rose-400">
                        {finding.source?.expression || "unknown source"}
                      </span>
                      {finding.source?.line != null && (
                        <span className="text-zinc-500"> (line {finding.source.line})</span>
                      )}
                      <span className="mx-2 text-zinc-400">→</span>
                      <span className="font-semibold text-zinc-700 dark:text-zinc-300">Sink: </span>
                      <span className="font-mono text-amber-600 dark:text-amber-400">
                        {finding.sink?.callee || "unknown sink"}
                      </span>
                      {finding.sink?.line != null && (
                        <span className="text-zinc-500"> (line {finding.sink.line})</span>
                      )}
                    </div>
                    {finding.propagationPath && finding.propagationPath.length > 0 && (
                      <details className="pt-1">
                        <summary className="cursor-pointer text-[11px] font-medium text-blue-600 dark:text-blue-400">
                          Propagation path ({finding.propagationPath.length} steps)
                        </summary>
                        <ol className="mt-1.5 list-decimal pl-5 space-y-0.5 text-[11px] text-zinc-600 dark:text-zinc-400">
                          {finding.propagationPath.map((step, sIdx) => (
                            <li key={sIdx} className="font-mono">
                              {step.relativePath ? `${step.relativePath}: ` : ""}
                              {formatStepDescription(step)}
                              {step.line != null ? ` @ L${step.line}` : ""}
                            </li>
                          ))}
                        </ol>
                      </details>
                    )}
                  </div>

                  {remediation && (
                    <div className="text-[11px] text-emerald-700 dark:text-emerald-300">
                      <strong>Remediation:</strong> {remediation}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        {/* Sanitized Flows Kept Separate */}
        {sanitizedSecurityFindings.length > 0 && (
          <ExpandableGroup
            title="Sanitized Data Flows (Validated / Neutralized)"
            count={sanitizedSecurityFindings.length}
            defaultOpen={activeSecurityFindings.length === 0}
            badgeTone="emerald"
          >
            <ul className="space-y-2">
              {sanitizedSecurityFindings.map((finding, idx) => {
                const line = finding.sink?.line ?? null;
                return (
                  <li
                    key={finding.id || `sec-san-${idx}`}
                    className="rounded-lg border border-emerald-200/80 bg-emerald-50/50 p-3 text-xs dark:border-emerald-900/60 dark:bg-emerald-950/20 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-emerald-300 bg-emerald-100 px-2 py-0.5 font-semibold uppercase text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                          sanitized
                        </span>
                        <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                          {finding.sinkCategory}
                        </span>
                        <span className="font-mono text-zinc-500 dark:text-zinc-400">
                          {finding.relativePath || finding.fileId}
                          {line ? `:${line}` : ""} · {finding.functionName}
                        </span>
                      </div>
                      {canNavigateToFile(finding.fileId) && (
                        <button
                          type="button"
                          onClick={() => onNavigateToLocation?.(finding.fileId, line)}
                          className="rounded border border-emerald-400/60 px-2 py-0.5 text-[11px] font-medium text-emerald-700 hover:bg-emerald-100 dark:text-emerald-300 dark:hover:bg-emerald-900/50"
                        >
                          Open L{line ?? 1}
                        </button>
                      )}
                    </div>
                    <p className="text-zinc-700 dark:text-zinc-300">{finding.message}</p>
                    <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                      Source: {finding.source?.expression || "source"} (L{finding.source?.line ?? "?"}) → Sink:{" "}
                      {finding.sink?.callee || "sink"} (L{finding.sink?.line ?? "?"}) · ID: {finding.id}
                    </div>
                  </li>
                );
              })}
            </ul>
          </ExpandableGroup>
        )}

        {/* Suppressed Findings (Inline / Baseline) */}
        {suppressedSecurityFindings.length > 0 && (
          <ExpandableGroup
            title="Suppressed Security Findings (Inline / Baseline)"
            count={suppressedSecurityFindings.length}
            badgeTone="neutral"
          >
            <ul className="space-y-2">
              {suppressedSecurityFindings.map((finding, idx) => (
                <li
                  key={finding.id || `sec-sup-${idx}`}
                  className="rounded-lg border border-zinc-200 bg-zinc-50/70 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-900/40 space-y-1"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-zinc-300 bg-zinc-100 px-2 py-0.5 font-semibold uppercase text-zinc-600 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                      suppressed
                    </span>
                    <span className="font-mono font-semibold text-zinc-800 dark:text-zinc-200">
                      {finding.sinkCategory}
                    </span>
                    <span className="font-mono text-zinc-500">
                      {finding.relativePath}:{finding.sink?.line ?? "?"} · {finding.functionName}
                    </span>
                  </div>
                  <p className="text-zinc-600 dark:text-zinc-400">
                    Reason: {finding.suppressionReason || "Suppressed"}
                  </p>
                </li>
              ))}
            </ul>
          </ExpandableGroup>
        )}

        {/* Detected Sources & Sinks Inventories */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <ExpandableGroup
            title="Detected Sources"
            count={detectedSources.length}
            badgeTone="rose"
          >
            {detectedSources.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                No sources detected.
              </p>
            ) : (
              <ul className="space-y-2 max-h-80 overflow-y-auto pr-1">
                {detectedSources.map((src, idx) => {
                  const line = src.line || src.location?.startLine || null;
                  return (
                    <li
                      key={src.id || `src-${idx}`}
                      className="rounded-lg border border-zinc-200 bg-zinc-50 p-2.5 text-xs dark:border-zinc-800 dark:bg-zinc-900/50 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-rose-700 dark:text-rose-300">
                            {src.expression || src.sourceType || "source"}
                          </span>
                          <span className="rounded border border-zinc-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                            {src.category}
                          </span>
                          {src.confidence && (
                            <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {src.confidence}
                            </span>
                          )}
                          {src.framework && (
                            <span className="rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] text-cyan-700 dark:border-cyan-800 dark:bg-cyan-950/50 dark:text-cyan-300">
                              {src.framework}
                            </span>
                          )}
                          {src.apiOrigin && (
                            <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {src.apiOrigin}
                            </span>
                          )}
                        </div>
                        {canNavigateToFile(src.fileId) && (
                          <button
                            type="button"
                            onClick={() => onNavigateToLocation?.(src.fileId, line)}
                            className="rounded border border-blue-300 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-800/70 dark:bg-blue-950/60 dark:text-blue-300 dark:hover:bg-blue-900/60"
                          >
                            Open {line ? `L${line}` : "File"}
                          </button>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-zinc-500 dark:text-zinc-400">
                        <span className="font-mono">
                          {src.relativePath || src.fileId}
                          {line ? `:${line}` : ""}
                          {src.column != null ? `:${src.column}` : ""}
                        </span>
                        {src.functionName && (
                          <span>
                            fn: <strong className="font-mono">{src.functionName}</strong>
                          </span>
                        )}
                        {src.ruleId && (
                          <span className="font-mono text-[10px] text-zinc-400">
                            rule: {src.ruleId}
                          </span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </ExpandableGroup>

          <ExpandableGroup
            title="Detected Sinks"
            count={detectedSinks.length}
            badgeTone="amber"
          >
            {detectedSinks.length === 0 ? (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                No sinks detected.
              </p>
            ) : (
              <ul className="space-y-2 max-h-80 overflow-y-auto pr-1">
                {detectedSinks.map((sk, idx) => {
                  const line = sk.line || sk.location?.startLine || null;
                  const sinkLabel = sk.expression || (sk.receiver ? `${sk.receiver}.${sk.callee}` : sk.callee);
                  return (
                    <li
                      key={sk.id || `sink-${idx}`}
                      className="rounded-lg border border-zinc-200 bg-zinc-50 p-2.5 text-xs dark:border-zinc-800 dark:bg-zinc-900/50 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-amber-700 dark:text-amber-300">
                            {sinkLabel}
                          </span>
                          <span className="rounded border border-zinc-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                            {sk.category}
                          </span>
                          {sk.cwe && (
                            <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {sk.cwe}
                            </span>
                          )}
                          {sk.confidence && (
                            <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {sk.confidence}
                            </span>
                          )}
                          {sk.framework && (
                            <span className="rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] text-cyan-700 dark:border-cyan-800 dark:bg-cyan-950/50 dark:text-cyan-300">
                              {sk.framework}
                            </span>
                          )}
                          {sk.apiOrigin && (
                            <span className="rounded border border-zinc-300 bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-700 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {sk.apiOrigin}
                              {sk.packageRef?.name ? `: ${sk.packageRef.name}` : ""}
                            </span>
                          )}
                        </div>
                        {canNavigateToFile(sk.fileId) && (
                          <button
                            type="button"
                            onClick={() => onNavigateToLocation?.(sk.fileId, line)}
                            className="rounded border border-blue-300 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-800/70 dark:bg-blue-950/60 dark:text-blue-300 dark:hover:bg-blue-900/60"
                          >
                            Open {line ? `L${line}` : "File"}
                          </button>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-zinc-500 dark:text-zinc-400">
                        <span className="font-mono">
                          {sk.relativePath || sk.fileId}
                          {line ? `:${line}` : ""}
                          {sk.column != null ? `:${sk.column}` : ""}
                        </span>
                        {sk.functionName && (
                          <span>
                            fn: <strong className="font-mono">{sk.functionName}</strong>
                          </span>
                        )}
                        {sk.ruleId && (
                          <span className="font-mono text-[10px] text-zinc-400">
                            rule: {sk.ruleId}
                          </span>
                        )}
                        {sk.matchEvidence && (
                          <span className="font-mono text-[10px] text-zinc-400">
                            via: {sk.matchEvidence}
                          </span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </ExpandableGroup>
        </div>
      </section>

      {/* SECTION 3: BUGS & CODE QUALITY */}
      <section id="report-quality" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
            3. Bugs &amp; Code Quality ({bugFindings.length} Bugs / {qualityFindings.length} Quality)
          </h4>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                !staticState.assessed
                  ? "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                  : "bg-blue-100 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300"
              }`}
            >
              {staticState.badgeLabel}
            </span>
            {audit.summary?.staticAnalysis && (
              <div className="text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
                Functions analyzed: {audit.summary.staticAnalysis.totalFunctionsAnalyzed}
              </div>
            )}
          </div>
        </div>

        {bugAndQualityFindings.length === 0 ? (
          <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400 space-y-1">
            <p className="font-medium text-zinc-800 dark:text-zinc-200">
              {staticState.headline}
            </p>
            {staticState.explanation && (
              <p className="text-[11px]">{staticState.explanation}</p>
            )}
          </div>
        ) : filteredBugAndQualityFindings.length === 0 ? (
          <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400">
            No bug or quality findings match the current filter.
          </div>
        ) : (
          <ul className="space-y-2.5">
            {filteredBugAndQualityFindings.map((finding, idx) => {
              const line = finding.location?.startLine ?? null;
              return (
                <li
                  key={`${finding.id}-${idx}`}
                  className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 text-xs dark:border-zinc-800 dark:bg-zinc-900/60 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-2 py-0.5 font-semibold uppercase ${getSeverityBadgeClass(
                          finding.severity
                        )}`}
                      >
                        {finding.severity}
                      </span>
                      <span className="rounded bg-zinc-200 px-2 py-0.5 font-medium uppercase text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                        {finding.category}
                      </span>
                      <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                        {finding.ruleId}
                      </span>
                      <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        ({finding.confidence})
                      </span>
                    </div>

                    {canNavigateToFile(finding.fileId) && (
                      <button
                        type="button"
                        onClick={() => onNavigateToLocation?.(finding.fileId, line)}
                        className="rounded-md border border-blue-300 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-100 dark:border-blue-800/70 dark:bg-blue-950/60 dark:text-blue-300 dark:hover:bg-blue-900/60"
                      >
                        Open {finding.relativePath || finding.fileId}
                        {line ? `:${line}` : ""}
                      </button>
                    )}
                  </div>

                  <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                    {finding.title}
                  </div>
                  <p className="text-zinc-700 dark:text-zinc-300">{finding.description}</p>

                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                    <span>
                      File: <strong className="font-mono">{finding.relativePath || finding.fileId}</strong>
                    </span>
                    {finding.functionName && (
                      <span>
                        Function: <strong className="font-mono">{finding.functionName}</strong>
                      </span>
                    )}
                    {line !== null && (
                      <span>
                        Location:{" "}
                        <strong className="font-mono">
                          L{line}
                          {finding.location?.startColumn != null ? `:${finding.location.startColumn}` : ""}
                        </strong>
                      </span>
                    )}
                    <span className="font-mono text-[10px] text-zinc-400 break-all">ID: {finding.id}</span>
                  </div>

                  {finding.evidence && (
                    <div className="rounded bg-white/80 px-2.5 py-1.5 font-mono text-[11px] text-zinc-600 break-all dark:bg-zinc-950/50 dark:text-zinc-400">
                      Evidence: {finding.evidence}
                    </div>
                  )}
                  {finding.remediation && (
                    <div className="text-[11px] text-emerald-700 dark:text-emerald-300">
                      <strong>Remediation:</strong> {finding.remediation}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* SECTION 4: DEPENDENCIES & CALL GRAPH */}
      <section id="report-deps" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
          4. Dependencies &amp; Call Graph
        </h4>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {/* Dependencies Stats Card */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              Module Dependencies
            </div>
            {depStats ? (
              <div className="grid grid-cols-2 gap-2 text-xs">
                <span className="text-zinc-500 dark:text-zinc-400">
                  Resolved: <strong className="font-mono text-emerald-500">{depStats.resolvedModulesCount}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  Unresolved:{" "}
                  <strong className="font-mono text-amber-500">{depStats.unresolvedModulesCount}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  External: <strong className="font-mono text-blue-400">{depStats.externalModulesCount}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  Cycles:{" "}
                  <strong
                    className={`font-mono ${
                      depStats.circularDependenciesCount > 0 ? "text-rose-500" : "text-zinc-300"
                    }`}
                  >
                    {depStats.circularDependenciesCount}
                  </strong>
                </span>
              </div>
            ) : (
              <p className="text-xs text-zinc-500">No dependency stats returned.</p>
            )}
          </div>

          {/* Call Graph Stats Card */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              Function Call Graph
            </div>
            {callStats ? (
              <div className="grid grid-cols-2 gap-2 text-xs">
                <span className="text-zinc-500 dark:text-zinc-400">
                  Resolved: <strong className="font-mono text-emerald-500">{callStats.resolvedCalls}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  Unresolved:{" "}
                  <strong className="font-mono text-amber-500">{callStats.unresolvedCalls}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  Ambiguous:{" "}
                  <strong className="font-mono text-amber-400">{callStats.ambiguousCalls}</strong>
                </span>
                <span className="text-zinc-500 dark:text-zinc-400">
                  External: <strong className="font-mono text-blue-400">{callStats.externalCalls}</strong>
                </span>
                <span className="col-span-2 text-zinc-500 dark:text-zinc-400">
                  Recursive Cycles:{" "}
                  <strong
                    className={`font-mono ${
                      callStats.recursiveCyclesCount > 0 ? "text-rose-500" : "text-zinc-300"
                    }`}
                  >
                    {callStats.recursiveCyclesCount}
                  </strong>
                </span>
              </div>
            ) : (
              <p className="text-xs text-zinc-500">No call graph stats returned.</p>
            )}
          </div>
        </div>

        {/* Dependency & Recursive Cycles */}
        {(depCycles.length > 0 || callCycles.length > 0) && (
          <div className="space-y-2">
            {depCycles.length > 0 && (
              <ExpandableGroup
                title="Circular Dependency Chains"
                count={depCycles.length}
                defaultOpen={true}
                badgeTone="rose"
              >
                <ul className="space-y-1.5 text-xs font-mono text-rose-700 dark:text-rose-300">
                  {depCycles.map((chain, idx) => (
                    <li key={idx}>{chain.join(" → ")}</li>
                  ))}
                </ul>
              </ExpandableGroup>
            )}
            {callCycles.length > 0 && (
              <ExpandableGroup
                title="Recursive Call Cycles"
                count={callCycles.length}
                defaultOpen={true}
                badgeTone="amber"
              >
                <ul className="space-y-1.5 text-xs font-mono text-amber-700 dark:text-amber-300">
                  {callCycles.map((chain, idx) => (
                    <li key={idx}>{chain.join(" → ")}</li>
                  ))}
                </ul>
              </ExpandableGroup>
            )}
          </div>
        )}

        {/* Expandable Edge Lists */}
        <div className="space-y-2">
          <ExpandableGroup title="Dependency Edges" count={depEdges.length}>
            {depEdges.length === 0 ? (
              <p className="text-xs text-zinc-500">No import or include edges detected.</p>
            ) : (
              <ul className="space-y-1.5 max-h-72 overflow-y-auto text-xs">
                {depEdges.map((edge, idx) => {
                  const statusLabel = edge.isExternal
                    ? "external"
                    : edge.resolved
                    ? "resolved"
                    : "unresolved";
                  return (
                    <li
                      key={`${edge.sourceFileId}-${edge.targetModule}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                    >
                      <div className="flex flex-wrap items-center gap-2 font-mono">
                        <span className="text-zinc-800 dark:text-zinc-200">
                          {edge.sourceRelativePath}
                          {edge.line ? `:${edge.line}` : ""}
                        </span>
                        <span className="text-zinc-400">→</span>
                        <span className="text-blue-600 dark:text-blue-400">
                          {edge.targetRelativePath || edge.targetModule}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {edge.apiOrigin && (
                          <span className="rounded border border-zinc-300 bg-zinc-50 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                            {edge.apiOrigin}
                            {edge.packageRef?.name ? `: ${edge.packageRef.name}` : ""}
                          </span>
                        )}
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold ${
                            statusLabel === "resolved"
                              ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                              : statusLabel === "external"
                              ? "bg-blue-100 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300"
                              : "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
                          }`}
                        >
                          {statusLabel}
                        </span>
                        {canNavigateToFile(edge.sourceFileId) && (
                          <button
                            type="button"
                            onClick={() => onNavigateToLocation?.(edge.sourceFileId, edge.line ?? null)}
                            className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                          >
                            View
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </ExpandableGroup>

          <ExpandableGroup title="Call Graph Edges" count={callEdges.length}>
            {callEdges.length === 0 ? (
              <p className="text-xs text-zinc-500">No function or method calls recorded.</p>
            ) : (
              <ul className="space-y-1.5 max-h-72 overflow-y-auto text-xs">
                {callEdges.map((edge, idx) => (
                  <li
                    key={`${edge.sourceFileId}-${edge.callerName}-${edge.calleeName}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <span className="text-zinc-800 dark:text-zinc-200">
                        {edge.callerName} ({edge.sourceRelativePath}
                        {edge.line ? `:${edge.line}` : ""})
                      </span>
                      <span className="text-zinc-400">→</span>
                      <span className="text-blue-600 dark:text-blue-400">
                        {edge.receiver ? `${edge.receiver}.` : ""}
                        {edge.calleeName}
                        {edge.targetRelativePath ? ` (${edge.targetRelativePath})` : ""}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      {edge.apiOrigin && (
                        <span className="rounded border border-zinc-300 bg-zinc-50 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                          {edge.apiOrigin}
                          {edge.packageRef?.name ? `: ${edge.packageRef.name}` : ""}
                        </span>
                      )}
                      <span className="rounded bg-zinc-200 px-1.5 py-0.5 text-[10px] uppercase font-semibold text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                        {edge.status}
                      </span>
                      {canNavigateToFile(edge.sourceFileId) && (
                        <button
                          type="button"
                          onClick={() => onNavigateToLocation?.(edge.sourceFileId, edge.line ?? null)}
                          className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                        >
                          View
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </ExpandableGroup>
        </div>
      </section>

      {/* SECTION 5: ARCHITECTURE INSIGHTS */}
      <section id="report-arch" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
            5. Architecture Insights
          </h4>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                !archState.assessed
                  ? "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                  : "bg-blue-100 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300"
              }`}
            >
              {archState.badgeLabel}
            </span>
            {archSummary && (
              <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                Modules: {archSummary.totalModules} · Module Edges: {archSummary.totalModuleDependencies} ·
                Entry Points: {archSummary.totalEntryPoints} · Hotspots: {archSummary.totalHotspots}
              </div>
            )}
          </div>
        </div>

        {!archState.assessed && (
          <div className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400 space-y-1">
            <p className="font-medium text-zinc-800 dark:text-zinc-200">
              {archState.headline}
            </p>
            {archState.explanation && (
              <p className="text-[11px]">{archState.explanation}</p>
            )}
          </div>
        )}

        {/* Hotspots */}
        {archHotspots.length === 0 ? (
          <p className="rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2 text-xs text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-400">
            No architectural hotspots detected (circular module chains, high coupling, or bottlenecks).
          </p>
        ) : (
          <ul className="space-y-2">
            {archHotspots.map((spot) => (
              <li
                key={spot.id}
                className="rounded-lg border border-amber-200 bg-amber-50/60 p-3 text-xs dark:border-amber-900/60 dark:bg-amber-950/20 space-y-1"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded px-2 py-0.5 font-semibold uppercase ${getSeverityBadgeClass(
                      spot.severity
                    )}`}
                  >
                    {spot.severity}
                  </span>
                  <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                    {spot.type}
                  </span>
                  <span className="font-mono text-zinc-500">
                    {spot.module || (spot.modules ? spot.modules.join(", ") : "")}
                  </span>
                </div>
                <p className="text-zinc-700 dark:text-zinc-300">{spot.description}</p>
                {spot.remediation && (
                  <p className="text-[11px] text-emerald-700 dark:text-emerald-300">
                    <strong>Remediation:</strong> {spot.remediation}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}

        <div className="space-y-2">
          <ExpandableGroup title="Modules &amp; Coupling Metrics" count={archModules.length}>
            {archModules.length === 0 ? (
              <p className="text-xs text-zinc-500">No logical modules discovered.</p>
            ) : (
              <div className="space-y-2">
                {archData?.metrics && (
                  <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
                    Avg Ca: {archData.metrics.averageAfferentCoupling ?? 0} · Avg Ce:{" "}
                    {archData.metrics.averageEfferentCoupling ?? 0} · Avg Instability:{" "}
                    {archData.metrics.averageInstability ?? 0}
                  </div>
                )}
                <ul className="space-y-2 text-xs">
                  {archModules.map((mod) => (
                    <li
                      key={mod.id}
                      className="rounded border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-bold text-zinc-900 dark:text-zinc-100">
                          {mod.name}
                        </span>
                        <div className="flex flex-wrap gap-2 text-[11px] font-mono text-zinc-500">
                          <span>
                            {mod.inferredLayer?.layer === "configuration_only"
                              ? "Role: Configuration / Docs only"
                              : `Layer: ${mod.inferredLayer?.layer || "general"}`}
                          </span>
                          <span>Files: {mod.metrics.fileCount}</span>
                          <span>Ca: {mod.metrics.afferentCoupling}</span>
                          <span>Ce: {mod.metrics.efferentCoupling}</span>
                          <span>I: {mod.metrics.instability}</span>
                        </div>
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Languages: {mod.languages.join(", ") || "none"} · Files:{" "}
                        <span className="font-mono">{mod.files.join(", ")}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </ExpandableGroup>

          <ExpandableGroup title="Inferred Architectural Layers" count={archLayers.length}>
            {archLayers.length === 0 ? (
              <p className="text-xs text-zinc-500">
                {!archState.assessed
                  ? "No application architectural layers inferred (manifests, configuration, or documentation only)."
                  : "No inferred architectural layers."}
              </p>
            ) : (
              <ul className="space-y-2 text-xs">
                {archLayers.map((layer) => (
                  <li
                    key={layer.name}
                    className="rounded border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold capitalize text-zinc-900 dark:text-zinc-100">
                        {layer.name}
                      </span>
                      <span className="text-[10px] uppercase text-zinc-400">
                        {layer.classificationType || "inferred"}
                      </span>
                    </div>
                    {layer.description && (
                      <p className="mt-1 text-[11px] text-zinc-500 dark:text-zinc-400">
                        {layer.description}
                      </p>
                    )}
                    <div className="mt-1 font-mono text-[11px] text-zinc-600 dark:text-zinc-300">
                      Modules: {layer.modules.join(", ")}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </ExpandableGroup>

          <ExpandableGroup title="Entry Points" count={archEntryPoints.length}>
            {archEntryPoints.length === 0 ? (
              <p className="text-xs text-zinc-500">No entry points identified.</p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {archEntryPoints.map((ep, idx) => (
                  <li
                    key={`${ep.fileId}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div>
                      <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                        {ep.relativePath}
                      </span>
                      <span className="ml-2 text-[11px] text-zinc-500">
                        ({ep.confidence} confidence · module: {ep.module})
                      </span>
                      {ep.evidence && ep.evidence.length > 0 && (
                        <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          {ep.evidence.join("; ")}
                        </div>
                      )}
                    </div>
                    {canNavigateToFile(ep.fileId) && (
                      <button
                        type="button"
                        onClick={() => onNavigateToLocation?.(ep.fileId, null)}
                        className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                      >
                        Open
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </ExpandableGroup>

          <ExpandableGroup title="Module Relationships" count={archModuleEdges.length}>
            {archModuleEdges.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No inter-module dependencies (all files may reside in the same logical module).
              </p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {archModuleEdges.map((edge, idx) => (
                  <li
                    key={`${edge.source}-${edge.target}-${idx}`}
                    className="rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                      {edge.source} → {edge.target}
                    </span>
                    <span className="ml-2 text-[11px] text-zinc-500">
                      ({edge.importCount} import{edge.importCount === 1 ? "" : "s"})
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </ExpandableGroup>
        </div>
      </section>

      {/* SECTION 6: FILE BREAKDOWN & DIAGNOSTICS */}
      <section id="report-files" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
          6. File Breakdown &amp; Diagnostics
        </h4>

        {/* Per-File Table */}
        {fileSummaries.length === 0 ? (
          <p className="text-xs text-zinc-500">No per-file breakdown entries returned.</p>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-zinc-200 dark:border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-100 text-[11px] uppercase text-zinc-600 dark:bg-zinc-900 dark:text-zinc-400">
                <tr>
                  <th className="px-3 py-2">File</th>
                  <th className="px-3 py-2">Language</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">SLOC / Lines</th>
                  <th className="px-3 py-2">Symbols</th>
                  <th className="px-3 py-2">Imports</th>
                  <th className="px-3 py-2">Taint</th>
                  <th className="px-3 py-2">Static</th>
                  <th className="px-3 py-2 text-right">View</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {fileSummaries.map((f) => (
                  <tr
                    key={f.savedAs}
                    className="bg-white hover:bg-zinc-50 dark:bg-zinc-950/60 dark:hover:bg-zinc-900/60"
                  >
                    <td className="px-3 py-2 font-mono text-zinc-900 dark:text-zinc-100">
                      {f.relativePath || f.originalName}
                    </td>
                    <td className="px-3 py-2 text-zinc-600 dark:text-zinc-300">{f.language}</td>
                    <td className="px-3 py-2">
                      <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] font-medium text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                        {f.processingStatus}
                        {f.partial ? " (partial)" : ""}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-zinc-600 dark:text-zinc-300">
                      {f.metrics?.codeLines ?? 0} / {f.metrics?.totalLines ?? 0}
                    </td>
                    <td className="px-3 py-2 font-mono">{f.symbolCount}</td>
                    <td className="px-3 py-2 font-mono">{f.importCount}</td>
                    <td className="px-3 py-2 font-mono">{f.taintFindingsCount}</td>
                    <td className="px-3 py-2 font-mono">{f.staticFindingsCount}</td>
                    <td className="px-3 py-2 text-right">
                      {canNavigateToFile(f.savedAs) && (
                        <button
                          type="button"
                          onClick={() => onNavigateToLocation?.(f.savedAs, null)}
                          className="text-[11px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                        >
                          Open
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* File Errors (when present) */}
        {fileErrors.length > 0 && (
          <div className="space-y-2">
            <h5 className="text-xs font-semibold text-rose-700 dark:text-rose-300">
              File Errors ({fileErrors.length})
            </h5>
            <ul className="space-y-1.5">
              {fileErrors.map((err, idx) => (
                <li
                  key={`${err.fileId}-${idx}`}
                  className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-300"
                >
                  <div className="flex flex-wrap items-center gap-2 font-semibold">
                    <span className="font-mono">
                      {err.relativePath || err.originalName || err.fileId}
                    </span>
                    <span>({err.code})</span>
                  </div>
                  <p className="mt-1">{err.message}</p>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Pipeline Diagnostics */}
        {diagnosticItems.length > 0 && (
          <ExpandableGroup
            title="Pipeline Diagnostics"
            count={audit.diagnostics?.totalDiagnostics ?? diagnosticItems.length}
            defaultOpen={diagnosticItems.some((d) => d.severity === "error")}
            badgeTone="amber"
          >
            <ul className="space-y-2">
              {diagnosticItems.map((diag, idx) => (
                <li
                  key={`${diag.code || "diag"}-${idx}`}
                  className="rounded-lg border border-zinc-200 bg-white p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      {diag.severity && (
                        <span
                          className={`rounded px-2 py-0.5 font-semibold uppercase ${getSeverityBadgeClass(
                            diag.severity
                          )}`}
                        >
                          {diag.severity}
                        </span>
                      )}
                      {diag.code && (
                        <span className="font-mono font-semibold text-zinc-800 break-all dark:text-zinc-200">
                          {diag.code}
                        </span>
                      )}
                      {(diag.relativePath || diag.fileId) && (
                        <span className="font-mono text-zinc-500 break-all dark:text-zinc-400">
                          {diag.relativePath || diag.fileId}
                          {diag.line ? `:${diag.line}` : ""}
                        </span>
                      )}
                    </div>
                    {canNavigateToFile(diag.fileId) && (
                      <button
                        type="button"
                        onClick={() =>
                          onNavigateToLocation?.(diag.fileId as string, diag.line ?? null)
                        }
                        className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                      >
                        View
                      </button>
                    )}
                  </div>
                  <p className="mt-1 text-zinc-700 dark:text-zinc-300">{diag.message}</p>
                </li>
              ))}
            </ul>
          </ExpandableGroup>
        )}
      </section>

      {/* SECTION 7: PROJECT TECHNOLOGIES, DEPENDENCIES & FRAMEWORKS (SINGLE AUTHORITATIVE HUMAN-READABLE SECTION) */}
      {ecosystem &&
        ((ecosystem.detectedEcosystems && ecosystem.detectedEcosystems.length > 0) ||
          (ecosystem.manifests && ecosystem.manifests.length > 0) ||
          (ecosystem.packages && ecosystem.packages.length > 0) ||
          (ecosystem.frameworks && ecosystem.frameworks.length > 0) ||
          (ecosystem.diagnostics && ecosystem.diagnostics.length > 0)) && (
          <section id="report-ecosystem" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
                  7. Project Technologies, Dependencies &amp; Frameworks
                </h4>
                <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
                  Plain-language summary of detected runtimes, dependency files, packages, frameworks, and configuration notes.
                </p>
              </div>
              <span className="rounded-full border border-zinc-200 bg-zinc-50 px-2.5 py-0.5 text-[11px] text-zinc-600 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">
                {ecosystem.vulnerabilityDatabaseAvailable
                  ? "Vulnerability Advisory Lookup: Enabled"
                  : "Offline Mode · Vulnerability CVE Database Not Configured"}
              </span>
            </div>

            {/* 7.1 Project Technologies */}
            <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2.5">
              <div className="flex items-center justify-between">
                <h5 className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  Project Technologies
                </h5>
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Development environments inferred from project files
                </span>
              </div>
              {(!ecosystem.detectedEcosystems || ecosystem.detectedEcosystems.length === 0) ? (
                <p className="text-xs text-zinc-500">No specific package ecosystems detected.</p>
              ) : (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {ecosystem.detectedEcosystems.map((ecoId) => {
                    const ecoManifests = (ecosystem.manifests || []).filter((m) => m.ecosystem === ecoId);
                    const ecoModules = (ecosystem.repositoryModules || []).filter((m) => m.ecosystem === ecoId);
                    return (
                      <div
                        key={ecoId}
                        className="rounded-lg border border-zinc-200 bg-white p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1"
                      >
                        <div className="font-semibold text-zinc-900 dark:text-zinc-100">
                          {formatEcosystemDisplayName(ecoId)}
                        </div>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          Detected from{" "}
                          {ecoManifests.length > 0
                            ? ecoManifests.map((m) => m.relativePath).join(", ")
                            : "repository files"}
                        </p>
                        {ecoModules.length > 0 && (
                          <div className="pt-1 text-[10px] font-mono text-zinc-500 dark:text-zinc-400">
                            {ecoModules
                              .map((mod) => mod.moduleName || mod.packageName || mod.sdk || mod.sourceFile)
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* 7.2 Dependency Files (Manifests vs Lockfiles) */}
            {ecosystem.manifests && ecosystem.manifests.length > 0 && (
              <ExpandableGroup
                title="Dependency Files"
                count={ecosystem.manifests.length}
                defaultOpen={true}
                badgeTone="neutral"
              >
                <p className="mb-3 text-[11px] text-zinc-500 dark:text-zinc-400">
                  Dependency declaration files (manifests) list what packages a project intends to install; resolved version files (lockfiles) pin the exact installed versions.
                </p>
                {(() => {
                  const manifestFiles = ecosystem.manifests!.filter((m) => !describeManifestFile(m).isLockfile);
                  const lockFiles = ecosystem.manifests!.filter((m) => describeManifestFile(m).isLockfile);
                  return (
                    <div className="space-y-3 text-xs">
                      {manifestFiles.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                            Dependency Declaration Files (Manifests) — {manifestFiles.length}
                          </div>
                          <ul className="space-y-1.5">
                            {manifestFiles.map((m, idx) => {
                              const desc = describeManifestFile(m);
                              return (
                                <li
                                  key={`mf-${m.relativePath}-${idx}`}
                                  className="rounded-lg border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                                      {m.relativePath}
                                    </span>
                                    <div className="flex items-center gap-2 text-[11px]">
                                      <span className="rounded bg-zinc-100 px-2 py-0.5 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                                        {formatEcosystemDisplayName(m.ecosystem)}
                                      </span>
                                      <span className="text-zinc-500">
                                        {desc.statusLabel} · {m.packageCount} package{m.packageCount === 1 ? "" : "s"}
                                      </span>
                                    </div>
                                  </div>
                                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                                    {desc.explanation}
                                  </p>
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}

                      {lockFiles.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-zinc-700 dark:text-zinc-300">
                            Resolved Version Files (Lockfiles) — {lockFiles.length}
                          </div>
                          <ul className="space-y-1.5">
                            {lockFiles.map((m, idx) => {
                              const desc = describeManifestFile(m);
                              return (
                                <li
                                  key={`lf-${m.relativePath}-${idx}`}
                                  className="rounded-lg border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                                      {m.relativePath}
                                    </span>
                                    <div className="flex items-center gap-2 text-[11px]">
                                      <span className="rounded bg-zinc-100 px-2 py-0.5 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                                        {formatEcosystemDisplayName(m.ecosystem)}
                                      </span>
                                      <span className="text-zinc-500">
                                        {desc.statusLabel} · {m.packageCount} resolved entry{m.packageCount === 1 ? "" : "s"}
                                      </span>
                                    </div>
                                  </div>
                                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                                    {desc.explanation}
                                  </p>
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </ExpandableGroup>
            )}

            {/* 7.3 Dependencies */}
            {ecosystem.packages && ecosystem.packages.length > 0 && (
              <ExpandableGroup
                title="Dependencies"
                count={ecosystem.packages.length}
                badgeTone="neutral"
              >
                <div className="overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800 max-h-80 overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-zinc-100 text-[10px] uppercase text-zinc-600 dark:bg-zinc-900 dark:text-zinc-400">
                      <tr>
                        <th className="px-3 py-2">Package</th>
                        <th className="px-3 py-2">Technology</th>
                        <th className="px-3 py-2">Requested</th>
                        <th className="px-3 py-2">Resolved</th>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Source Usage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                      {ecosystem.packages.map((pkg, idx) => {
                        const usage = formatPackageUsage(pkg.usedInFiles);
                        return (
                          <tr
                            key={`${pkg.ecosystem}-${pkg.name}-${pkg.sourceFile || "lock"}-${idx}`}
                            className="bg-white dark:bg-zinc-950/60"
                          >
                            <td className="px-3 py-2 font-mono font-medium text-zinc-900 dark:text-zinc-100">
                              {pkg.name}
                            </td>
                            <td className="px-3 py-2 text-[11px] text-zinc-600 dark:text-zinc-300">
                              {formatEcosystemDisplayName(pkg.ecosystem)}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-zinc-600 dark:text-zinc-300">
                              {pkg.declaredVersion || "—"}
                            </td>
                            <td className="px-3 py-2 font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
                              {pkg.lockedVersion || "Not locked"}
                            </td>
                            <td className="px-3 py-2 text-[11px] text-zinc-500">
                              {(pkg.dependencyDepth || "direct") === "direct" ? "Direct" : "Transitive"} ·{" "}
                              {pkg.scope === "dev" ? "Dev" : pkg.scope === "optional" ? "Optional" : pkg.scope === "test" ? "Test" : "Runtime"}
                            </td>
                            <td className="px-3 py-2 text-[11px]" title={usage.detailText}>
                              <span
                                className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                  usage.foundInSource
                                    ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300"
                                    : "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300"
                                }`}
                              >
                                {usage.statusLabel}
                              </span>
                              {usage.foundInSource && (
                                <div className="mt-0.5 font-mono text-[10px] text-zinc-500 truncate max-w-[200px]">
                                  {usage.detailText}
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <p className="mt-2 text-[11px] text-zinc-500 dark:text-zinc-400">
                  Note: &ldquo;Not found in analyzed source&rdquo; does not prove a package is unused — it may be loaded dynamically, executed by scripts/CLI tools, or imported in files outside this batch.
                </p>
              </ExpandableGroup>
            )}

            {/* 7.4 Frameworks Detected */}
            {ecosystem.frameworks && ecosystem.frameworks.length > 0 && (
              <ExpandableGroup
                title="Frameworks Detected"
                count={ecosystem.frameworks.length}
                defaultOpen={true}
                badgeTone="neutral"
              >
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {ecosystem.frameworks.map((fw) => {
                    const desc = describeFrameworkDetection(fw);
                    return (
                      <div
                        key={fw.id}
                        className="rounded-lg border border-zinc-200 bg-white p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {desc.displayName}
                          </span>
                          <span
                            className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                              desc.isConfirmedInSource
                                ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300"
                                : "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                            }`}
                          >
                            {desc.usageLabel}
                          </span>
                        </div>
                        <p className="text-[11px] text-zinc-600 dark:text-zinc-300">{desc.purpose}</p>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          {desc.evidenceSummary} Confidence: <strong>{desc.confidenceLabel}</strong>.
                        </p>
                        {fw.evidence && fw.evidence.length > 0 && (
                          <details className="pt-1 text-[10px] text-zinc-500">
                            <summary className="cursor-pointer hover:text-zinc-700 dark:hover:text-zinc-300">
                              Technical details (provenance &amp; evidence)
                            </summary>
                            <div className="mt-1 font-mono space-y-0.5">
                              <div>id: {fw.id} · provenance: {fw.provenance} · confidence: {fw.confidence}</div>
                              <div>evidence: {fw.evidence.join(", ")}</div>
                            </div>
                          </details>
                        )}
                      </div>
                    );
                  })}
                </div>
              </ExpandableGroup>
            )}

            {/* 7.5 Project Configuration Warnings */}
            {ecosystem.diagnostics && ecosystem.diagnostics.length > 0 && (
              <ExpandableGroup
                title="Project Configuration Warnings"
                count={ecosystem.diagnostics.length}
                defaultOpen={ecosystem.diagnostics.some(
                  (d) => translateEcosystemDiagnostic(d).needsAttention
                )}
                badgeTone="neutral"
              >
                <ul className="space-y-2">
                  {ecosystem.diagnostics.map((d, idx) => {
                    const tr = translateEcosystemDiagnostic(d);
                    return (
                      <li
                        key={`${tr.rawCode}-${idx}`}
                        className={`rounded-lg border p-3 text-xs space-y-1.5 ${
                          tr.needsAttention
                            ? "border-amber-200 bg-amber-50/50 dark:border-amber-900/50 dark:bg-amber-950/20"
                            : "border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-950/60"
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {tr.title}
                          </span>
                          <span
                            className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                              tr.needsAttention
                                ? "bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300"
                                : "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300"
                            }`}
                          >
                            {tr.attentionLabel}
                          </span>
                        </div>
                        <p className="text-zinc-700 dark:text-zinc-300">{tr.summary}</p>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          <strong>Why it matters:</strong> {tr.whyItMatters}
                        </p>
                        <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                          <strong>Suggested next step:</strong> {tr.suggestedNextStep}
                        </p>
                        <details className="pt-0.5 text-[10px] text-zinc-500">
                          <summary className="cursor-pointer hover:text-zinc-700 dark:hover:text-zinc-300">
                            Technical details ({tr.rawCode})
                          </summary>
                          <div className="mt-1 font-mono">
                            code: {tr.rawCode}
                            {tr.affectedFiles.length > 0 ? ` · files: ${tr.affectedFiles.join(", ")}` : ""}
                          </div>
                        </details>
                      </li>
                    );
                  })}
                </ul>
              </ExpandableGroup>
            )}
          </section>
        )}

      {/* SECTION 8: CONTROL FLOW & DATA FLOW ANALYSIS (CFG & DFG) */}
      {(cfgStats || dfgStats || cfgFunctions.length > 0 || dfgFunctions.length > 0) && (
        <section id="report-graphs" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
          <div>
            <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
              8. Control Flow &amp; Data Flow Analysis (CFG &amp; DFG)
            </h4>
            <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
              Function-level basic blocks, branch/loop topology, variable definitions/reads, and def-use edges.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* CFG Summary */}
            <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
              <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                Control Flow Graph (CFG)
              </div>
              {cfgStats ? (
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Functions Analyzed:{" "}
                    <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                      {cfgStats.totalFunctionsAnalyzed}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    CFGs Built:{" "}
                    <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                      {cfgStats.successfullyGeneratedCount}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Total Branches:{" "}
                    <strong className="font-mono text-blue-600 dark:text-blue-400">
                      {cfgStats.totalBranches}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Total Loops:{" "}
                    <strong className="font-mono text-purple-600 dark:text-purple-400">
                      {cfgStats.totalLoops}
                    </strong>
                  </span>
                  <span className="col-span-2 text-zinc-500 dark:text-zinc-400">
                    Empty Functions:{" "}
                    <strong className="font-mono text-zinc-800 dark:text-zinc-200">
                      {cfgStats.emptyFunctionsCount}
                    </strong>
                  </span>
                </div>
              ) : (
                <p className="text-xs text-zinc-500">No CFG metrics returned.</p>
              )}
            </div>

            {/* DFG Summary */}
            <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
              <div className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                Data Flow Graph (DFG)
              </div>
              {dfgStats ? (
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Functions Analyzed:{" "}
                    <strong className="font-mono text-zinc-900 dark:text-zinc-100">
                      {dfgStats.totalFunctionsAnalyzed}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Definitions:{" "}
                    <strong className="font-mono text-emerald-600 dark:text-emerald-400">
                      {dfgStats.totalDefinitions}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Reads:{" "}
                    <strong className="font-mono text-blue-600 dark:text-blue-400">
                      {dfgStats.totalReads}
                    </strong>
                  </span>
                  <span className="text-zinc-500 dark:text-zinc-400">
                    Def-Use Edges:{" "}
                    <strong className="font-mono text-indigo-600 dark:text-indigo-400">
                      {dfgStats.totalDefUseEdges}
                    </strong>
                  </span>
                  <span className="col-span-2 text-zinc-500 dark:text-zinc-400">
                    Data Flow Findings:{" "}
                    <strong
                      className={`font-mono ${
                        dfgStats.totalFindings > 0
                          ? "text-amber-600 dark:text-amber-400"
                          : "text-zinc-800 dark:text-zinc-200"
                      }`}
                    >
                      {dfgStats.totalFindings}
                    </strong>
                  </span>
                </div>
              ) : (
                <p className="text-xs text-zinc-500">No DFG metrics returned.</p>
              )}
            </div>
          </div>

          <div className="space-y-2">
            <ExpandableGroup
              title="Function Control Flow Graphs"
              count={cfgFunctions.length}
              badgeTone="neutral"
            >
              {cfgFunctions.length === 0 ? (
                <p className="text-xs text-zinc-500">No function CFGs generated.</p>
              ) : (
                <ul className="space-y-2 max-h-80 overflow-y-auto pr-1 text-xs">
                  {cfgFunctions.map((cfgFn, idx) => {
                    const firstLocLine =
                      cfgFn.nodes?.find((n) => n.location?.startLine)?.location?.startLine ?? null;
                    return (
                      <li
                        key={`${cfgFn.functionSymbolId}-${idx}`}
                        className="rounded-lg border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 font-mono">
                            <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                              {cfgFn.functionName}()
                            </span>
                            <span className="text-zinc-500 dark:text-zinc-400">
                              {cfgFn.relativePath}
                            </span>
                          </div>
                          {canNavigateToFile(cfgFn.fileId) && (
                            <button
                              type="button"
                              onClick={() => onNavigateToLocation?.(cfgFn.fileId, firstLocLine)}
                              className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                            >
                              Open
                            </button>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-3 font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                          <span>Blocks/Nodes: {cfgFn.metrics.totalNodes}</span>
                          <span>Edges: {cfgFn.metrics.totalEdges}</span>
                          <span>Branches: {cfgFn.metrics.branchCount}</span>
                          <span>Loops: {cfgFn.metrics.loopCount}</span>
                          <span>Unreachable: {cfgFn.metrics.unreachableBlocksCount}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
              {cfgDiagnostics.length > 0 && (
                <ul className="mt-2 space-y-1 text-[11px] text-amber-700 dark:text-amber-300">
                  {cfgDiagnostics.map((d, idx) => (
                    <li key={idx}>{d.message}</li>
                  ))}
                </ul>
              )}
            </ExpandableGroup>

            <ExpandableGroup
              title="Function Data Flow Graphs"
              count={dfgFunctions.length}
              badgeTone="neutral"
            >
              {dfgFunctions.length === 0 ? (
                <p className="text-xs text-zinc-500">No function DFGs generated.</p>
              ) : (
                <ul className="space-y-2 max-h-80 overflow-y-auto pr-1 text-xs">
                  {dfgFunctions.map((dfgFn, idx) => {
                    const dfgFindings = dfgFn.findings ?? [];
                    const firstLine =
                      dfgFindings[0]?.line ?? dfgFn.parameters?.[0]?.line ?? null;
                    return (
                      <li
                        key={`${dfgFn.functionSymbolId}-${idx}`}
                        className="rounded-lg border border-zinc-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-950/60 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 font-mono">
                            <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                              {dfgFn.functionName}()
                            </span>
                            <span className="text-zinc-500 dark:text-zinc-400">
                              {dfgFn.relativePath}
                            </span>
                            {dfgFn.languageSupportStatus && (
                              <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300">
                                {dfgFn.languageSupportStatus}
                              </span>
                            )}
                          </div>
                          {canNavigateToFile(dfgFn.fileId) && (
                            <button
                              type="button"
                              onClick={() => onNavigateToLocation?.(dfgFn.fileId, firstLine)}
                              className="text-[11px] text-blue-600 hover:underline dark:text-blue-400"
                            >
                              Open
                            </button>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-3 font-mono text-[11px] text-zinc-600 dark:text-zinc-400">
                          <span>Variables: {dfgFn.stats.totalVariables}</span>
                          <span>Params: {dfgFn.stats.parametersCount}</span>
                          <span>Defs: {dfgFn.stats.definitionsCount}</span>
                          <span>Reads: {dfgFn.stats.readsCount}</span>
                          <span>Def-Use: {dfgFn.stats.defUseEdgesCount}</span>
                        </div>
                        {dfgFindings.length > 0 && (
                          <ul className="mt-1 space-y-1 border-t border-zinc-200 pt-1.5 dark:border-zinc-800">
                            {dfgFindings.map((finding, fIdx) => (
                              <li
                                key={`${finding.code}-${finding.variable}-${finding.line}-${fIdx}`}
                                className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-amber-700 dark:text-amber-300"
                              >
                                <span>
                                  <strong className="font-mono">{finding.code}</strong> ({finding.variable}):{" "}
                                  {finding.message}
                                </span>
                                {canNavigateToFile(dfgFn.fileId) && (
                                  <button
                                    type="button"
                                    onClick={() => onNavigateToLocation?.(dfgFn.fileId, finding.line)}
                                    className="font-mono text-blue-600 hover:underline dark:text-blue-400"
                                  >
                                    L{finding.line}
                                  </button>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
              {dfgDiagnostics.length > 0 && (
                <ul className="mt-2 space-y-1 text-[11px] text-amber-700 dark:text-amber-300">
                  {dfgDiagnostics.map((d, idx) => (
                    <li key={idx}>{d.message}</li>
                  ))}
                </ul>
              )}
            </ExpandableGroup>
          </div>
        </section>
      )}

      {/* SECTION 9: CHANGE IMPACT ANALYSIS */}
      <section id="report-impact" className="scroll-mt-24 space-y-4 border-t border-zinc-200 pt-6 dark:border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h4 className="text-sm font-bold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">
              9. Change Impact Analysis
            </h4>
            <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
              Select changed files, symbols, or architectural modules to compute direct/transitive blast radius via POST /api/audit/impact.
            </p>
          </div>
          {impactResult && (
            <span
              className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${getSeverityBadgeClass(
                impactResult.summary.blastRadius
              )}`}
            >
              Blast Radius: {impactResult.summary.blastRadius} (
              {Math.round((impactResult.summary.affectedRatio || 0) * 100)}%)
            </span>
          )}
        </div>

        {/* Target Selection Controls */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {/* Files selector */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              <span>Changed Files ({selectedImpactFiles.length})</span>
            </div>
            {fileSummaries.length === 0 ? (
              <p className="text-[11px] text-zinc-500">No files available.</p>
            ) : (
              <ul className="max-h-36 overflow-y-auto space-y-1 text-xs">
                {fileSummaries.map((f) => {
                  const targetPath = f.relativePath || f.originalName;
                  const checked = selectedImpactFiles.includes(targetPath);
                  return (
                    <li key={f.savedAs}>
                      <label className="flex items-center gap-2 cursor-pointer text-zinc-700 dark:text-zinc-300">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelection(targetPath, setSelectedImpactFiles)}
                          className="rounded border-zinc-300 dark:border-zinc-700"
                        />
                        <span className="truncate font-mono text-[11px]" title={targetPath}>
                          {targetPath}
                        </span>
                      </label>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {/* Symbols selector */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              <span>Changed Symbols ({selectedImpactSymbols.length})</span>
            </div>
            {indexedSymbols.length === 0 ? (
              <p className="text-[11px] text-zinc-500">No indexed symbols available.</p>
            ) : (
              <ul className="max-h-36 overflow-y-auto space-y-1 text-xs">
                {indexedSymbols.map((sym) => {
                  const checked = selectedImpactSymbols.includes(sym.id);
                  return (
                    <li key={sym.id}>
                      <label className="flex items-center gap-2 cursor-pointer text-zinc-700 dark:text-zinc-300">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelection(sym.id, setSelectedImpactSymbols)}
                          className="rounded border-zinc-300 dark:border-zinc-700"
                        />
                        <span className="truncate font-mono text-[11px]" title={`${sym.name} (${sym.relativePath}:${sym.line})`}>
                          {sym.name} ({sym.relativePath}:{sym.line})
                        </span>
                      </label>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {/* Modules selector */}
          <div className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-900/50 space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-zinc-800 dark:text-zinc-200">
              <span>Changed Modules ({selectedImpactModules.length})</span>
            </div>
            {archModules.length === 0 ? (
              <p className="text-[11px] text-zinc-500">No modules available.</p>
            ) : (
              <ul className="max-h-36 overflow-y-auto space-y-1 text-xs">
                {archModules.map((mod) => {
                  const checked = selectedImpactModules.includes(mod.id);
                  return (
                    <li key={mod.id}>
                      <label className="flex items-center gap-2 cursor-pointer text-zinc-700 dark:text-zinc-300">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelection(mod.id, setSelectedImpactModules)}
                          className="rounded border-zinc-300 dark:border-zinc-700"
                        />
                        <span className="truncate font-mono text-[11px]" title={mod.id}>
                          {mod.id} ({mod.metrics.fileCount} files)
                        </span>
                      </label>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>

        {/* Actions */}
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={!hasImpactSelection || isAnalyzingImpact}
            onClick={handleAnalyzeChangeImpact}
            className="inline-flex items-center gap-2 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {isAnalyzingImpact ? "Analyzing Change Impact..." : "Analyze Change Impact"}
          </button>
          {(hasImpactSelection || impactResult) && (
            <button
              type="button"
              disabled={isAnalyzingImpact}
              onClick={() => {
                setSelectedImpactFiles([]);
                setSelectedImpactSymbols([]);
                setSelectedImpactModules([]);
                setImpactResult(null);
                setImpactError(null);
              }}
              className="rounded-xl border border-zinc-300 px-3 py-2 text-xs font-medium text-zinc-700 hover:bg-zinc-100 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800 disabled:opacity-50"
            >
              Reset Selection
            </button>
          )}
        </div>

        {impactError && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300">
            <strong>Change Impact Error:</strong> {impactError}
          </div>
        )}

        {impactResult && (
          <div className="space-y-3 rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/50">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
              <div className="rounded-lg border border-zinc-200 bg-white p-2.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="text-[11px] text-zinc-500">Affected Files</div>
                <div className="mt-0.5 text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {impactResult.summary.totalAffectedFiles}
                </div>
              </div>
              <div className="rounded-lg border border-zinc-200 bg-white p-2.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="text-[11px] text-zinc-500">Affected Symbols</div>
                <div className="mt-0.5 text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {impactResult.summary.totalAffectedSymbols}
                </div>
              </div>
              <div className="rounded-lg border border-zinc-200 bg-white p-2.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="text-[11px] text-zinc-500">Affected Modules</div>
                <div className="mt-0.5 text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {impactResult.summary.totalAffectedModules}
                </div>
              </div>
              <div className="rounded-lg border border-zinc-200 bg-white p-2.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="text-[11px] text-zinc-500">Circular Impact</div>
                <div className="mt-0.5 text-lg font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  {impactResult.summary.hasCircularDependency ? "Yes" : "No"}
                </div>
              </div>
            </div>

            {impactResult.diagnostics && impactResult.diagnostics.length > 0 && (
              <ul className="space-y-1 text-xs">
                {impactResult.diagnostics.map((d, idx) => (
                  <li
                    key={idx}
                    className="rounded border border-amber-200 bg-amber-50 px-3 py-1.5 text-amber-800 dark:border-amber-900/50 dark:bg-amber-950/30 dark:text-amber-300"
                  >
                    {d.code ? `[${d.code}] ` : ""}
                    {d.message}
                  </li>
                ))}
              </ul>
            )}

            <div className="space-y-2">
              <ExpandableGroup
                title="Impacted Files"
                count={impactResult.affectedFiles.length}
                defaultOpen={impactResult.affectedFiles.length > 0}
                badgeTone="amber"
              >
                {impactResult.affectedFiles.length === 0 ? (
                  <p className="text-xs text-zinc-500">No downstream impacted files detected.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {impactResult.affectedFiles.map((af, idx) => {
                      const line = af.evidence?.line ?? null;
                      return (
                        <li
                          key={`${af.relativePath}-${idx}`}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                        >
                          <div className="space-y-0.5">
                            <div className="flex flex-wrap items-center gap-2 font-mono">
                              <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                                {af.relativePath}
                              </span>
                              <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] uppercase text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                                {af.impactType} (depth {af.depth})
                              </span>
                              <span className="text-[10px] text-zinc-500">{af.confidence}</span>
                            </div>
                            <div className="font-mono text-[11px] text-zinc-500">
                              Path: {af.propagationPath.join(" → ")}
                            </div>
                          </div>
                          {canNavigateToFile(af.fileId) && (
                            <button
                              type="button"
                              onClick={() => onNavigateToLocation?.(af.fileId, line)}
                              className="text-[11px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                            >
                              Open{line ? ` L${line}` : ""}
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </ExpandableGroup>

              <ExpandableGroup
                title="Impacted Symbols"
                count={impactResult.affectedSymbols.length}
                badgeTone="neutral"
              >
                {impactResult.affectedSymbols.length === 0 ? (
                  <p className="text-xs text-zinc-500">No downstream impacted symbols detected.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {impactResult.affectedSymbols.map((sym, idx) => (
                      <li
                        key={`${sym.symbolId}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                      >
                        <div className="space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2 font-mono">
                            <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                              {sym.symbolName}()
                            </span>
                            <span className="text-zinc-500">{sym.relativePath}</span>
                            <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] uppercase text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                              {sym.impactType} (depth {sym.depth})
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-zinc-500">
                            Call path: {sym.propagationPath.join(" ← ")}
                          </div>
                        </div>
                        {canNavigateToFile(sym.fileId) && (
                          <button
                            type="button"
                            onClick={() => onNavigateToLocation?.(sym.fileId, null)}
                            className="text-[11px] font-medium text-blue-600 hover:underline dark:text-blue-400"
                          >
                            Open
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </ExpandableGroup>

              <ExpandableGroup
                title="Impacted Modules"
                count={impactResult.affectedModules.length}
                badgeTone="neutral"
              >
                {impactResult.affectedModules.length === 0 ? (
                  <p className="text-xs text-zinc-500">No downstream impacted modules detected.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs">
                    {impactResult.affectedModules.map((mod, idx) => (
                      <li
                        key={`${mod.moduleId}-${idx}`}
                        className="rounded border border-zinc-200 bg-white px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950/60"
                      >
                        <div className="flex flex-wrap items-center gap-2 font-mono">
                          <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {mod.moduleId}
                          </span>
                          <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] uppercase text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                            {mod.impactType} (depth {mod.depth})
                          </span>
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-zinc-500">
                          Path: {mod.propagationPath.join(" → ")}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </ExpandableGroup>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
