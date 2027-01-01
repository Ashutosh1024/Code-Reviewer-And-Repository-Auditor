/**
 * @file changeImpactService.js
 * Repository Intelligence Engine - Step 14: Change Impact Analysis
 * 
 * Provides change impact analysis across files, symbols, and modules:
 * 1. File-Level Impact: traces incoming dependencies from the resolved dependency graph to identify direct and transitive affected files.
 * 2. Symbol-Level Impact: traces callers and references from the call graph and symbol inventory to determine affected functions/methods.
 * 3. Module-Level Impact: traces dependent modules using the architectural module graph and identifies circular module impacts.
 * 4. Impact Propagation: BFS/DFS traversal with visited tracking to prevent infinite loops in cyclic graphs and eliminate duplicates.
 * 5. Impact Classification: categorizes impact as direct (depth=1) or transitive (depth>1) with propagation path evidence and confidence rating.
 * 6. Blast Radius & Diagnostics: computes blast radius score (low, medium, high, critical) and warns on high blast radius changes.
 */

const CHANGE_IMPACT_SCHEMA_VERSION = "1.0.0";

/**
 * Normalizes file path to forward slashes without leading slash.
 */
function normalizePath(p) {
  if (!p) return "";
  return p.replace(/\\/g, "/").replace(/^\/+/, "");
}

/**
 * Builds reverse dependency adjacency map from resolvedGraph.
 * targetRelativePath -> Array<{ sourceRelativePath, sourceFileId, importedSymbols, line, location }>
 */
function buildReverseFileDependencyMap(resolvedGraph) {
  const reverseMap = new Map();
  if (!resolvedGraph || !Array.isArray(resolvedGraph.edges)) return reverseMap;

  for (const edge of resolvedGraph.edges) {
    if (edge.resolved && !edge.isExternal && edge.targetRelativePath) {
      const target = normalizePath(edge.targetRelativePath);
      const source = normalizePath(edge.sourceRelativePath);
      if (!target || !source || target === source) continue;

      if (!reverseMap.has(target)) {
        reverseMap.set(target, []);
      }

      reverseMap.get(target).push({
        sourceRelativePath: source,
        sourceFileId: edge.sourceFileId,
        importedSymbols: edge.importedSymbols || [],
        resolvedSymbols: edge.resolvedSymbols || [],
        line: edge.line,
        location: edge.location,
        importType: edge.importType,
      });
    }
  }

  return reverseMap;
}

/**
 * Builds reverse call graph map from callGraph.
 * calleeSymbolId / calleeName -> Array<CallSite>
 */
function buildReverseCallMap(callGraph) {
  const reverseMap = new Map();
  const edges = (callGraph && (callGraph.edges || callGraph.calls)) || [];
  if (!Array.isArray(edges)) return reverseMap;

  for (const call of edges) {
    // Index by calleeSymbolId if resolved
    if (call.calleeSymbolId) {
      if (!reverseMap.has(call.calleeSymbolId)) {
        reverseMap.set(call.calleeSymbolId, []);
      }
      reverseMap.get(call.calleeSymbolId).push(call);
    }

    // Also index by calleeName for broader/unresolved references
    if (call.calleeName) {
      const nameKey = `name:${call.calleeName}`;
      if (!reverseMap.has(nameKey)) {
        reverseMap.set(nameKey, []);
      }
      reverseMap.get(nameKey).push(call);

      if (!reverseMap.has(call.calleeName)) {
        reverseMap.set(call.calleeName, []);
      }
      reverseMap.get(call.calleeName).push(call);
    }
  }

  return reverseMap;
}

/**
 * Builds reverse module dependency map from architecture.moduleGraph.
 * targetModule -> Array<{ sourceModule, importCount, evidence }>
 */
function buildReverseModuleMap(architecture) {
  const reverseMap = new Map();
  if (!architecture || !architecture.moduleGraph || !Array.isArray(architecture.moduleGraph.edges)) {
    return reverseMap;
  }

  for (const edge of architecture.moduleGraph.edges) {
    const target = edge.target;
    const source = edge.source;
    if (!target || !source || target === source) continue;

    if (!reverseMap.has(target)) {
      reverseMap.set(target, []);
    }

    reverseMap.get(target).push({
      sourceModule: source,
      importCount: edge.importCount || 1,
      evidence: edge.evidence || [],
    });
  }

  return reverseMap;
}

/**
 * Analyzes impact when one or more files change.
 * 
 * @param {object} params
 * @param {string[]} params.changedFiles - Array of changed file paths or IDs
 * @param {object} params.repositoryIndex - Pre-built RepositoryIndex
 * @param {number} [params.maxDepth=10] - Maximum traversal depth
 * @returns {object} File impact result
 */
function analyzeFileImpact({ changedFiles = [], repositoryIndex, maxDepth = 10 }) {
  const resolvedGraph = repositoryIndex?.dependencies?.resolvedGraph;
  const reverseMap = buildReverseFileDependencyMap(resolvedGraph);
  const architecture = repositoryIndex?.architecture;

  const affectedFiles = [];
  const affectedFileSet = new Set();
  const affectedModulesSet = new Set();
  const diagnostics = [];

  // Lookup helper for file module
  function getModuleForFile(relPath) {
    if (architecture && Array.isArray(architecture.modules)) {
      const found = architecture.modules.find(m => m.files && m.files.includes(relPath));
      if (found) return found.id;
    }
    const parts = relPath.split("/");
    return parts.length > 1 ? parts.slice(0, -1).join("/") : "root";
  }

  // BFS Queue: { currentPath, depth, propagationPath }
  const queue = [];
  const visited = new Set();

  for (const changed of changedFiles) {
    const normalized = normalizePath(changed);
    visited.add(normalized);
    queue.push({
      currentPath: normalized,
      depth: 0,
      propagationPath: [normalized],
    });
  }

  let hasCircular = false;

  while (queue.length > 0) {
    const { currentPath, depth, propagationPath } = queue.shift();
    if (depth >= maxDepth) continue;

    const incomingEdges = reverseMap.get(currentPath) || [];

    for (const edge of incomingEdges) {
      const dependentFile = edge.sourceRelativePath;

      if (visited.has(dependentFile)) {
        // Cycle detected along dependency chain
        hasCircular = true;
        continue;
      }

      visited.add(dependentFile);

      const nextDepth = depth + 1;
      const nextPropagationPath = [...propagationPath, dependentFile];
      const isDirect = nextDepth === 1;

      const mod = getModuleForFile(dependentFile);
      affectedModulesSet.add(mod);

      affectedFileSet.add(dependentFile);
      affectedFiles.push({
        fileId: edge.sourceFileId || dependentFile,
        relativePath: dependentFile,
        module: mod,
        impactType: isDirect ? "direct" : "transitive",
        depth: nextDepth,
        confidence: "confirmed",
        propagationPath: nextPropagationPath,
        evidence: {
          importedFrom: currentPath,
          importedSymbols: (edge.importedSymbols || []).map(s => s.name || s),
          line: edge.line,
          location: edge.location,
        },
      });

      queue.push({
        currentPath: dependentFile,
        depth: nextDepth,
        propagationPath: nextPropagationPath,
      });
    }
  }

  return {
    totalAffectedFiles: affectedFiles.length,
    totalDirectFiles: affectedFiles.filter(f => f.impactType === "direct").length,
    totalTransitiveFiles: affectedFiles.filter(f => f.impactType === "transitive").length,
    affectedFiles,
    affectedModules: Array.from(affectedModulesSet),
    hasCircularDependency: hasCircular,
    diagnostics,
  };
}

/**
 * Analyzes impact when one or more functions, methods, or symbols change.
 * 
 * @param {object} params
 * @param {string[]} params.changedSymbols - Array of symbol IDs or names
 * @param {object} params.repositoryIndex - Pre-built RepositoryIndex
 * @param {number} [params.maxDepth=10]
 * @returns {object} Symbol impact result
 */
function analyzeSymbolImpact({ changedSymbols = [], repositoryIndex, maxDepth = 10 }) {
  const callGraph = repositoryIndex?.callGraph;
  const reverseCallMap = buildReverseCallMap(callGraph);
  const symbolInventory = repositoryIndex?.symbols?.items || [];

  const affectedSymbols = [];
  const affectedSymbolSet = new Set();
  const affectedFilesSet = new Set();
  const diagnostics = [];

  // Helper to resolve symbol details from inventory
  function lookupSymbol(idOrName) {
    return symbolInventory.find(s => s.id === idOrName || s.name === idOrName);
  }

  const queue = [];
  const visited = new Set();

  for (const sym of changedSymbols) {
    const symObj = lookupSymbol(sym);
    const symName = symObj ? symObj.name : sym;
    const seedId = symObj ? symObj.id : sym;
    visited.add(seedId);
    queue.push({
      currentSymbolId: seedId,
      currentSymbolName: symName,
      depth: 0,
      propagationPath: [symName],
    });
  }

  while (queue.length > 0) {
    const { currentSymbolId, currentSymbolName, depth, propagationPath } = queue.shift();
    if (depth >= maxDepth) continue;

    // Incoming calls: exact calleeSymbolId matches PLUS only unresolved/ambiguous name matches
    const callsById = currentSymbolId ? (reverseCallMap.get(currentSymbolId) || []) : [];
    const callsByName = currentSymbolName ? (reverseCallMap.get(`name:${currentSymbolName}`) || reverseCallMap.get(currentSymbolName) || []) : [];
    const allIncomingCalls = [...callsById];

    for (const c of callsByName) {
      if (c.calleeSymbolId && currentSymbolId && c.calleeSymbolId !== currentSymbolId) continue;
      if (!allIncomingCalls.includes(c)) {
        allIncomingCalls.push(c);
      }
    }

    for (const call of allIncomingCalls) {
      const callerName = call.callerName || call.callerFunction || "anonymous";
      const callerFile = call.sourceRelativePath || call.callerRelativePath || call.sourceFileId || call.callerFileId || "";
      const callerId = call.callerSymbolId || (callerFile ? `${callerFile}#${callerName}` : callerName);

      if (visited.has(callerId)) continue;
      visited.add(callerId);

      const nextDepth = depth + 1;
      const isDirect = nextDepth === 1;
      const nextPropagationPath = [...propagationPath, callerName];

      if (callerFile) affectedFilesSet.add(callerFile);

      const callerSymObj = lookupSymbol(callerId) || lookupSymbol(callerName);

      const isResolved = call.status === "resolved" || call.resolutionStatus === "resolved";

      affectedSymbolSet.add(callerId);
      affectedSymbols.push({
        symbolId: callerId,
        symbolName: callerName,
        kind: callerSymObj ? callerSymObj.kind : "function",
        fileId: call.sourceFileId || call.callerFileId || callerFile,
        relativePath: callerFile,
        impactType: isDirect ? "direct" : "transitive",
        depth: nextDepth,
        confidence: isResolved ? "confirmed" : "potential",
        propagationPath: nextPropagationPath,
        evidence: {
          calledFunction: currentSymbolName,
          callSiteLocation: call.location || call.callSiteLocation,
          resolutionStatus: call.status || call.resolutionStatus || "unresolved",
        },
      });

      queue.push({
        currentSymbolId: callerId,
        currentSymbolName: callerName,
        depth: nextDepth,
        propagationPath: nextPropagationPath,
      });
    }
  }

  return {
    totalAffectedSymbols: affectedSymbols.length,
    totalDirectSymbols: affectedSymbols.filter(s => s.impactType === "direct").length,
    totalTransitiveSymbols: affectedSymbols.filter(s => s.impactType === "transitive").length,
    affectedSymbols,
    affectedFiles: Array.from(affectedFilesSet),
    diagnostics,
  };
}

/**
 * Analyzes impact when an entire architectural module changes.
 * 
 * @param {object} params
 * @param {string[]} params.changedModules - Array of module IDs
 * @param {object} params.repositoryIndex - Pre-built RepositoryIndex
 * @param {number} [params.maxDepth=10]
 * @returns {object} Module impact result
 */
function analyzeModuleImpact({ changedModules = [], repositoryIndex, maxDepth = 10 }) {
  const architecture = repositoryIndex?.architecture;
  const reverseModuleMap = buildReverseModuleMap(architecture);

  const affectedModules = [];
  const diagnostics = [];

  const queue = [];
  const visited = new Set();
  let hasCircular = false;

  for (const mod of changedModules) {
    visited.add(mod);
    queue.push({
      currentModule: mod,
      depth: 0,
      propagationPath: [mod],
    });
  }

  while (queue.length > 0) {
    const { currentModule, depth, propagationPath } = queue.shift();
    if (depth >= maxDepth) continue;

    const incomingModuleEdges = reverseModuleMap.get(currentModule) || [];

    for (const edge of incomingModuleEdges) {
      const dependentModule = edge.sourceModule;

      if (visited.has(dependentModule)) {
        hasCircular = true;
        continue;
      }
      visited.add(dependentModule);

      const nextDepth = depth + 1;
      const isDirect = nextDepth === 1;
      const nextPropagationPath = [...propagationPath, dependentModule];

      affectedModules.push({
        moduleId: dependentModule,
        impactType: isDirect ? "direct" : "transitive",
        depth: nextDepth,
        propagationPath: nextPropagationPath,
        evidence: {
          dependedOnModule: currentModule,
          importCount: edge.importCount,
          samples: (edge.evidence || []).slice(0, 3),
        },
      });

      queue.push({
        currentModule: dependentModule,
        depth: nextDepth,
        propagationPath: nextPropagationPath,
      });
    }
  }

  return {
    totalAffectedModules: affectedModules.length,
    totalDirectModules: affectedModules.filter(m => m.impactType === "direct").length,
    totalTransitiveModules: affectedModules.filter(m => m.impactType === "transitive").length,
    affectedModules,
    hasCircularDependency: hasCircular,
    diagnostics,
  };
}

/**
 * Computes blast radius score and category based on affected counts vs repository totals.
 */
function computeBlastRadius({ totalAffectedFiles, totalRepoFiles, totalAffectedModules, hasCircular }) {
  const ratio = totalRepoFiles > 0 ? (totalAffectedFiles / totalRepoFiles) : 0;

  let blastRadius = "low";
  let isHighBlastRadius = false;

  if (ratio >= 0.5 || (totalRepoFiles <= 16 && totalAffectedFiles >= 8) || totalAffectedModules >= 4) {
    blastRadius = "critical";
    isHighBlastRadius = true;
  } else if (
    ratio >= 0.25 ||
    (totalRepoFiles <= 16 && totalAffectedFiles >= 4) ||
    totalAffectedModules >= 2 ||
    (hasCircular && ratio >= 0.15)
  ) {
    blastRadius = "high";
    isHighBlastRadius = true;
  } else if (ratio >= 0.1 || (totalRepoFiles <= 12 && totalAffectedFiles >= 2) || hasCircular) {
    blastRadius = "medium";
    isHighBlastRadius = false;
  }

  return {
    blastRadius,
    isHighBlastRadius,
    ratio: parseFloat(ratio.toFixed(2)),
  };
}

/**
 * Comprehensive change impact analysis entry point.
 * Accepts any combination of changed files, symbols, and modules.
 * 
 * @param {object} params
 * @param {object} params.changes
 * @param {string[]} [params.changes.files]
 * @param {string[]} [params.changes.symbols]
 * @param {string[]} [params.changes.modules]
 * @param {object} params.repositoryIndex
 * @param {number} [params.maxDepth=10]
 * @returns {object} Comprehensive Change Impact Report
 */
function analyzeChangeImpact({
  changes = {},
  repositoryIndex,
  maxDepth = 10,
}) {
  const changedFiles = changes.files || [];
  const changedSymbols = changes.symbols || [];
  const changedModules = changes.modules || [];

  const fileImpact = analyzeFileImpact({
    changedFiles,
    repositoryIndex,
    maxDepth,
  });

  const symbolImpact = analyzeSymbolImpact({
    changedSymbols,
    repositoryIndex,
    maxDepth,
  });

  const moduleImpact = analyzeModuleImpact({
    changedModules,
    repositoryIndex,
    maxDepth,
  });

  // Combine affected files (from file impact + caller files from symbol impact)
  const combinedAffectedFilesMap = new Map();
  for (const f of fileImpact.affectedFiles) {
    combinedAffectedFilesMap.set(f.relativePath, f);
  }
  for (const s of symbolImpact.affectedSymbols) {
    if (s.relativePath && !combinedAffectedFilesMap.has(s.relativePath)) {
      combinedAffectedFilesMap.set(s.relativePath, {
        fileId: s.fileId,
        relativePath: s.relativePath,
        impactType: s.impactType,
        depth: s.depth,
        confidence: s.confidence,
        propagationPath: [changes.symbols?.[0] || "symbol", s.symbolName, s.relativePath],
        evidence: { triggeredBySymbol: s.symbolName },
      });
    }
  }

  // Combine affected modules
  const combinedAffectedModulesMap = new Map();
  for (const m of moduleImpact.affectedModules) {
    combinedAffectedModulesMap.set(m.moduleId, m);
  }
  for (const modId of fileImpact.affectedModules) {
    if (!combinedAffectedModulesMap.has(modId)) {
      combinedAffectedModulesMap.set(modId, {
        moduleId: modId,
        impactType: "direct",
        depth: 1,
        propagationPath: [changes.files?.[0] || "file", modId],
      });
    }
  }

  const codeCount = repositoryIndex?.inventory?.codeFiles;
  const totalRepoFiles = (typeof codeCount === "number" && codeCount > 0)
    ? codeCount
    : (repositoryIndex?.inventory?.totalFiles || 1);
  const blastStats = computeBlastRadius({
    totalAffectedFiles: combinedAffectedFilesMap.size,
    totalRepoFiles,
    totalAffectedModules: combinedAffectedModulesMap.size,
    hasCircular: fileImpact.hasCircularDependency || moduleImpact.hasCircularDependency,
  });

  const diagnostics = [
    ...fileImpact.diagnostics,
    ...symbolImpact.diagnostics,
    ...moduleImpact.diagnostics,
  ];

  if (blastStats.isHighBlastRadius) {
    diagnostics.push({
      severity: "warning",
      code: "HIGH_BLAST_RADIUS_CHANGE",
      message: `Change has ${blastStats.blastRadius.toUpperCase()} blast radius affecting ${combinedAffectedFilesMap.size} files and ${combinedAffectedModulesMap.size} modules.`,
    });
  }

  return {
    schemaVersion: CHANGE_IMPACT_SCHEMA_VERSION,
    changeTarget: {
      files: changedFiles,
      symbols: changedSymbols,
      modules: changedModules,
    },
    summary: {
      totalAffectedFiles: combinedAffectedFilesMap.size,
      totalAffectedSymbols: symbolImpact.totalAffectedSymbols,
      totalAffectedModules: combinedAffectedModulesMap.size,
      blastRadius: blastStats.blastRadius,
      isHighBlastRadius: blastStats.isHighBlastRadius,
      affectedRatio: blastStats.ratio,
      hasCircularDependency: fileImpact.hasCircularDependency || moduleImpact.hasCircularDependency,
    },
    affectedFiles: Array.from(combinedAffectedFilesMap.values()),
    affectedSymbols: symbolImpact.affectedSymbols,
    affectedModules: Array.from(combinedAffectedModulesMap.values()),
    diagnostics,
  };
}

module.exports = {
  CHANGE_IMPACT_SCHEMA_VERSION,
  buildReverseFileDependencyMap,
  buildReverseCallMap,
  buildReverseModuleMap,
  analyzeFileImpact,
  analyzeSymbolImpact,
  analyzeModuleImpact,
  computeBlastRadius,
  analyzeChangeImpact,
};
