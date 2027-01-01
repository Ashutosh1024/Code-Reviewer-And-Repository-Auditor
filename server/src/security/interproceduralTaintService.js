/**
 * @file interproceduralTaintService.js
 * Milestone 3 — Bounded Cross-Function & Cross-File Inter-Procedural Taint Solver.
 *
 * Operates exclusively on serializable JSON `taintSummary` objects produced while
 * Tree-sitter CST handles were alive, combined with the resolved `callGraph` and
 * optional `ecosystemProfile`. Never retains WASM syntax nodes or handles.
 */

const MAX_CALL_DEPTH = 8;
const MAX_WORKLIST_ITERATIONS = 500;
const MAX_PATH_STEPS = 24;

function normalizeSanitizedSet(val) {
  if (val instanceof Set) return new Set(val);
  return new Set(Array.isArray(val) ? val : []);
}

function intersectSanitizedSets(a, b) {
  const res = new Set();
  for (const x of a) {
    if (b.has(x)) res.add(x);
  }
  return res;
}

function unionSanitizedSets(a, b) {
  const res = new Set(a);
  for (const x of b) res.add(x);
  return res;
}

function taintStateSignature(st) {
  if (!st || !st.source) return "clean";
  return `${st.source.expression || ""}|${Array.from(st.sanitizedFor || []).sort().join(",")}|${Boolean(st.isUnresolvedSanitization)}|${st.depth || 0}`;
}

function mergeTwoStates(a, b) {
  if (!a || !a.source) return b;
  if (!b || !b.source) return a;
  const commonSan = intersectSanitizedSets(normalizeSanitizedSet(a.sanitizedFor), normalizeSanitizedSet(b.sanitizedFor));
  const aRaw = !a.isUnresolvedSanitization && normalizeSanitizedSet(a.sanitizedFor).size === 0;
  const bRaw = !b.isUnresolvedSanitization && normalizeSanitizedSet(b.sanitizedFor).size === 0;
  const hasRaw = aRaw || bRaw;
  const hasUnresolved = !hasRaw && (Boolean(a.isUnresolvedSanitization) || Boolean(b.isUnresolvedSanitization));
  const primary = bRaw && !aRaw ? b : a;
  return {
    source: primary.source,
    sanitizedFor: commonSan,
    isUnresolvedSanitization: hasUnresolved,
    steps: (primary.steps || []).slice(0, MAX_PATH_STEPS),
    depth: Math.min(a.depth || 0, b.depth || 0),
    callerSymbolId: primary.callerSymbolId || a.callerSymbolId || b.callerSymbolId || null,
    callerFunction: primary.callerFunction || a.callerFunction || b.callerFunction || null,
    callerRelativePath: primary.callerRelativePath || a.callerRelativePath || b.callerRelativePath || null,
  };
}

/**
 * Evaluates what a callee returns for a specific call site's argument states.
 */
function evaluateCalleeReturnForCall(calleeSummary, argStates, edgeInfo, resolvedReturnState, callSiteReturnStates = null) {
  if (!calleeSummary || !calleeSummary.returnSummary) return null;
  const rs = calleeSummary.returnSummary;
  const candidates = [];

  if (rs.returnsDirectSource) {
    candidates.push({
      source: rs.returnsDirectSource,
      sanitizedFor: new Set(),
      isUnresolvedSanitization: false,
      steps: [
        {
          type: "source_introduced",
          expression: rs.returnsDirectSource.expression,
          relativePath: calleeSummary.relativePath,
          line: rs.returnsDirectSource.line,
          functionName: calleeSummary.functionName,
        },
        {
          type: "interprocedural_return",
          fromFunction: calleeSummary.functionName,
          toFunction: edgeInfo ? edgeInfo.callerName : null,
          relativePath: calleeSummary.relativePath,
        },
      ],
      depth: 1,
    });
  }

  // Multi-hop return derived from another callee (resolved by fixed-point worklist)
  if (resolvedReturnState && resolvedReturnState.source) {
    candidates.push({
      ...resolvedReturnState,
      steps: [
        ...(resolvedReturnState.steps || []),
        {
          type: "interprocedural_return",
          fromFunction: calleeSummary.functionName,
          relativePath: calleeSummary.relativePath,
        },
      ].slice(-MAX_PATH_STEPS),
      depth: (resolvedReturnState.depth || 0) + 1,
    });
  }

  for (const pd of rs.paramDeps || []) {
    if (
      resolvedReturnState &&
      resolvedReturnState.source &&
      !pd.hasDirectParamFlow &&
      Array.isArray(pd.viaCallSiteKeys) &&
      pd.viaCallSiteKeys.length > 0 &&
      callSiteReturnStates &&
      pd.viaCallSiteKeys.every((k) => callSiteReturnStates.has(k))
    ) {
      continue;
    }
    const argSt = argStates[pd.paramIndex];
    if (!argSt || !argSt.source) continue;
    const combinedSan = unionSanitizedSets(normalizeSanitizedSet(argSt.sanitizedFor), normalizeSanitizedSet(pd.sanitizedFor));
    const unresolved =
      Boolean(pd.isUnresolvedSanitization) ||
      (combinedSan.size === 0 && Boolean(argSt.isUnresolvedSanitization));
    candidates.push({
      source: argSt.source,
      sanitizedFor: combinedSan,
      isUnresolvedSanitization: unresolved,
      steps: [
        ...(argSt.steps || []),
        ...(pd.steps || []),
        {
          type: "interprocedural_return",
          fromFunction: calleeSummary.functionName,
          relativePath: calleeSummary.relativePath,
        },
      ].slice(-MAX_PATH_STEPS),
      depth: (argSt.depth || 0) + 1,
    });
  }

  if (candidates.length === 0) return null;
  let merged = candidates[0];
  for (let i = 1; i < candidates.length; i++) {
    merged = mergeTwoStates(merged, candidates[i]);
  }
  return merged;
}

/**
 * Solves cross-function and cross-file taint propagation using a bounded fixed-point worklist.
 *
 * @param {object} params
 * @param {Array} params.files - Repository fileEntries (containing `envelope.taintAnalysis`)
 * @param {object} params.callGraph - Output of `buildRepositoryCallGraph`
 * @param {number} [params.maxDepth=8]
 * @param {object} [params.ecosystem=null] - Ecosystem metadata from E1/E2
 */
function solveInterproceduralTaint({
  files = [],
  callGraph = null,
  maxDepth = MAX_CALL_DEPTH,
  ecosystem = null,
} = {}) {
  const summariesById = new Map(); // functionSymbolId -> taintSummary
  const summariesByFileAndName = new Map(); // `${fileId}::${functionName}` -> summary[]

  for (const fileEntry of files) {
    const env = fileEntry.envelope || fileEntry;
    const taintItems = env.taintAnalysis || (env.code && env.code.taintAnalysis) || [];
    for (const item of taintItems) {
      if (!item || !item.taintSummary || !item.taintSummary.functionSymbolId) continue;
      const sum = item.taintSummary;
      summariesById.set(sum.functionSymbolId, sum);
      const fnKey = `${sum.fileId}::${sum.functionName}`;
      if (!summariesByFileAndName.has(fnKey)) summariesByFileAndName.set(fnKey, []);
      summariesByFileAndName.get(fnKey).push(sum);
    }
  }

  if (summariesById.size === 0) {
    return {
      findings: [],
      resolvedIntraOverrides: new Map(),
      diagnostics: [],
      stats: { analyzedFunctions: 0, resolvedCallsEvaluated: 0, maxDepthReached: false },
    };
  }

  // Index unambiguous resolved edges by callerSymbolId + line + calleeName
  const edgesByCaller = new Map();
  const callEdgeByFileLineCallee = new Map();
  const ambiguousCallSites = new Set();
  for (const edge of (callGraph && callGraph.edges) || []) {
    if (!edge) continue;
    if (edge.sourceFileId && edge.line != null && edge.calleeName) {
      callEdgeByFileLineCallee.set(`${edge.sourceFileId}::L${edge.line}::${edge.calleeName}`, edge);
    }
    if (!edge.callerSymbolId) continue;
    const siteSig = `${edge.callerSymbolId}::L${edge.line}::${edge.calleeName}`;
    if (edge.status === "ambiguous") {
      ambiguousCallSites.add(siteSig);
      continue;
    }
    if (edge.status === "resolved" && edge.calleeSymbolId && summariesById.has(edge.calleeSymbolId)) {
      if (!edgesByCaller.has(edge.callerSymbolId)) edgesByCaller.set(edge.callerSymbolId, []);
      edgesByCaller.get(edge.callerSymbolId).push(edge);
    }
  }

  const frameworkById = new Map();
  for (const fw of (ecosystem && Array.isArray(ecosystem.frameworks) ? ecosystem.frameworks : [])) {
    if (fw && fw.id) frameworkById.set(fw.id, fw);
  }

  function resolveCalleeTarget(callerSum, call) {
    const siteSig = `${callerSum.functionSymbolId}::L${call.line}::${call.calleeName}`;
    if (ambiguousCallSites.has(siteSig)) {
      return null; // Dynamic dispatch with multiple targets is ambiguous — do not fabricate taint
    }
    const callerEdges = edgesByCaller.get(callerSum.functionSymbolId) || [];
    const exactLineMatches = callerEdges.filter(
      (e) => e.calleeName === call.calleeName && e.line === call.line
    );
    const matches = exactLineMatches.length > 0
      ? exactLineMatches
      : callerEdges.filter((e) => e.calleeName === call.calleeName);

    const distinctTargets = Array.from(new Set(matches.map((m) => m.calleeSymbolId)));
    if (distinctTargets.length === 1) {
      return {
        targetId: distinctTargets[0],
        edge: matches[0],
      };
    }
    if (distinctTargets.length > 1) {
      return null; // Ambiguous dynamic dispatch across targets
    }

    // Same-file fallback only when unambiguous & non-member simple call
    if (!call.receiver) {
      const sameFileMatches = summariesByFileAndName.get(`${callerSum.fileId}::${call.calleeName}`) || [];
      if (sameFileMatches.length === 1 && sameFileMatches[0].functionSymbolId !== callerSum.functionSymbolId) {
        return {
          targetId: sameFileMatches[0].functionSymbolId,
          edge: {
            callerSymbolId: callerSum.functionSymbolId,
            callerName: callerSum.functionName,
            calleeSymbolId: sameFileMatches[0].functionSymbolId,
            calleeName: call.calleeName,
            line: call.line,
          },
        };
      }
    }
    return null;
  }

  // Per-function incoming tainted param states: fnId -> Map(paramIndex -> taintState)
  const incomingParamTaints = new Map();
  // Per-function resolved return taint state (from direct source or returnSummary.callDeps): fnId -> taintState
  const returnTaintStates = new Map();
  // Per callSiteKey resolved return state (includes argument-to-return sanitization/taint!)
  const callSiteReturnStates = new Map();

  // Initialize direct returns
  for (const [fnId, sum] of summariesById.entries()) {
    if (sum.returnSummary && sum.returnSummary.returnsDirectSource) {
      const src = sum.returnSummary.returnsDirectSource;
      returnTaintStates.set(fnId, {
        source: src,
        sanitizedFor: new Set(),
        isUnresolvedSanitization: false,
        steps: [
          {
            type: "source_introduced",
            expression: src.expression,
            relativePath: sum.relativePath,
            line: src.line,
            functionName: sum.functionName,
          },
        ],
        depth: 0,
      });
    }
  }

  // Bounded fixed-point worklist loop over functions
  const worklist = Array.from(summariesById.keys());
  const inWorklist = new Set(worklist);
  let iterations = 0;
  let resolvedCallsEvaluated = 0;
  let maxDepthReached = false;

  while (worklist.length > 0 && iterations < MAX_WORKLIST_ITERATIONS) {
    iterations++;
    const fnId = worklist.shift();
    inWorklist.delete(fnId);
    const callerSum = summariesById.get(fnId);
    if (!callerSum) continue;

    const callerIncoming = incomingParamTaints.get(fnId) || new Map();

    // Step A: Re-evaluate caller's own returnSummary via callDeps (e.g. `return getInput()`)
    if (callerSum.returnSummary && Array.isArray(callerSum.returnSummary.callDeps)) {
      let nextRetState = returnTaintStates.get(fnId) || null;
      for (const cd of callerSum.returnSummary.callDeps) {
        const retFromSite = callSiteReturnStates.get(cd.callSiteKey);
        if (!retFromSite || !retFromSite.source) continue;
        if ((retFromSite.depth || 0) >= maxDepth) {
          maxDepthReached = true;
          continue;
        }
        const combinedSan = unionSanitizedSets(normalizeSanitizedSet(retFromSite.sanitizedFor), normalizeSanitizedSet(cd.sanitizedFor));
        const candidate = {
          source: retFromSite.source,
          sanitizedFor: combinedSan,
          isUnresolvedSanitization: Boolean(cd.isUnresolvedSanitization) || (combinedSan.size === 0 && Boolean(retFromSite.isUnresolvedSanitization)),
          steps: [...(retFromSite.steps || []), ...(cd.steps || [])].slice(-MAX_PATH_STEPS),
          depth: (retFromSite.depth || 0) + 1,
        };
        nextRetState = nextRetState ? mergeTwoStates(nextRetState, candidate) : candidate;
      }
      if (nextRetState && taintStateSignature(nextRetState) !== taintStateSignature(returnTaintStates.get(fnId))) {
        returnTaintStates.set(fnId, nextRetState);
        // Re-enqueue callers of fnId
        for (const [otherId, otherSum] of summariesById.entries()) {
          if ((otherSum.outboundCalls || []).some((oc) => {
            const res = resolveCalleeTarget(otherSum, oc);
            return res && res.targetId === fnId;
          })) {
            if (!inWorklist.has(otherId)) {
              worklist.push(otherId);
              inWorklist.add(otherId);
            }
          }
        }
      }
    }

    // Step B: Propagate caller taint & incoming param taint across each outbound call
    for (const call of callerSum.outboundCalls || []) {
      const target = resolveCalleeTarget(callerSum, call);
      if (!target) continue;
      const calleeSum = summariesById.get(target.targetId);
      if (!calleeSum) continue;
      resolvedCallsEvaluated++;

      // Resolve concrete state of every argument at this call site
      const concreteArgStates = {};
      for (const arg of call.args || []) {
        let argState = null;
        if (arg.state === "tainted" && arg.source) {
          argState = {
            source: arg.source,
            sanitizedFor: normalizeSanitizedSet(arg.sanitizedFor),
            isUnresolvedSanitization: Boolean(arg.isUnresolvedSanitization),
            steps: [...(arg.steps || [])],
            depth: 1,
          };
        }
        for (const pd of arg.paramDeps || []) {
          const inSt = callerIncoming.get(pd.paramIndex);
          if (!inSt || !inSt.source) continue;
          if ((inSt.depth || 0) >= maxDepth) {
            maxDepthReached = true;
            continue;
          }
          const combinedSan = unionSanitizedSets(normalizeSanitizedSet(inSt.sanitizedFor), normalizeSanitizedSet(pd.sanitizedFor));
          const propagated = {
            source: inSt.source,
            sanitizedFor: combinedSan,
            isUnresolvedSanitization:
              Boolean(pd.isUnresolvedSanitization) ||
              (combinedSan.size === 0 && Boolean(inSt.isUnresolvedSanitization)),
            steps: [...(inSt.steps || []), ...(pd.steps || [])].slice(-MAX_PATH_STEPS),
            depth: (inSt.depth || 0) + 1,
          };
          argState = argState ? mergeTwoStates(argState, propagated) : propagated;
        }
        for (const cd of arg.callDeps || []) {
          const retSt = callSiteReturnStates.get(cd.callSiteKey);
          if (!retSt || !retSt.source) continue;
          if ((retSt.depth || 0) >= maxDepth) {
            maxDepthReached = true;
            continue;
          }
          const combinedSan = unionSanitizedSets(normalizeSanitizedSet(retSt.sanitizedFor), normalizeSanitizedSet(cd.sanitizedFor));
          const propagated = {
            source: retSt.source,
            sanitizedFor: combinedSan,
            isUnresolvedSanitization:
              Boolean(cd.isUnresolvedSanitization) ||
              (combinedSan.size === 0 && Boolean(retSt.isUnresolvedSanitization)),
            steps: [...(retSt.steps || []), ...(cd.steps || [])].slice(-MAX_PATH_STEPS),
            depth: (retSt.depth || 0) + 1,
          };
          argState = argState ? mergeTwoStates(argState, propagated) : propagated;
        }
        if (argState) {
          concreteArgStates[arg.index] = argState;
        }
      }

      // Evaluate callee's return value at this specific call site (stored for caller's callResultFlowsToSinks!)
      const siteReturn = evaluateCalleeReturnForCall(
        calleeSum,
        concreteArgStates,
        target.edge,
        returnTaintStates.get(target.targetId) || null,
        callSiteReturnStates
      );
      if (siteReturn) {
        const prevSite = callSiteReturnStates.get(call.callSiteKey);
        if (taintStateSignature(siteReturn) !== taintStateSignature(prevSite)) {
          callSiteReturnStates.set(call.callSiteKey, siteReturn);
          if (!inWorklist.has(fnId)) {
            worklist.push(fnId);
            inWorklist.add(fnId);
          }
        }
      }

      // Push tainted arguments into callee's incomingParamTaints (unless depth exceeded)
      let calleeUpdated = false;
      if (!incomingParamTaints.has(target.targetId)) {
        incomingParamTaints.set(target.targetId, new Map());
      }
      const calleeIncoming = incomingParamTaints.get(target.targetId);

      for (const [idxStr, st] of Object.entries(concreteArgStates)) {
        const paramIdx = Number(idxStr);
        if ((st.depth || 0) > maxDepth) {
          maxDepthReached = true;
          continue;
        }
        const withCallStep = {
          ...st,
          callerSymbolId: callerSum.functionSymbolId,
          callerFunction: callerSum.functionName,
          callerRelativePath: callerSum.relativePath,
          steps: [
            ...(st.steps || []),
            {
              type: "interprocedural_call",
              fromFunction: callerSum.functionName,
              toFunction: calleeSum.functionName,
              fromFile: callerSum.relativePath,
              toFile: calleeSum.relativePath,
              relativePath: callerSum.relativePath,
              line: call.line,
            },
          ].slice(-MAX_PATH_STEPS),
        };
        const prev = calleeIncoming.get(paramIdx);
        const merged = prev ? mergeTwoStates(prev, withCallStep) : withCallStep;
        if (taintStateSignature(merged) !== taintStateSignature(prev)) {
          calleeIncoming.set(paramIdx, merged);
          calleeUpdated = true;
        }
      }

      if (calleeUpdated && !inWorklist.has(target.targetId)) {
        worklist.push(target.targetId);
        inWorklist.add(target.targetId);
      }
    }
  }

  // Emit concrete cross-function / cross-file findings & resolved intra overrides
  const findings = [];
  const resolvedIntraOverrides = new Map();
  const seenFindingIds = new Set();

  const buildInterFinding = ({
    targetSummary,
    sinkInfo,
    sourceState,
    sinkSanitizedFor,
    sinkUnresolved,
    isParameterizedSafe,
    extraSteps,
    kindTag,
  }) => {
    const combinedSan = unionSanitizedSets(
      normalizeSanitizedSet(sourceState.sanitizedFor),
      normalizeSanitizedSet(sinkSanitizedFor)
    );
    const isSanitized = Boolean(isParameterizedSafe) || combinedSan.has(sinkInfo.sinkCategory);
    const isPotential =
      !isSanitized &&
      (Boolean(sourceState.isUnresolvedSanitization) || Boolean(sinkUnresolved));

    const status = isSanitized ? "sanitized" : (isPotential ? "potential" : "confirmed");
    let severity = sinkInfo.severity || "high";
    if (isSanitized) severity = "info";
    else if (status === "potential" && (severity === "critical" || severity === "high")) severity = "medium";

    const safeSym = targetSummary.functionSymbolId.replace(/[^\w.-]/g, "_");
    const col = (sinkInfo.sinkLocation && sinkInfo.sinkLocation.startColumn) || 0;
    const offset = (sinkInfo.sinkLocation && sinkInfo.sinkLocation.byteOffsetStart) || 0;
    const id = `taint_inter_${kindTag}_${safeSym}_${sinkInfo.sinkCategory}_L${sinkInfo.sinkLine}_C${col}_${offset}`;
    if (seenFindingIds.has(id)) return null;
    seenFindingIds.add(id);

    const sinkEdge = callEdgeByFileLineCallee.get(
      `${targetSummary.fileId}::L${sinkInfo.sinkLine}::${sinkInfo.callee}`
    );
    const resolvedFrameworkId = sinkInfo.framework || (sinkEdge && sinkEdge.framework) || null;
    const fwMeta = resolvedFrameworkId ? frameworkById.get(resolvedFrameworkId) || null : null;

    return {
      id,
      ruleId: sinkInfo.ruleId || null,
      cwe: sinkInfo.cwe || null,
      owasp: sinkInfo.owasp || null,
      framework: resolvedFrameworkId,
      ...(sinkEdge && sinkEdge.apiOrigin ? { apiOrigin: sinkEdge.apiOrigin } : {}),
      ...(sinkEdge && sinkEdge.packageRef ? { packageRef: sinkEdge.packageRef } : {}),
      ...(fwMeta
        ? {
            ecosystemConfidence: fwMeta.confidence,
            frameworkProvenance: {
              id: fwMeta.id,
              confidence: fwMeta.confidence,
              provenance: fwMeta.provenance,
              evidence: fwMeta.evidence || [],
            },
          }
        : {}),
      scope: "interprocedural",
      remediation: sinkInfo.remediation || null,
      functionSymbolId: targetSummary.functionSymbolId,
      functionName: targetSummary.functionName,
      fileId: targetSummary.fileId,
      relativePath: targetSummary.relativePath,
      sinkCategory: sinkInfo.sinkCategory,
      severity,
      status,
      confidence: isSanitized || status === "confirmed" ? "high" : "medium",
      message: isSanitized
        ? `Inter-procedural tainted flow reaches ${sinkInfo.sinkCategory} sink '${sinkInfo.callee}' through validated/sanitized path.`
        : (status === "potential"
            ? `Potential inter-procedural ${sinkInfo.sinkCategory}: untrusted data reaches '${sinkInfo.callee}' via helper call.`
            : `Confirmed inter-procedural ${sinkInfo.sinkCategory}: untrusted data propagates from caller to '${sinkInfo.callee}' without sanitization.`),
      source: sourceState.source,
      sink: {
        category: sinkInfo.sinkCategory,
        callee: sinkInfo.callee,
        receiver: sinkInfo.receiver,
        line: sinkInfo.sinkLine,
        location: sinkInfo.sinkLocation,
      },
      propagationPath: [...(sourceState.steps || []), ...(extraSteps || [])].slice(-MAX_PATH_STEPS),
      isSanitized,
    };
  };

  // 1. Incoming Param -> Sink findings (caller passes taint -> callee parameter -> sink)
  for (const [fnId, paramMap] of incomingParamTaints.entries()) {
    const calleeSum = summariesById.get(fnId);
    if (!calleeSum) continue;
    for (const psFlow of calleeSum.paramFlowsToSinks || []) {
      const incoming = paramMap.get(psFlow.paramIndex);
      if (!incoming || !incoming.source) continue;
      const finding = buildInterFinding({
        targetSummary: calleeSum,
        sinkInfo: psFlow,
        sourceState: incoming,
        sinkSanitizedFor: psFlow.sanitizedFor,
        sinkUnresolved: psFlow.isUnresolvedSanitization,
        isParameterizedSafe: psFlow.isParameterizedSafe,
        extraSteps: psFlow.steps,
        kindTag: `p${psFlow.paramIndex}`,
      });
      if (finding) findings.push(finding);
    }
  }

  // 2. Callee Return -> Caller Sink findings (AND sanitizer wrapper overrides!)
  for (const callerSum of summariesById.values()) {
    for (const crFlow of callerSum.callResultFlowsToSinks || []) {
      const retState = callSiteReturnStates.get(crFlow.callSiteKey);
      if (!retState || !retState.source) continue;

      const combinedSan = unionSanitizedSets(
        normalizeSanitizedSet(retState.sanitizedFor),
        normalizeSanitizedSet(crFlow.sanitizedFor)
      );
      const isSanitized = Boolean(crFlow.isParameterizedSafe) || combinedSan.has(crFlow.sinkCategory);

      // If caller had emitted an intra-procedural `"potential"` finding at this exact sink, upgrade it when M3 proves sanitizer!
      if (crFlow.linkedFindingId) {
        if (isSanitized && !retState.isUnresolvedSanitization) {
          resolvedIntraOverrides.set(crFlow.linkedFindingId, {
            status: "sanitized",
            severity: "info",
            confidence: "high",
            isSanitized: true,
            scope: "interprocedural",
            message: `Inter-procedural sanitizer '${crFlow.calleeName}()' neutralized tainted data before reaching ${crFlow.sinkCategory} sink '${crFlow.callee}'.`,
            propagationPath: [...(retState.steps || []), ...(crFlow.steps || [])].slice(-MAX_PATH_STEPS),
          });
        }
        continue; // Already represented by the intra finding (avoid duplicating it!)
      }

      const finding = buildInterFinding({
        targetSummary: callerSum,
        sinkInfo: crFlow,
        sourceState: retState,
        sinkSanitizedFor: crFlow.sanitizedFor,
        sinkUnresolved: crFlow.isUnresolvedSanitization,
        isParameterizedSafe: crFlow.isParameterizedSafe,
        extraSteps: crFlow.steps,
        kindTag: `ret`,
      });
      if (finding) findings.push(finding);
    }
  }

  return {
    findings,
    resolvedIntraOverrides,
    diagnostics: maxDepthReached
      ? [{
          severity: "info",
          code: "INTERPROCEDURAL_DEPTH_LIMIT",
          message: `Inter-procedural taint solver reached configured call depth bound (${maxDepth}) while analyzing recursive/deep chains.`,
        }]
      : [],
    stats: {
      analyzedFunctions: summariesById.size,
      resolvedCallsEvaluated,
      interproceduralFindingsCount: findings.length,
      resolvedSanitizerUpgrades: resolvedIntraOverrides.size,
      maxDepthReached,
    },
  };
}

module.exports = {
  MAX_CALL_DEPTH,
  solveInterproceduralTaint,
};
