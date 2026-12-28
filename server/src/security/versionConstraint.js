/**
 * @file versionConstraint.js
 * Offline semantic dependency version-constraint parser and interval-compatibility checker.
 *
 * Distinguishes:
 * - "compatible": non-empty version intersection exists under ecosystem rules
 * - "conflict":   both constraints are parseable and share NO satisfying version
 * - "unknown":    one or both constraints use unsupported/unparseable syntax (e.g. git URLs,
 *                 ${property} placeholders, arbitrary non-numeric tags) and are never flagged
 *                 as false conflicts.
 */

const WILDCARD_SET = new Set(["", "*", "x", "X", "any", "latest"]);

function normalizeVersionRaw(raw) {
  return String(raw || "").trim().replace(/\s+/g, " ");
}

/**
 * Parses a numeric version core like "0.110.2", "3.0", "2", or "1.2.*"
 * Returns null if unparseable / contains unresolved placeholders or pre-release complexity.
 */
function parseNumericTuple(token) {
  const cleaned = String(token || "").trim().replace(/^v(?=\d)/i, "");
  if (!cleaned) return null;
  if (/[$@{}()]/.test(cleaned) || /:\/\//.test(cleaned)) return null;

  // Reject pre-release / build suffixes when comparing boundaries unless bare numeric
  // PEP 440 post/dev/alpha/beta (e.g. 1.0a1, 1.0.0-alpha.1) -> treat as unsupported/unknown
  // so we never fabricate false conflicts.
  const parts = cleaned.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const nums = [];
  let hasWildcard = false;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p === "*" || p === "x" || p === "X") {
      hasWildcard = true;
      break;
    }
    if (!/^\d+$/.test(p)) return null;
    nums.push(Number(p));
  }

  if (nums.length === 0) return null;
  return {
    major: nums[0] ?? 0,
    minor: nums[1] ?? 0,
    patch: nums[2] ?? 0,
    extra: nums[3] ?? 0,
    precision: nums.length,
    hasWildcard,
  };
}

function cmpTuple(a, b) {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  if (a[2] !== b[2]) return a[2] < b[2] ? -1 : 1;
  return 0;
}

function tupleFromParsed(p) {
  return [p.major, p.minor, p.patch];
}

function makeAllInterval() {
  return { low: null, lowInc: false, high: null, highInc: false, excludes: [] };
}

function intersectTwoIntervals(a, b) {
  let low = a.low;
  let lowInc = a.lowInc;
  if (b.low !== null) {
    if (low === null) {
      low = b.low;
      lowInc = b.lowInc;
    } else {
      const c = cmpTuple(low, b.low);
      if (c < 0) {
        low = b.low;
        lowInc = b.lowInc;
      } else if (c === 0) {
        lowInc = lowInc && b.lowInc;
      }
    }
  }

  let high = a.high;
  let highInc = a.highInc;
  if (b.high !== null) {
    if (high === null) {
      high = b.high;
      highInc = b.highInc;
    } else {
      const c = cmpTuple(high, b.high);
      if (c > 0) {
        high = b.high;
        highInc = b.highInc;
      } else if (c === 0) {
        highInc = highInc && b.highInc;
      }
    }
  }

  if (low !== null && high !== null) {
    const c = cmpTuple(low, high);
    if (c > 0) return null;
    if (c === 0 && !(lowInc && highInc)) return null;
  }

  const excludes = [...(a.excludes || []), ...(b.excludes || [])];

  // Point interval [v, v]: verify excluded values do not knock out the single point
  if (low !== null && high !== null && cmpTuple(low, high) === 0 && lowInc && highInc) {
    for (const ex of excludes) {
      if (ex.wildcardPrecision === 1 && low[0] === ex.tuple[0]) return null;
      if (ex.wildcardPrecision === 2 && low[0] === ex.tuple[0] && low[1] === ex.tuple[1]) return null;
      if (ex.wildcardPrecision >= 3 && cmpTuple(low, ex.tuple) === 0) return null;
    }
  }

  return { low, lowInc, high, highInc, excludes };
}

function intersectIntervalLists(listA, listB) {
  const out = [];
  for (const ia of listA) {
    for (const ib of listB) {
      const merged = intersectTwoIntervals(ia, ib);
      if (merged) out.push(merged);
    }
  }
  return out;
}

/**
 * Parses a single comparator token (e.g. ">=0.110.0", "==0.110.2", "^3.0", "~1.2.0", "1.2.x").
 */
function parseComparator(rawComp, ecosystem = "") {
  const comp = String(rawComp || "").trim();
  if (WILDCARD_SET.has(comp)) return [makeAllInterval()];

  // Caret ^ (npm, cargo, composer, poetry)
  if (comp.startsWith("^")) {
    const p = parseNumericTuple(comp.slice(1).trim());
    if (!p) return null;
    const low = tupleFromParsed(p);
    let high;
    if (p.major > 0) {
      high = [p.major + 1, 0, 0];
    } else if (p.minor > 0 || p.precision === 2) {
      high = [0, p.minor + 1, 0];
    } else if (p.precision === 1) {
      high = [1, 0, 0];
    } else {
      high = [0, 0, p.patch + 1];
    }
    return [{ low, lowInc: true, high, highInc: false, excludes: [] }];
  }

  // PEP 440 compatible release ~=V
  if (comp.startsWith("~=")) {
    const p = parseNumericTuple(comp.slice(2).trim());
    if (!p || p.hasWildcard || p.precision < 2) return null;
    const low = tupleFromParsed(p);
    const high = p.precision >= 3 ? [p.major, p.minor + 1, 0] : [p.major + 1, 0, 0];
    return [{ low, lowInc: true, high, highInc: false, excludes: [] }];
  }

  // SemVer tilde ~V
  if (comp.startsWith("~")) {
    const p = parseNumericTuple(comp.slice(1).trim());
    if (!p) return null;
    const low = tupleFromParsed(p);
    const high = p.precision === 1 ? [p.major + 1, 0, 0] : [p.major, p.minor + 1, 0];
    return [{ low, lowInc: true, high, highInc: false, excludes: [] }];
  }

  // Standard comparison operators: ===, ==, >=, <=, !=, >, <, =
  const opMatch = comp.match(/^(===|==|>=|<=|!=|>|<|=)\s*(.+)$/);
  if (opMatch) {
    const op = opMatch[1];
    const verStr = opMatch[2].trim();
    const p = parseNumericTuple(verStr);
    if (!p) return null;
    const t = tupleFromParsed(p);

    if (op === "==" || op === "===" || op === "=") {
      if (p.hasWildcard) {
        const high = p.precision === 1 ? [p.major + 1, 0, 0] : [p.major, p.minor + 1, 0];
        return [{ low: t, lowInc: true, high, highInc: false, excludes: [] }];
      }
      return [{ low: t, lowInc: true, high: t, highInc: true, excludes: [] }];
    }
    if (op === ">=") return [{ low: t, lowInc: true, high: null, highInc: false, excludes: [] }];
    if (op === ">") return [{ low: t, lowInc: false, high: null, highInc: false, excludes: [] }];
    if (op === "<=") return [{ low: null, lowInc: false, high: t, highInc: true, excludes: [] }];
    if (op === "<") return [{ low: null, lowInc: false, high: t, highInc: false, excludes: [] }];
    if (op === "!=") {
      const prec = p.hasWildcard ? p.precision : 3;
      return [{ low: null, lowInc: false, high: null, highInc: false, excludes: [{ tuple: t, wildcardPrecision: prec }] }];
    }
    return null;
  }

  // Bare version or bare wildcard (e.g. "1.2.3", "1.2.x", "4.5.1" in Cargo = ^4.5.1, "1.9.1" in Go MVS = >=1.9.1)
  const bare = parseNumericTuple(comp);
  if (bare) {
    const low = tupleFromParsed(bare);
    if (bare.hasWildcard) {
      const high = bare.precision === 1 ? [bare.major + 1, 0, 0] : [bare.major, bare.minor + 1, 0];
      return [{ low, lowInc: true, high, highInc: false, excludes: [] }];
    }
    if (ecosystem === "cargo") {
      return parseComparator(`^${comp}`, ecosystem);
    }
    if (ecosystem === "go") {
      return [{ low, lowInc: true, high: null, highInc: false, excludes: [] }];
    }
    return [{ low, lowInc: true, high: low, highInc: true, excludes: [] }];
  }

  return null;
}

/**
 * Parses an ecosystem version specification (may include || OR branches, commas, or space-AND clauses,
 * or Maven/NuGet interval brackets like "[1.0,2.0)").
 * Returns Array of intervals, or null if unsupported / unparseable.
 */
function parseConstraintIntervals(rawSpec, ecosystem = "") {
  const norm = normalizeVersionRaw(rawSpec);
  if (WILDCARD_SET.has(norm)) return [makeAllInterval()];

  // Reject URL/git/workspace specs immediately as unsupported
  if (/^(git\+|https?:|ssh:|file:|workspace:|github:|npm:)/i.test(norm) || /\$[{(]/.test(norm)) {
    return null;
  }

  // Handle Maven / NuGet interval notation e.g. "[1.0,2.0)" or "(1.0, 2.0]"
  const bracketMatch = norm.match(/^([\[(])\s*([^,]*)\s*,\s*([^\]\)]*)\s*([\]\)])$/);
  if (bracketMatch) {
    const lowInc = bracketMatch[1] === "[";
    const lowStr = bracketMatch[2].trim();
    const highStr = bracketMatch[3].trim();
    const highInc = bracketMatch[4] === "]";
    const lowP = lowStr ? parseNumericTuple(lowStr) : null;
    const highP = highStr ? parseNumericTuple(highStr) : null;
    if ((lowStr && !lowP) || (highStr && !highP)) return null;
    const interval = {
      low: lowP ? tupleFromParsed(lowP) : null,
      lowInc: lowP ? lowInc : false,
      high: highP ? tupleFromParsed(highP) : null,
      highInc: highP ? highInc : false,
      excludes: [],
    };
    return interval.low && interval.high && cmpTuple(interval.low, interval.high) > 0 ? [] : [interval];
  }

  // Split OR branches: `||`
  const orBranches = norm.split(/\s*\|\|\s*/).filter(Boolean);
  if (orBranches.length === 0) return [makeAllInterval()];

  const unionIntervals = [];
  for (const branch of orBranches) {
    // Check hyphen range: "1.2.3 - 2.3.4"
    const hyphenMatch = branch.match(/^([A-Za-z0-9.*v]+)\s+-\s+([A-Za-z0-9.*v]+)$/);
    if (hyphenMatch) {
      const lp = parseNumericTuple(hyphenMatch[1]);
      const hp = parseNumericTuple(hyphenMatch[2]);
      if (!lp || !hp) return null;
      const highTuple = hp.hasWildcard || hp.precision < 3
        ? (hp.precision === 1 ? [hp.major + 1, 0, 0] : [hp.major, hp.minor + 1, 0])
        : tupleFromParsed(hp);
      const highInc = !(hp.hasWildcard || hp.precision < 3);
      unionIntervals.push({
        low: tupleFromParsed(lp),
        lowInc: true,
        high: highTuple,
        highInc,
        excludes: [],
      });
      continue;
    }

    // Normalize whitespace right after operators before splitting commas/spaces:
    // e.g. ">= 2.0 , < 3.0" -> ">=2.0 <3.0"
    const normalizedBranch = branch
      .replace(/(===|==|>=|<=|~=|!=|>|<|=|\^|~)\s+/g, "$1")
      .replace(/\s*,\s*/g, " ")
      .trim();

    const tokens = normalizedBranch.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return null;

    let branchIntervals = [makeAllInterval()];
    for (const tok of tokens) {
      const compIntervals = parseComparator(tok, ecosystem);
      if (!compIntervals) return null; // Any unparseable token voids semantic check safely
      branchIntervals = intersectIntervalLists(branchIntervals, compIntervals);
    }
    unionIntervals.push(...branchIntervals);
  }

  return unionIntervals;
}

/**
 * Compares two constraint expressions under the given ecosystem rules.
 *
 * @param {string} constraintA
 * @param {string} constraintB
 * @param {string} [ecosystem=""]
 * @returns {{ status: "compatible"|"conflict"|"unknown", compatible: boolean|null, reason: string }}
 */
function checkVersionConstraintCompatibility(constraintA, constraintB, ecosystem = "") {
  const normA = String(constraintA || "").replace(/\s+/g, "").trim();
  const normB = String(constraintB || "").replace(/\s+/g, "").trim();

  if (!normA || normA === "*" || !normB || normB === "*" || normA === normB) {
    return {
      status: "compatible",
      compatible: true,
      reason: normA === normB ? "Constraints match identically after whitespace normalization." : "Wildcard constraint matches.",
    };
  }

  const intA = parseConstraintIntervals(constraintA, ecosystem);
  const intB = parseConstraintIntervals(constraintB, ecosystem);

  if (!intA || !intB) {
    return {
      status: "unknown",
      compatible: null,
      reason: "One or both constraints use unsupported or unparseable version syntax and were not classified as a conflict.",
    };
  }

  if (intA.length === 0 || intB.length === 0) {
    return {
      status: "conflict",
      compatible: false,
      reason: "At least one version constraint specifies an unsatisfiable range.",
    };
  }

  const intersection = intersectIntervalLists(intA, intB);
  if (intersection.length > 0) {
    return {
      status: "compatible",
      compatible: true,
      reason: `Constraints '${String(constraintA).trim()}' and '${String(constraintB).trim()}' overlap semantically.`,
    };
  }

  return {
    status: "conflict",
    compatible: false,
    reason: `Constraints '${String(constraintA).trim()}' and '${String(constraintB).trim()}' have no overlapping version.`,
  };
}

/**
 * Evaluates compatibility across N declared manifest entries for one package.
 *
 * @param {Array<{ version: string, file?: string }>} entries
 * @param {string} [ecosystem=""]
 * @returns {{ status: "compatible"|"conflict"|"unknown", compatibleConstraints: string[], unparseableConstraints: Array<{version:string,file?:string}>, conflictPair: object|null }}
 */
function evaluatePackageVersionCompatibility(entries = [], ecosystem = "") {
  const filtered = (entries || []).filter((e) => e && e.version && String(e.version).trim() !== "*");
  if (filtered.length <= 1) {
    return {
      status: "compatible",
      compatibleConstraints: filtered.map((e) => e.version),
      unparseableConstraints: [],
      conflictPair: null,
    };
  }

  const parsedEntries = [];
  const unparseableConstraints = [];
  for (const e of filtered) {
    const ivs = parseConstraintIntervals(e.version, ecosystem);
    if (!ivs) {
      unparseableConstraints.push(e);
    } else {
      parsedEntries.push({ entry: e, intervals: ivs });
    }
  }

  if (parsedEntries.length <= 1) {
    // Wait: if multiple unparseable constraints differ cleanly (beyond whitespace), report "unknown"
    const distinctUnparseable = new Set(unparseableConstraints.map((u) => String(u.version).replace(/\s+/g, "").trim()));
    return {
      status: unparseableConstraints.length > 0 && distinctUnparseable.size > 1 ? "unknown" : "compatible",
      compatibleConstraints: parsedEntries.map((p) => p.entry.version),
      unparseableConstraints,
      conflictPair: null,
    };
  }

  let running = parsedEntries[0].intervals;
  for (let i = 1; i < parsedEntries.length; i++) {
    const next = intersectIntervalLists(running, parsedEntries[i].intervals);
    if (next.length === 0) {
      return {
        status: "conflict",
        compatibleConstraints: [],
        unparseableConstraints,
        conflictPair: {
          a: parsedEntries[0].entry,
          b: parsedEntries[i].entry,
        },
      };
    }
    running = next;
  }

  return {
    status: unparseableConstraints.length > 0 ? "unknown" : "compatible",
    compatibleConstraints: parsedEntries.map((p) => p.entry.version),
    unparseableConstraints,
    conflictPair: null,
  };
}

module.exports = {
  normalizeVersionRaw,
  parseConstraintIntervals,
  checkVersionConstraintCompatibility,
  evaluatePackageVersionCompatibility,
};
