/**
 * @file suppressionService.js
 * Milestone 6 — Stable Fingerprints, Inline Suppressions, and Baseline Matching.
 *
 * Suppressions annotate matched findings as `suppressed: true` with explicit audit
 * metadata and move them out of active security counts without deleting evidence.
 */

const crypto = require("crypto");

function resolveFindingLine(finding) {
  if (!finding) return 0;
  return (
    finding.line ||
    (finding.sink && finding.sink.line) ||
    (finding.location && finding.location.startLine) ||
    (finding.sink && finding.sink.location && finding.sink.location.startLine) ||
    0
  );
}

/**
 * Computes a deterministic finding fingerprint independent of volatile run order.
 */
function computeFindingFingerprint(finding) {
  if (!finding) return null;
  const rel = finding.relativePath || finding.fileId || "";
  const fn = finding.functionName || finding.callerFunction || "";
  const cat = finding.sinkCategory || finding.category || finding.ruleId || "security";
  const sink = (finding.sink && (finding.sink.callee || finding.sink.ruleId)) || finding.taintRuleId || "";
  const line = resolveFindingLine(finding);
  const key = `${rel}::${fn}::${cat}::${sink}::L${line}`;
  return "fp_" + crypto.createHash("sha256").update(key).digest("hex").slice(0, 16);
}

/**
 * Extracts inline `audit-ignore` suppression directives from source content
 * while WASM/raw content is available in memory.
 * Supported forms:
 *   // audit-ignore sql_injection [reason]
 *   // audit-ignore-next-line CWE-89 [reason]
 *   # audit-ignore command_injection because...
 *   /* audit-ignore SEC-TAINT-SQL ... * /
 */
function extractInlineSuppressions(content = "") {
  if (!content || typeof content !== "string") return [];
  const directives = [];
  const lines = content.split(/\r?\n/);
  const re = /(?:\/\/|#|\/\*|<!--)\s*audit-ignore(?:-next-line)?(?:\s+([A-Za-z0-9_,.*-]+))?(?:\s+(.*))?/i;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const m = raw.match(re);
    if (!m) continue;
    const lineNum = i + 1;
    const isNextLine = /audit-ignore-next-line/i.test(raw) || /^\s*(?:\/\/|#|\/\*|<!--)/.test(raw);
    const targetLine = isNextLine ? lineNum + 1 : lineNum;
    const ruleToken = m[1] ? m[1].trim() : "*";
    const reason = (m[2] || "").replace(/(?:\*\/|-->)\s*$/, "").trim() || "Inline audit-ignore directive";
    const rules = ruleToken.split(",").map((r) => r.trim().toLowerCase()).filter(Boolean);

    directives.push({
      directiveLine: lineNum,
      targetLine,
      rules: rules.length > 0 ? rules : ["*"],
      reason,
    });
  }
  return directives;
}

function matchesSuppressionRule(finding, ruleToken) {
  if (!ruleToken || ruleToken === "*" || ruleToken === "all") return true;
  const tok = ruleToken.toLowerCase();
  const candidates = [
    finding.sinkCategory,
    finding.category,
    finding.ruleId,
    finding.taintRuleId,
    finding.cwe,
  ]
    .filter(Boolean)
    .map((s) => String(s).toLowerCase());
  return candidates.some((c) => c === tok || (finding.cwe && c.replace("-", "") === tok.replace("-", "")));
}

/**
 * Evaluates inline suppressions & optional baseline fingerprints across findings.
 * Annotates every finding cleanly with `fingerprint`, `suppressed`, and `suppressionReason`.
 */
function applySuppressionsAndBaselines({
  findings = [],
  inlineSuppressionsByFile = new Map(),
  baselineFingerprints = null,
} = {}) {
  const baselineSet = baselineFingerprints
    ? (baselineFingerprints instanceof Set
        ? baselineFingerprints
        : new Set(Array.isArray(baselineFingerprints) ? baselineFingerprints : (baselineFingerprints.fingerprints || [])))
    : null;

  const active = [];
  const suppressed = [];

  for (const rawFinding of findings) {
    const f = { ...rawFinding };
    if (!f.fingerprint) {
      f.fingerprint = computeFindingFingerprint(f);
    }

    const line = resolveFindingLine(f);
    const fileKeys = [f.relativePath, f.fileId].filter(Boolean);
    let suppressionHit = null;

    for (const fk of fileKeys) {
      const dirs = inlineSuppressionsByFile.get(fk);
      if (!dirs) continue;
      for (const dir of dirs) {
        if (dir.targetLine === line || (dir.directiveLine === line)) {
          if (dir.rules.some((rt) => matchesSuppressionRule(f, rt))) {
            suppressionHit = {
              type: "inline_comment",
              line: dir.directiveLine,
              reason: dir.reason,
            };
            break;
          }
        }
      }
      if (suppressionHit) break;
    }

    if (!suppressionHit && baselineSet && baselineSet.has(f.fingerprint)) {
      suppressionHit = {
        type: "baseline",
        reason: "Matched approved audit baseline fingerprint.",
      };
    }

    if (suppressionHit) {
      f.suppressed = true;
      f.suppressionReason = suppressionHit.reason;
      f.suppressionSource = suppressionHit.type;
      suppressed.push(f);
    } else {
      f.suppressed = false;
      active.push(f);
    }
  }

  return {
    all: [...active, ...suppressed],
    active,
    suppressed,
  };
}

module.exports = {
  computeFindingFingerprint,
  extractInlineSuppressions,
  applySuppressionsAndBaselines,
};
