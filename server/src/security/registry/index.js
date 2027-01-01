/**
 * @file index.js
 * Declarative Security Registry (Milestone 1)
 *
 * Indexes validated language and framework rules, resolves module-imported
 * bindings with highest confidence, uses cautious explicit receiver allowlists
 * as fallback, and generates legacy-compatible rule views.
 */

const { validateAndNormalizeRule } = require("./ruleSchema");
const { CATEGORY_METADATA, getCategoryMetadata } = require("./baseCategories");

const LANGUAGE_PACKS = [
  require("./languages/javascript"),
  require("./languages/python"),
  require("./languages/java"),
  require("./languages/cCpp"),
  require("./languages/go"),
  require("./languages/csharp"),
  require("./languages/rust"),
  require("./languages/php"),
  require("./languages/kotlin"),
  require("./languages/swift"),
];

const FRAMEWORK_PACKS = [
  require("./frameworks/express"),
  require("./frameworks/reactNext"),
  require("./frameworks/djangoFlask"),
  require("./frameworks/spring"),
  require("./frameworks/aspnet"),
  require("./frameworks/goWeb"),
  require("./frameworks/rustWeb"),
  require("./frameworks/laravel"),
];

const REGISTRY_VERSION = "1.0.0";

function normalizeGrammarKey(grammarId = "generic") {
  const g = String(grammarId || "generic").toLowerCase();
  if (g === "csharp" || g === "cs") return "c_sharp";
  if (g === "c++" || g === "cc" || g === "cxx" || g === "hpp") return "cpp";
  return g;
}

/**
 * Matches a normalized receiver expression against an exact/fallback allowlist.
 * Never matches arbitrary substrings inside unrelated longer identifiers.
 */
function exactOrScopedReceiverMatch(receiver, exactList, fallbackList) {
  if (!receiver) return { matched: false, confidence: null };
  const rTrim = receiver.trim();
  const rLower = rTrim.toLowerCase();

  const checkList = (list) => {
    if (!Array.isArray(list)) return false;
    for (const allowed of list) {
      if (!allowed) continue;
      const aLower = allowed.toLowerCase();
      if (rLower === aLower) return true;
      // Support chained member receiver prefixes/suffixes cleanly (e.g. `this.db`, `ctx.db`, `obj.$pdo`)
      const parts = rLower.split(/[.:\->]+/).filter(Boolean);
      if (parts.length > 0 && (parts[parts.length - 1] === aLower || parts[0] === aLower)) {
        return true;
      }
    }
    return false;
  };

  if (checkList(exactList)) return { matched: true, confidence: "confirmed" };
  if (checkList(fallbackList)) return { matched: true, confidence: "confirmed" };
  return { matched: false, confidence: null };
}

class SecurityRegistry {
  constructor({ languageRules = [], frameworkPacks = [] } = {}) {
    this.schemaVersion = REGISTRY_VERSION;
    this.rulesById = new Map();
    this.rulesByLanguage = new Map(); // lang -> { source: [], sink: [], sanitizer: [], entrypoint: [] }
    this.frameworkPacks = new Map();

    for (const pack of languageRules) {
      for (const rawRule of pack) {
        this.registerRule(rawRule);
      }
    }

    for (const fw of frameworkPacks) {
      if (!fw || !fw.id) continue;
      this.frameworkPacks.set(fw.id, fw);
      for (const rawRule of fw.rules || []) {
        this.registerRule({ ...rawRule, framework: rawRule.framework || fw.id });
      }
    }
  }

  registerRule(rawRule) {
    const normalized = validateAndNormalizeRule(rawRule);
    if (this.rulesById.has(normalized.id)) {
      throw new Error(`Duplicate security rule id '${normalized.id}'.`);
    }
    this.rulesById.set(normalized.id, normalized);

    for (const lang of normalized.languages) {
      if (!this.rulesByLanguage.has(lang)) {
        this.rulesByLanguage.set(lang, {
          source: [],
          sink: [],
          sanitizer: [],
          entrypoint: [],
        });
      }
      this.rulesByLanguage.get(lang)[normalized.kind].push(normalized);
      this.rulesByLanguage.get(lang)[normalized.kind].sort((a, b) => b.priority - a.priority);
    }
    return normalized;
  }

  getFrameworkPacks() {
    return Array.from(this.frameworkPacks.values());
  }

  getRules(grammarId, kind, activeFrameworks = null) {
    const lang = normalizeGrammarKey(grammarId);
    const bucket = this.rulesByLanguage.get(lang);
    if (!bucket || !bucket[kind]) return [];
    const fwSet = activeFrameworks
      ? (activeFrameworks instanceof Set ? activeFrameworks : new Set(activeFrameworks))
      : null;

    return bucket[kind].filter((rule) => {
      if (!rule.framework) return true;
      // Allow language-level rules always; include framework rules when detected OR when no framework filter supplied
      if (!fwSet) return true;
      return fwSet.has(rule.framework);
    });
  }

  /**
   * Matches a call/new/member/include node against sink rules using:
   * 1) Exact imported module+symbol binding (highest confidence)
   * 2) Exact receiver/callee or bare allowlist
   * 3) Explicit fallback receiver alias
   */
  matchSinkCall(grammarId, callInfo, { importContext = null, activeFrameworks = null, nodeKind = "call" } = {}) {
    if (!callInfo) return null;
    const rules = this.getRules(grammarId, "sink", activeFrameworks).filter(
      (r) => r.match.nodeKind === nodeKind
    );
    const { calleeName, receiver } = callInfo;

    for (const rule of rules) {
      // Strategy 1: Import-resolved binding (supports `import { exec as sh } from "child_process"`)
      if (importContext && rule.match.modules.length > 0) {
        const bareBinding = !receiver && importContext.named.get(calleeName);
        if (bareBinding && rule.match.modules.includes(bareBinding.module) && rule.match.callees.includes(bareBinding.imported)) {
          return { rule, matchEvidence: "import_symbol_binding", confidence: rule.confidence };
        }
        const recvBinding = receiver && importContext.namespaces.get(receiver);
        if (recvBinding && rule.match.modules.includes(recvBinding.module) && rule.match.callees.includes(calleeName)) {
          return { rule, matchEvidence: "import_namespace_binding", confidence: rule.confidence };
        }
      }

      if (!rule.match.callees.includes(calleeName)) continue;

      // Strategy 2: Bare call explicitly allowed (e.g. eval, system, sqlite3_exec, new Function)
      if (!receiver) {
        if (rule.match.allowBareCall || nodeKind === "new") {
          return { rule, matchEvidence: "bare_sink_callee", confidence: rule.confidence };
        }
        continue;
      }

      // Strategy 3: Exact or fallback receiver allowlist (no loose partial substring matches)
      const recvCheck = exactOrScopedReceiverMatch(
        receiver,
        rule.match.exactReceivers,
        rule.match.fallbackReceivers
      );
      if (recvCheck.matched) {
        return { rule, matchEvidence: "receiver_allowlist", confidence: rule.confidence };
      }
    }
    return null;
  }

  matchSanitizerCall(grammarId, callInfo, { importContext = null, activeFrameworks = null } = {}) {
    if (!callInfo) return null;
    const { calleeName, fullName, receiver } = callInfo;
    const rules = this.getRules(grammarId, "sanitizer", activeFrameworks);

    for (const rule of rules) {
      if (rule.match.excludeFullNames.includes(fullName)) continue;
      if (receiver && rule.match.excludeFullNames.some((ex) => ex.toLowerCase() === `${receiver}.${calleeName}`.toLowerCase())) {
        continue;
      }

      if (importContext && rule.match.modules.length > 0) {
        const bareBinding = !receiver && importContext.named.get(calleeName);
        if (
          bareBinding &&
          rule.match.modules.includes(bareBinding.module) &&
          (rule.match.callees.includes(bareBinding.imported) || bareBinding.imported === "default")
        ) {
          return rule;
        }
        const nsBinding = receiver && importContext.namespaces.get(receiver);
        if (nsBinding && rule.match.modules.includes(nsBinding.module) && (rule.match.callees.includes(calleeName) || rule.match.callees.includes(fullName))) {
          return rule;
        }
      }

      if (!rule.match.callees.includes(calleeName) && !rule.match.callees.includes(fullName)) continue;

      if (rule.id === "rs.sanitizer.parse") {
        if (!receiver || (Array.isArray(callInfo.args) && callInfo.args.length > 0)) continue;
        if (callInfo.typeArgsText) {
          const cleanTypeArg = String(callInfo.typeArgsText).replace(/[::<>()\s]/g, "");
          if (!/^(?:i8|i16|i32|i64|i128|isize|u8|u16|u32|u64|u128|usize|f32|f64|bool)$/.test(cleanTypeArg)) {
            continue;
          }
        }
        return rule;
      }

      if (!receiver && rule.match.allowBareCall) {
        return rule;
      }
      if (receiver) {
        if (rule.match.allowAnyReceiver) {
          return rule;
        }
        const recvCheck = exactOrScopedReceiverMatch(receiver, rule.match.exactReceivers, rule.match.fallbackReceivers);
        if (recvCheck.matched || rule.match.callees.includes(fullName)) {
          return rule;
        }
      }
    }
    return null;
  }

  /**
   * Generates legacy-compatible view objects so existing tests and consumers keep working.
   */
  exportLegacyViews() {
    const sourcePatterns = {};
    const sinkPatterns = [];
    const sanitizerPatterns = [];

    for (const [lang, bucket] of this.rulesByLanguage.entries()) {
      sourcePatterns[lang] = [];
      for (const r of bucket.source) {
        for (const pat of r.match.patterns) {
          sourcePatterns[lang].push({
            pattern: pat,
            type: r.sourceType || "untrusted_input",
            category: r.category,
            callOnly: r.match.callOnly,
            ruleId: r.id,
          });
        }
      }
    }

    const seenSinkIds = new Set();
    for (const rule of this.rulesById.values()) {
      if (rule.kind === "sink" && !seenSinkIds.has(rule.id)) {
        seenSinkIds.add(rule.id);
        sinkPatterns.push({
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          cwe: rule.cwe,
          owasp: rule.owasp,
          callees: rule.match.callees,
          receivers: rule.match.exactReceivers,
          sensitiveArgIndex: Array.isArray(rule.match.sensitiveArgs) ? (rule.match.sensitiveArgs[0] ?? 0) : 0,
          supportsParameterization: rule.supportsParameterization,
        });
      }
      if (rule.kind === "sanitizer") {
        sanitizerPatterns.push({
          ruleId: rule.id,
          callees: rule.match.callees,
          neutralizes: rule.neutralizes,
          confidence: "confirmed",
          context: rule.sanitizerContext,
        });
      }
    }

    return { sourcePatterns, sinkPatterns, sanitizerPatterns };
  }
}

let defaultRegistryInstance = null;

function createSecurityRegistry(options = {}) {
  return new SecurityRegistry({
    languageRules: options.languageRules || LANGUAGE_PACKS,
    frameworkPacks: options.frameworkPacks || FRAMEWORK_PACKS,
  });
}

function getDefaultRegistry() {
  if (!defaultRegistryInstance) {
    defaultRegistryInstance = createSecurityRegistry();
  }
  return defaultRegistryInstance;
}

module.exports = {
  REGISTRY_VERSION,
  CATEGORY_METADATA,
  LANGUAGE_PACKS,
  FRAMEWORK_PACKS,
  SecurityRegistry,
  createSecurityRegistry,
  getDefaultRegistry,
  getCategoryMetadata,
  normalizeGrammarKey,
  exactOrScopedReceiverMatch,
};
