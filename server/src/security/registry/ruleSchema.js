/**
 * @file ruleSchema.js
 * Validation and canonical normalization for Milestone 1 security rules.
 */

const { getCategoryMetadata } = require("./baseCategories");

const VALID_KINDS = new Set(["source", "sink", "sanitizer", "entrypoint"]);
const VALID_NODE_KINDS = new Set([
  "call",
  "member",
  "identifier",
  "property_assignment",
  "new",
  "template_return",
  "entrypoint",
  "jsx_attribute",
  "include_expr",
]);
const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const VALID_CONFIDENCES = new Set(["confirmed", "potential"]);

/**
 * Validates and normalizes a single declarative security rule.
 * Throws deterministic validation error if malformed.
 */
function validateAndNormalizeRule(rawRule) {
  if (!rawRule || typeof rawRule !== "object") {
    throw new Error("Security rule must be a non-null object.");
  }

  const { id, kind, languages, match } = rawRule;
  if (!id || typeof id !== "string" || !id.trim()) {
    throw new Error("Security rule is missing a non-empty string 'id'.");
  }
  if (!VALID_KINDS.has(kind)) {
    throw new Error(`Rule '${id}' has invalid kind '${kind}'.`);
  }
  if (!Array.isArray(languages) || languages.length === 0) {
    throw new Error(`Rule '${id}' must declare at least one target language.`);
  }
  if (!match || typeof match !== "object") {
    throw new Error(`Rule '${id}' must define a 'match' object.`);
  }

  const nodeKind = match.nodeKind || (kind === "entrypoint" ? "entrypoint" : "call");
  if (!VALID_NODE_KINDS.has(nodeKind)) {
    throw new Error(`Rule '${id}' has invalid match.nodeKind '${nodeKind}'.`);
  }

  if (kind !== "sanitizer") {
    if (!rawRule.category || typeof rawRule.category !== "string") {
      throw new Error(`Rule '${id}' (${kind}) must define 'category'.`);
    }
  } else {
    if (!Array.isArray(rawRule.neutralizes) || rawRule.neutralizes.length === 0) {
      throw new Error(`Sanitizer rule '${id}' must define non-empty 'neutralizes' categories.`);
    }
  }

  const catMeta = rawRule.category ? getCategoryMetadata(rawRule.category) : null;
  const severity = rawRule.severity || (catMeta ? catMeta.defaultSeverity : "medium");
  if (!VALID_SEVERITIES.has(severity)) {
    throw new Error(`Rule '${id}' has invalid severity '${severity}'.`);
  }

  const confidence = rawRule.confidence || "confirmed";
  if (!VALID_CONFIDENCES.has(confidence)) {
    throw new Error(`Rule '${id}' has invalid confidence '${confidence}'.`);
  }

  return {
    schemaVersion: rawRule.schemaVersion || "1.0.0",
    id: id.trim(),
    kind,
    category: rawRule.category || null,
    staticRuleId: rawRule.staticRuleId || (catMeta ? catMeta.staticRuleId : null),
    sourceType: rawRule.sourceType || null,
    severity,
    confidence,
    cwe: rawRule.cwe || (catMeta ? catMeta.cwe : null),
    owasp: rawRule.owasp || (catMeta ? catMeta.owasp : null),
    framework: rawRule.framework || null,
    languages: languages.map((l) => String(l).toLowerCase()),
    supportsParameterization: Boolean(rawRule.supportsParameterization),
    neutralizes: Array.isArray(rawRule.neutralizes) ? [...rawRule.neutralizes] : [],
    sanitizerContext: rawRule.sanitizerContext || null,
    remediation: rawRule.remediation || (catMeta ? catMeta.remediation : null),
    priority: Number.isFinite(rawRule.priority) ? rawRule.priority : (rawRule.framework ? 200 : 100),
    match: {
      nodeKind,
      patterns: Array.isArray(match.patterns) ? [...match.patterns] : [],
      callOnly: Boolean(match.callOnly),
      outParamIndex: Number.isInteger(match.outParamIndex) ? match.outParamIndex : null,
      modules: Array.isArray(match.modules) ? [...match.modules] : [],
      callees: Array.isArray(match.callees) ? [...match.callees] : [],
      exactReceivers: Array.isArray(match.exactReceivers) ? [...match.exactReceivers] : null,
      fallbackReceivers: Array.isArray(match.fallbackReceivers) ? [...match.fallbackReceivers] : null,
      allowBareCall: Boolean(match.allowBareCall),
      allowAnyReceiver: Boolean(match.allowAnyReceiver),
      sensitiveArgs: Array.isArray(match.sensitiveArgs)
        ? [...match.sensitiveArgs]
        : (match.sensitiveArgs === "all" ? "all" : [Number.isInteger(match.sensitiveArgIndex) ? match.sensitiveArgIndex : 0]),
      argPredicates: Array.isArray(match.argPredicates) ? [...match.argPredicates] : [],
      properties: Array.isArray(match.properties) ? [...match.properties] : [],
      excludeProperties: Array.isArray(match.excludeProperties) ? [...match.excludeProperties] : [],
      excludeFullNames: Array.isArray(match.excludeFullNames) ? [...match.excludeFullNames] : [],
      // Entrypoint specific
      routeReceivers: Array.isArray(match.routeReceivers) ? [...match.routeReceivers] : [],
      routeMethods: Array.isArray(match.routeMethods) ? [...match.routeMethods] : [],
      decorators: Array.isArray(match.decorators) ? [...match.decorators] : [],
      taintedParamIndices: Array.isArray(match.taintedParamIndices) ? [...match.taintedParamIndices] : [0],
      responseParamIndex: Number.isInteger(match.responseParamIndex) ? match.responseParamIndex : null,
      paramTypeNames: Array.isArray(match.paramTypeNames) ? [...match.paramTypeNames] : [],
      paramAnnotations: Array.isArray(match.paramAnnotations) ? [...match.paramAnnotations] : [],
      // HTML / JSX template specific
      attributes: Array.isArray(match.attributes) ? [...match.attributes] : [],
    },
  };
}

module.exports = {
  VALID_KINDS,
  VALID_NODE_KINDS,
  validateAndNormalizeRule,
};
