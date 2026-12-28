/**
 * @file baseCategories.js
 * Canonical security vulnerability category metadata (CWE, OWASP 2021, severity, and remediation).
 */

const CATEGORY_METADATA = {
  sql_injection: {
    category: "sql_injection",
    staticRuleId: "SEC-SQL-INJECTION",
    defaultSeverity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    title: "SQL Injection Vulnerability",
    remediation:
      "Use parameterized queries or prepared statements instead of string concatenation or template interpolation.",
  },
  command_injection: {
    category: "command_injection",
    staticRuleId: "SEC-COMMAND-INJECTION",
    defaultSeverity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    title: "OS Command Injection Vulnerability",
    remediation:
      "Avoid invoking system shells with user input; pass fixed executables and discrete argument arrays without shell=True.",
  },
  path_traversal: {
    category: "path_traversal",
    staticRuleId: "SEC-PATH-TRAVERSAL",
    defaultSeverity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    title: "Path Traversal / Arbitrary File Access",
    remediation:
      "Normalize filenames (e.g., path.basename), reject '..' segments, and verify path.resolve(target) remains within an allowlisted base directory.",
  },
  code_injection: {
    category: "code_injection",
    staticRuleId: "SEC-CODE-INJECTION",
    defaultSeverity: "critical",
    cwe: "CWE-94",
    owasp: "A03:2021-Injection",
    title: "Dynamic Code Evaluation Vulnerability",
    remediation:
      "Avoid eval(), new Function(), and dynamic VM execution with untrusted input; use safe data parsers such as JSON.parse().",
  },
  xss: {
    category: "xss",
    staticRuleId: "SEC-XSS",
    defaultSeverity: "medium",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    title: "Cross-Site Scripting (XSS) Vulnerability",
    remediation:
      "Use safe text bindings (e.g., textContent) or context-appropriate HTML escaping before rendering untrusted data.",
  },
};

function getCategoryMetadata(category) {
  return CATEGORY_METADATA[category] || {
    category: category || "unknown",
    staticRuleId: "SEC-SQL-INJECTION",
    defaultSeverity: "medium",
    cwe: "CWE-20",
    owasp: "A03:2021-Injection",
    title: "Security Taint Finding",
    remediation: "Validate and sanitize untrusted input before passing it to sensitive operations.",
  };
}

module.exports = {
  CATEGORY_METADATA,
  getCategoryMetadata,
};
