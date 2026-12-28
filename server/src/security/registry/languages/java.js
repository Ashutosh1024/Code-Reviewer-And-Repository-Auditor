/**
 * @file java.js
 * Security rules for Java.
 */

const LANGS = ["java"];

module.exports = [
  {
    id: "java.source.servlet",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: [
        "request.getParameter", "req.getParameter",
        "request.getHeader", "req.getHeader",
        "request.getQueryString", "req.getQueryString",
        "request.getCookies",
      ],
      callOnly: true,
    },
  },
  {
    id: "java.source.env",
    kind: "source",
    category: "env_input",
    sourceType: "env_var",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["System.getenv"],
      callOnly: true,
    },
  },
  {
    id: "java.sink.jdbc",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["executeQuery", "executeUpdate", "execute"],
      exactReceivers: ["stmt", "statement", "conn", "connection", "jdbc", "jdbcTemplate"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "java.sink.runtime_exec",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["exec", "command", "start"],
      exactReceivers: ["Runtime.getRuntime()", "Runtime", "runtime", "processBuilder", "pb"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "java.sink.files",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["readString", "readAllBytes", "writeString"],
      exactReceivers: ["Files", "files"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "java.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["parseInt", "parseLong", "parseDouble", "valueOf"],
      exactReceivers: ["Integer", "Long", "Double"],
    },
  },
  {
    id: "java.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      callees: ["htmlEscape"],
      exactReceivers: ["HtmlUtils"],
    },
  },
];
