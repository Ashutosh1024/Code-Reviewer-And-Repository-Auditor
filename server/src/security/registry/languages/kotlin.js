/**
 * @file kotlin.js
 * Security rules for Kotlin.
 */

const LANGS = ["kotlin"];

module.exports = [
  {
    id: "kt.source.web_props",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: ["call.parameters", "call.request.queryParameters"],
    },
  },
  {
    id: "kt.source.web_cli_calls",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: [
        "request.getParameter", "req.getParameter",
        "intent.getStringExtra", "readLine", "readln", "System.getenv",
      ],
      callOnly: true,
    },
  },
  {
    id: "kt.sink.sql",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["executeQuery", "executeUpdate", "execute", "rawQuery", "execSQL"],
      exactReceivers: ["stmt", "statement", "db", "conn", "connection"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "kt.sink.command",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["exec", "command"],
      exactReceivers: ["Runtime.getRuntime()", "Runtime", "runtime", "ProcessBuilder"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "kt.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["toInt", "toIntOrNull", "toLong", "toLongOrNull", "parseInt"],
      exactReceivers: ["Integer"],
      allowAnyReceiver: true,
      allowBareCall: true,
    },
  },
];
