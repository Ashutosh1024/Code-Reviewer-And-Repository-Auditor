/**
 * @file swift.js
 * Security rules for Swift.
 */

const LANGS = ["swift"];

module.exports = [
  {
    id: "swift.source.web_cli",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: [
        "req.query", "request.query", "req.parameters", "req.content",
        "CommandLine.arguments", "ProcessInfo.processInfo.environment",
      ],
    },
  },
  {
    id: "swift.source.readline",
    kind: "source",
    category: "cli_input",
    sourceType: "stdin_input",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["readLine"],
      callOnly: true,
    },
  },
  {
    id: "swift.sink.sql",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["execute", "query", "prepare"],
      exactReceivers: ["db", "database", "conn", "sqlite"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "swift.sink.file",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["contentsOfFile", "readFile"],
      exactReceivers: ["FileManager", "file", "nsfilemanager"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "swift.sanitizer.int",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["Int", "cleanPath"],
      allowBareCall: true,
    },
  },
];
