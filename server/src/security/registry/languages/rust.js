/**
 * @file rust.js
 * Security rules for Rust.
 */

const LANGS = ["rust"];

module.exports = [
  {
    id: "rs.source.env_args",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["std::env::args", "env::args", "std::env::var", "env::var"],
    },
  },
  {
    id: "rs.source.web_req",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: ["req.query"],
    },
  },
  {
    id: "rs.source.web_stdin_calls",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["query.get", "stdin.read_line"],
      callOnly: true,
    },
  },
  {
    id: "rs.sink.sql",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["query", "execute", "raw_query"],
      exactReceivers: ["db", "conn", "pool", "client", "sqlx"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "rs.sink.command",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["new", "arg"],
      exactReceivers: ["Command", "std::process::Command"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "rs.sink.fs",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["read_to_string", "read", "write", "open"],
      exactReceivers: ["std::fs", "fs", "File"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "rs.sanitizer.path_num",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["path_traversal"],
    sanitizerContext: "path_basename",
    match: {
      nodeKind: "call",
      callees: ["cleanPath", "sanitizeFilename"],
      allowBareCall: true,
    },
  },
  {
    id: "rs.sanitizer.parse",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["parse"],
      allowAnyReceiver: true,
      excludeFullNames: ["JSON.parse"],
    },
  },
];
