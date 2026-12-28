/**
 * @file cCpp.js
 * Security rules for C and C++.
 */

const LANGS = ["c", "cpp"];

module.exports = [
  {
    id: "ccpp.source.env_cli",
    kind: "source",
    category: "env_input",
    sourceType: "env_var",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["std::getenv", "getenv"],
      callOnly: true,
    },
  },
  {
    id: "ccpp.source.argv",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "identifier",
      patterns: ["argv"],
    },
  },
  {
    id: "ccpp.source.stdin",
    kind: "source",
    category: "cli_input",
    sourceType: "stdin_input",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["fgets", "gets", "scanf", "std::getline", "getline"],
      callOnly: true,
    },
  },
  {
    id: "ccpp.source.fgets_outparam",
    kind: "source",
    category: "cli_input",
    sourceType: "stdin_input",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["fgets"],
      outParamIndex: 0,
      allowBareCall: true,
    },
  },
  {
    id: "ccpp.source.std_cin",
    kind: "source",
    category: "cli_input",
    sourceType: "stdin_input",
    languages: ["cpp"],
    match: {
      nodeKind: "member",
      patterns: ["std::cin"],
    },
  },
  {
    id: "ccpp.sink.command",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["system", "popen"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "ccpp.sink.sqlite3",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["sqlite3_exec"],
      allowBareCall: true,
      sensitiveArgs: [1],
    },
  },
  {
    id: "ccpp.sink.fopen",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["fopen"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "ccpp.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["atoi", "strtol", "stoi", "stol", "std::stoi", "std::stol"],
      exactReceivers: ["std"],
      allowBareCall: true,
    },
  },
];
