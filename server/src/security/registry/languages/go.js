/**
 * @file go.js
 * Security rules for Go.
 */

const LANGS = ["go"];

module.exports = [
  {
    id: "go.source.http_query",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: [
        "r.URL.Query", "req.URL.Query", "r.FormValue", "req.FormValue",
        "r.PostFormValue", "r.Header.Get", "req.Header.Get", "c.Query", "c.Param",
      ],
    },
  },
  {
    id: "go.source.os_args",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: ["os.Args"],
    },
  },
  {
    id: "go.source.os_getenv",
    kind: "source",
    category: "env_input",
    sourceType: "env_var",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["os.Getenv"],
      callOnly: true,
    },
  },
  {
    id: "go.sink.sql",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      modules: ["database/sql", "github.com/jmoiron/sqlx"],
      callees: ["Query", "QueryRow", "Exec", "QueryContext", "ExecContext"],
      exactReceivers: ["db", "tx", "conn", "sqlx"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "go.sink.exec_command",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["os/exec"],
      callees: ["Command", "CommandContext"],
      exactReceivers: ["exec"],
      sensitiveArgs: [0, 1],
    },
  },
  {
    id: "go.sink.file_read",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["os", "io/ioutil"],
      callees: ["ReadFile", "WriteFile", "Open", "Remove"],
      exactReceivers: ["os", "ioutil"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "go.sink.http_write",
    kind: "sink",
    category: "xss",
    severity: "medium",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["WriteString", "Write"],
      exactReceivers: ["w", "writer"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "go.sanitizer.strconv",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      modules: ["strconv"],
      callees: ["Atoi", "ParseInt"],
      exactReceivers: ["strconv"],
    },
  },
  {
    id: "go.sanitizer.filepath",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["path_traversal"],
    sanitizerContext: "path_basename",
    match: {
      nodeKind: "call",
      modules: ["path/filepath"],
      callees: ["Base", "Clean"],
      exactReceivers: ["filepath"],
    },
  },
  {
    id: "go.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      modules: ["html"],
      callees: ["EscapeString"],
      exactReceivers: ["html"],
    },
  },
];
