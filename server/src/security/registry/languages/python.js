/**
 * @file python.js
 * Security rules for Python.
 */

const LANGS = ["python"];

module.exports = [
  // --- SOURCES ---
  {
    id: "py.source.http_request",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_input",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: [
        "request.args", "request.form", "request.values", "request.json",
        "request.data", "request.GET", "request.POST", "request.query_params",
      ],
    },
  },
  {
    id: "py.source.cli_argv",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: ["sys.argv"],
    },
  },
  {
    id: "py.source.stdin",
    kind: "source",
    category: "cli_input",
    sourceType: "stdin_input",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["input"],
      callOnly: true,
    },
  },

  // --- SINKS ---
  {
    id: "py.sink.sql_cursor",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      modules: ["sqlite3", "psycopg2", "pymysql", "mysql.connector", "sqlalchemy"],
      callees: ["execute", "executemany", "raw"],
      exactReceivers: ["cursor", "conn", "connection", "session", "db"],
      fallbackReceivers: ["cur", "sql_cursor"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "py.sink.os_command",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["os"],
      callees: ["system", "popen"],
      exactReceivers: ["os"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "py.sink.subprocess_shell",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["subprocess"],
      callees: ["run", "call", "check_output", "Popen", "check_call"],
      exactReceivers: ["subprocess"],
      sensitiveArgs: [0],
      argPredicates: [{ kind: "kwarg_not_false", name: "shell", requireIfNonArray: true }],
    },
  },
  {
    id: "py.sink.file_access",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["os", "shutil", "pathlib"],
      callees: ["open", "remove", "unlink", "read_text", "write_text", "copyfile"],
      exactReceivers: ["os", "shutil", "Path"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "py.sink.code_eval",
    kind: "sink",
    category: "code_injection",
    severity: "critical",
    cwe: "CWE-94",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["eval", "exec"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },

  // --- SANITIZERS ---
  {
    id: "py.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["int", "float"],
      allowBareCall: true,
    },
  },
  {
    id: "py.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      modules: ["html", "markupsafe"],
      callees: ["escape"],
      exactReceivers: ["html", "markupsafe"],
      allowBareCall: true,
    },
  },
  {
    id: "py.sanitizer.shell",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["command_injection"],
    sanitizerContext: "shell_arg",
    match: {
      nodeKind: "call",
      modules: ["shlex"],
      callees: ["quote"],
      exactReceivers: ["shlex"],
    },
  },
  {
    id: "py.sanitizer.path",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["path_traversal"],
    sanitizerContext: "path_basename",
    match: {
      nodeKind: "call",
      modules: ["os.path", "posixpath"],
      callees: ["basename", "cleanPath"],
      exactReceivers: ["os.path", "path"],
      allowBareCall: true,
    },
  },
];
