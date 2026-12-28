/**
 * @file php.js
 * Security rules for PHP.
 */

const LANGS = ["php"];

module.exports = [
  {
    id: "php.source.superglobals",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_input",
    languages: LANGS,
    match: {
      nodeKind: "identifier",
      patterns: ["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"],
    },
  },
  {
    id: "php.source.request_methods",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_parameter",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["$request->input", "$request->query", "$request->get"],
      callOnly: true,
    },
  },
  {
    id: "php.sink.pdo",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["query", "prepare", "exec"],
      exactReceivers: ["$pdo", "$db", "$conn", "$stmt", "pdo", "db"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "php.sink.mysqli",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["mysqli_query"],
      allowBareCall: true,
      sensitiveArgs: [1],
    },
  },
  {
    id: "php.sink.shell",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["system", "popen", "shell_exec", "passthru", "proc_open", "exec"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "php.sink.file",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["fopen", "file_get_contents", "file_put_contents", "unlink"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "php.sink.include_lfi",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "include_expr",
    },
    remediation: "Never pass user-supplied paths to PHP include/require statements; map keys to static file paths.",
  },
  {
    id: "php.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["intval", "floatval"],
      allowBareCall: true,
    },
  },
  {
    id: "php.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      callees: ["htmlspecialchars", "htmlentities"],
      allowBareCall: true,
    },
  },
  {
    id: "php.sanitizer.shell",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["command_injection"],
    sanitizerContext: "shell_arg",
    match: {
      nodeKind: "call",
      callees: ["escapeshellarg", "escapeshellcmd"],
      allowBareCall: true,
    },
  },
  {
    id: "php.sanitizer.path",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["path_traversal"],
    sanitizerContext: "path_basename",
    match: {
      nodeKind: "call",
      callees: ["basename", "realpath"],
      allowBareCall: true,
    },
  },
];
