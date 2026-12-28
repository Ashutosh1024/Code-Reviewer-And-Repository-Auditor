/**
 * @file csharp.js
 * Security rules for C#.
 */

const LANGS = ["c_sharp"];

module.exports = [
  {
    id: "cs.source.http_request",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_query",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: [
        "Request.Query", "req.Query", "request.Query",
        "Request.Form", "req.Form",
        "Request.Headers", "req.Headers",
        "Request.Cookies", "HttpContext.Request",
      ],
    },
  },
  {
    id: "cs.source.cli_stdin",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["Environment.GetCommandLineArgs", "Environment.GetEnvironmentVariable", "Console.ReadLine"],
      callOnly: true,
    },
  },
  {
    id: "cs.sink.ado_ef",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      callees: ["ExecuteReader", "ExecuteNonQuery", "ExecuteScalar", "FromSqlRaw"],
      exactReceivers: ["cmd", "command", "sqlCmd", "dbContext"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "cs.sink.sql_command_ctor",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "new",
      callees: ["SqlCommand"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "cs.sink.process_start",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["Start"],
      exactReceivers: ["Process", "process"],
      sensitiveArgs: [0, 1],
    },
  },
  {
    id: "cs.sink.file_io",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["ReadAllText", "WriteAllText"],
      exactReceivers: ["File"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "cs.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["Parse", "TryParse", "ToInt32"],
      exactReceivers: ["int", "Convert"],
    },
  },
  {
    id: "cs.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      callees: ["HtmlEncode"],
      exactReceivers: ["HttpUtility", "WebUtility"],
    },
  },
];
