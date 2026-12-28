/**
 * @file javascript.js
 * Security rules for JavaScript, TypeScript, and TSX.
 */

const LANGS = ["javascript", "typescript", "tsx"];

module.exports = [
  // --- SOURCES ---
  {
    id: "js.source.http_request",
    kind: "source",
    category: "web_parameter",
    sourceType: "http_input",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: [
        "req.body", "req.query", "req.params", "req.headers", "req.cookies",
        "request.body", "request.query", "request.params", "request.headers",
      ],
    },
  },
  {
    id: "js.source.web_api",
    kind: "source",
    category: "web_parameter",
    sourceType: "url_search_param",
    languages: LANGS,
    match: {
      nodeKind: "call",
      patterns: ["searchParams.get", "searchParams.getAll"],
    },
  },
  {
    id: "js.source.cli_argv",
    kind: "source",
    category: "cli_input",
    sourceType: "cli_argument",
    languages: LANGS,
    match: {
      nodeKind: "member",
      patterns: ["process.argv"],
    },
  },

  // --- SINKS ---
  {
    id: "js.sink.sql_query",
    kind: "sink",
    category: "sql_injection",
    severity: "high",
    cwe: "CWE-89",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    supportsParameterization: true,
    match: {
      nodeKind: "call",
      modules: ["pg", "mysql", "mysql2", "mysql2/promise", "sqlite3", "better-sqlite3", "sequelize", "knex", "@prisma/client"],
      callees: ["query", "raw", "$queryRaw", "execute", "rawQuery", "execSql", "execSQL", "prepare", "all", "get", "run"],
      exactReceivers: [
        "db", "client", "connection", "conn", "pool", "sequelize", "knex",
        "prisma", "database", "sql", "sqlite", "stmt",
      ],
      fallbackReceivers: ["mysql", "postgres", "pg", "dbClient", "dbConn", "sqlClient", "repoDb"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "js.sink.command_exec",
    kind: "sink",
    category: "command_injection",
    severity: "critical",
    cwe: "CWE-78",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["child_process", "node:child_process"],
      callees: ["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"],
      exactReceivers: ["child_process"],
      fallbackReceivers: ["cp", "processRunner"],
      sensitiveArgs: [0, 1],
    },
  },
  {
    id: "js.sink.fs_path",
    kind: "sink",
    category: "path_traversal",
    severity: "high",
    cwe: "CWE-22",
    owasp: "A01:2021-Broken Access Control",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["fs", "node:fs", "fs/promises", "node:fs/promises", "path", "node:path"],
      callees: [
        "readFile", "readFileSync", "writeFile", "writeFileSync",
        "createReadStream", "createWriteStream", "unlink", "unlinkSync", "open", "rm",
      ],
      exactReceivers: ["fs", "fsPromises", "promises"],
      fallbackReceivers: ["fileSystem", "file", "files"],
      sensitiveArgs: [0],
    },
  },
  {
    id: "js.sink.code_eval",
    kind: "sink",
    category: "code_injection",
    severity: "critical",
    cwe: "CWE-94",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      modules: ["vm", "node:vm"],
      callees: ["eval", "Function", "runInContext", "runInThisContext"],
      exactReceivers: ["vm"],
      allowBareCall: true,
      sensitiveArgs: [0],
    },
  },
  {
    id: "js.sink.new_function",
    kind: "sink",
    category: "code_injection",
    severity: "critical",
    cwe: "CWE-94",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "new",
      callees: ["Function"],
      sensitiveArgs: "all",
    },
  },
  {
    id: "js.sink.xss_response",
    kind: "sink",
    category: "xss",
    severity: "medium",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "call",
      callees: ["send", "write", "end", "sendResponse", "render", "respond"],
      exactReceivers: ["res", "response", "document", "reply"],
      fallbackReceivers: ["writer", "httpResponse"],
      sensitiveArgs: [0, 1],
    },
  },
  {
    id: "js.sink.dom_html_assignment",
    kind: "sink",
    category: "xss",
    severity: "medium",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "property_assignment",
      properties: ["innerHTML", "outerHTML"],
      excludeProperties: ["textContent", "innerText"],
    },
    remediation: "Assign untrusted text to element.textContent instead of innerHTML/outerHTML, or escape HTML cleanly.",
  },
  {
    id: "js.sink.jsx_dangerous_html",
    kind: "sink",
    category: "xss",
    severity: "medium",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    languages: ["typescript", "tsx", "javascript"],
    match: {
      nodeKind: "jsx_attribute",
      attributes: ["dangerouslySetInnerHTML"],
    },
    remediation: "Avoid dangerouslySetInnerHTML with untrusted data or sanitize HTML via DOMPurify before rendering.",
  },
  {
    id: "js.sink.html_template_return",
    kind: "sink",
    category: "xss",
    severity: "medium",
    confidence: "potential",
    cwe: "CWE-79",
    owasp: "A03:2021-Injection",
    languages: LANGS,
    match: {
      nodeKind: "template_return",
    },
    remediation:
      "HTML returned from helper functions must be escaped before insertion into the DOM or HTTP response.",
  },

  // --- SANITIZERS ---
  {
    id: "js.sanitizer.numeric",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["sql_injection", "command_injection", "path_traversal", "code_injection", "xss"],
    sanitizerContext: "numeric",
    match: {
      nodeKind: "call",
      callees: ["parseInt", "parseFloat", "Number", "floor", "round", "trunc"],
      exactReceivers: ["Math", "Number"],
      allowBareCall: true,
      excludeFullNames: ["JSON.parse"],
    },
  },
  {
    id: "js.sanitizer.path",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["path_traversal"],
    sanitizerContext: "path_basename",
    match: {
      nodeKind: "call",
      modules: ["path", "node:path"],
      callees: ["basename", "sanitizeFilename", "cleanPath"],
      exactReceivers: ["path"],
      allowBareCall: true,
    },
  },
  {
    id: "js.sanitizer.html",
    kind: "sanitizer",
    languages: LANGS,
    neutralizes: ["xss"],
    sanitizerContext: "html_escape",
    match: {
      nodeKind: "call",
      modules: ["dompurify", "escape-html", "he", "xss"],
      callees: ["escapeHtml", "escape", "sanitize"],
      exactReceivers: ["DOMPurify", "he", "validator"],
      allowBareCall: true,
    },
  },
];
