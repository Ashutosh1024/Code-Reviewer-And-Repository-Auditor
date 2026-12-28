/**
 * @file rustWeb.js
 * Framework rules for Actix-web / Axum / SQLx.
 */

const LANGS = ["rust"];

module.exports = {
  id: "rust-web",
  displayName: "Rust Web (Actix / Axum / SQLx)",
  ecosystems: ["cargo"],
  packages: ["actix-web", "axum", "rocket", "sqlx"],
  imports: ["actix_web", "axum", "rocket", "sqlx"],
  rules: [
    {
      id: "rustweb.source.extractors",
      kind: "source",
      category: "web_parameter",
      sourceType: "http_input",
      framework: "rust-web",
      languages: LANGS,
      match: {
        nodeKind: "call",
        patterns: ["req.match_info().get", "query.into_inner", "path.into_inner"],
        callOnly: true,
      },
    },
    {
      id: "rustweb.sink.sqlx",
      kind: "sink",
      category: "sql_injection",
      severity: "high",
      cwe: "CWE-89",
      owasp: "A03:2021-Injection",
      framework: "rust-web",
      languages: LANGS,
      supportsParameterization: true,
      match: {
        nodeKind: "call",
        modules: ["sqlx"],
        callees: ["query", "query_as", "query_scalar"],
        exactReceivers: ["sqlx", "db", "pool"],
        sensitiveArgs: [0],
      },
      remediation: "Pass SQL literals with .bind(param) parameters rather than dynamically formatted SQL strings.",
    },
  ],
};
