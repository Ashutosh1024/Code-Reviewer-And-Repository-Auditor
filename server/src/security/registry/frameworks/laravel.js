/**
 * @file laravel.js
 * Framework rules for PHP Laravel.
 */

const LANGS = ["php"];

module.exports = {
  id: "laravel",
  displayName: "Laravel",
  ecosystems: ["composer"],
  packages: ["laravel/framework", "illuminate/http", "illuminate/database"],
  imports: ["Illuminate\\Http\\Request", "Illuminate\\Support\\Facades\\DB"],
  rules: [
    {
      id: "laravel.source.request",
      kind: "source",
      category: "web_parameter",
      sourceType: "http_parameter",
      framework: "laravel",
      languages: LANGS,
      match: {
        nodeKind: "call",
        patterns: ["$request->input", "$request->query", "$request->post", "$request->get", "request()->input"],
        callOnly: true,
      },
    },
    {
      id: "laravel.sink.db_raw",
      kind: "sink",
      category: "sql_injection",
      severity: "high",
      cwe: "CWE-89",
      owasp: "A03:2021-Injection",
      framework: "laravel",
      languages: LANGS,
      supportsParameterization: true,
      match: {
        nodeKind: "call",
        callees: ["raw", "select", "statement", "unprepared"],
        exactReceivers: ["DB"],
        sensitiveArgs: [0],
      },
      remediation: "Use Eloquent query bindings or DB::select('... WHERE id = ?', [$id]) instead of DB::raw().",
    },
  ],
};
