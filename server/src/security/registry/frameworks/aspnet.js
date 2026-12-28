/**
 * @file aspnet.js
 * Framework rules for ASP.NET Core / Entity Framework.
 */

const LANGS = ["c_sharp"];

module.exports = {
  id: "aspnet",
  displayName: "ASP.NET Core / Entity Framework",
  ecosystems: ["nuget"],
  packages: ["Microsoft.AspNetCore", "Microsoft.EntityFrameworkCore", "Dapper"],
  imports: ["Microsoft.AspNetCore.Mvc", "Microsoft.EntityFrameworkCore"],
  rules: [
    {
      id: "aspnet.entrypoint.controller_params",
      kind: "entrypoint",
      category: "web_parameter",
      sourceType: "http_parameter",
      framework: "aspnet",
      languages: LANGS,
      match: {
        nodeKind: "entrypoint",
        paramAnnotations: ["FromQuery", "FromBody", "FromRoute", "FromHeader", "FromForm"],
        taintedParamIndices: [],
      },
    },
    {
      id: "aspnet.sink.ef_raw",
      kind: "sink",
      category: "sql_injection",
      severity: "high",
      cwe: "CWE-89",
      owasp: "A03:2021-Injection",
      framework: "aspnet",
      languages: LANGS,
      supportsParameterization: true,
      match: {
        nodeKind: "call",
        callees: ["FromSqlRaw", "ExecuteSqlRaw"],
        exactReceivers: ["db", "dbContext", "context", "Database"],
        sensitiveArgs: [0],
      },
      remediation: "Use FromSqlInterpolated() / FormattableString or parameterized queries instead of FromSqlRaw() with concatenated strings.",
    },
  ],
};
