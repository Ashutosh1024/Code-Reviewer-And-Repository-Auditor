/**
 * @file goWeb.js
 * Framework rules for Go Gin / Echo / Fiber / GORM.
 */

const LANGS = ["go"];

module.exports = {
  id: "go-web",
  displayName: "Go Web (Gin / Echo / Fiber / GORM)",
  ecosystems: ["go"],
  packages: ["github.com/gin-gonic/gin", "github.com/labstack/echo", "github.com/gofiber/fiber", "gorm.io/gorm"],
  imports: ["github.com/gin-gonic/gin", "github.com/labstack/echo", "github.com/gofiber/fiber", "gorm.io/gorm"],
  rules: [
    {
      id: "goweb.source.context",
      kind: "source",
      category: "web_parameter",
      sourceType: "http_input",
      framework: "go-web",
      languages: LANGS,
      match: {
        nodeKind: "call",
        patterns: ["c.Query", "c.Param", "c.PostForm", "c.QueryParam", "ctx.Query", "ctx.Params"],
        callOnly: true,
      },
    },
    {
      id: "goweb.sink.gorm_raw",
      kind: "sink",
      category: "sql_injection",
      severity: "high",
      cwe: "CWE-89",
      owasp: "A03:2021-Injection",
      framework: "go-web",
      languages: LANGS,
      supportsParameterization: true,
      match: {
        nodeKind: "call",
        callees: ["Raw", "Exec", "Where"],
        exactReceivers: ["db", "gorm", "tx"],
        sensitiveArgs: [0],
      },
      remediation: "Use GORM parameterized placeholders (db.Where('name = ?', input)) instead of string concatenation.",
    },
  ],
};
