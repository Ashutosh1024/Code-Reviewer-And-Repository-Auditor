/**
 * @file spring.js
 * Framework rules for Spring Boot / Spring MVC.
 */

const LANGS = ["java", "kotlin"];

module.exports = {
  id: "spring",
  displayName: "Spring Web / Boot",
  ecosystems: ["maven", "gradle"],
  packages: ["spring-boot-starter-web", "spring-webmvc", "org.springframework.boot", "org.springframework.web"],
  imports: ["org.springframework.web", "org.springframework.jdbc"],
  rules: [
    {
      id: "spring.entrypoint.controller_params",
      kind: "entrypoint",
      category: "web_parameter",
      sourceType: "http_parameter",
      framework: "spring",
      languages: LANGS,
      match: {
        nodeKind: "entrypoint",
        paramAnnotations: ["RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue"],
        taintedParamIndices: [],
      },
    },
    {
      id: "spring.sink.jdbctemplate",
      kind: "sink",
      category: "sql_injection",
      severity: "high",
      cwe: "CWE-89",
      owasp: "A03:2021-Injection",
      framework: "spring",
      languages: LANGS,
      supportsParameterization: true,
      match: {
        nodeKind: "call",
        callees: ["query", "queryForObject", "queryForList", "update", "execute"],
        exactReceivers: ["jdbcTemplate", "namedParameterJdbcTemplate", "jdbc"],
        sensitiveArgs: [0],
      },
      remediation: "Pass SQL with '?' placeholders and bind arguments separately in JdbcTemplate methods.",
    },
  ],
};
