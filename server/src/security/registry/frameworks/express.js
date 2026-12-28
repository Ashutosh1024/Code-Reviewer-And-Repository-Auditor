/**
 * @file express.js
 * Framework rules for Express, Fastify, and Koa.
 */

const LANGS = ["javascript", "typescript", "tsx"];

module.exports = {
  id: "express",
  displayName: "Express / Node Web",
  ecosystems: ["npm"],
  packages: ["express", "fastify", "koa", "@nestjs/core"],
  imports: ["express", "fastify", "koa", "@nestjs/common"],
  rules: [
    {
      id: "express.entrypoint.route_handler",
      kind: "entrypoint",
      category: "web_parameter",
      sourceType: "http_request",
      framework: "express",
      languages: LANGS,
      match: {
        nodeKind: "entrypoint",
        routeReceivers: ["app", "router", "fastify", "server"],
        routeMethods: ["get", "post", "put", "patch", "delete", "all", "use"],
        taintedParamIndices: [0],
        responseParamIndex: 1,
      },
    },
    {
      id: "express.sink.xss_response",
      kind: "sink",
      category: "xss",
      severity: "medium",
      cwe: "CWE-79",
      owasp: "A03:2021-Injection",
      framework: "express",
      languages: LANGS,
      match: {
        nodeKind: "call",
        callees: ["send", "write", "end", "render", "sendResponse", "respond"],
        exactReceivers: ["res", "response", "reply"],
        sensitiveArgs: [0, 1],
      },
      remediation: "Set explicit JSON/text content types (res.json()) or escape HTML via escapeHtml() before calling res.send() / res.render().",
    },
  ],
};
