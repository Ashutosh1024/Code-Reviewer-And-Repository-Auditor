/**
 * @file djangoFlask.js
 * Framework rules for Flask, Django, and FastAPI.
 */

const LANGS = ["python"];

module.exports = {
  id: "python-web",
  displayName: "Flask / Django / FastAPI",
  ecosystems: ["pypi"],
  packages: ["flask", "django", "fastapi", "starlette"],
  imports: ["flask", "django", "fastapi", "starlette"],
  rules: [
    {
      id: "pyweb.entrypoint.route_handler",
      kind: "entrypoint",
      category: "web_parameter",
      sourceType: "http_request",
      framework: "python-web",
      languages: LANGS,
      match: {
        nodeKind: "entrypoint",
        decorators: ["route", "get", "post", "put", "delete", "patch", "api_view"],
        paramTypeNames: ["Request", "WebSocket"],
        taintedParamIndices: [0],
      },
    },
    {
      id: "pyweb.sink.template_ssti",
      kind: "sink",
      category: "xss",
      severity: "medium",
      cwe: "CWE-79",
      owasp: "A03:2021-Injection",
      framework: "python-web",
      languages: LANGS,
      match: {
        nodeKind: "call",
        modules: ["flask", "django.utils.safestring"],
        callees: ["render_template_string", "mark_safe"],
        allowBareCall: true,
        sensitiveArgs: [0],
      },
      remediation: "Use Jinja2/Django template files with autoescaping enabled instead of render_template_string() or mark_safe().",
    },
  ],
};
