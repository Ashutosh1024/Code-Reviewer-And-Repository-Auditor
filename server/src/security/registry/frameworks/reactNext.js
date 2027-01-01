/**
 * @file reactNext.js
 * Framework rules for React and Next.js.
 */

const LANGS = ["javascript", "typescript", "tsx"];

module.exports = {
  id: "react-next",
  displayName: "React / Next.js",
  ecosystems: ["npm"],
  packages: ["react", "react-dom", "next"],
  imports: ["react", "react-dom", "next/server", "next/headers", "next/navigation"],
  rules: [
    {
      id: "next.source.request_apis",
      kind: "source",
      category: "web_parameter",
      sourceType: "http_input",
      framework: "react-next",
      languages: LANGS,
      match: {
        nodeKind: "call",
        patterns: [
          "cookies().get",
          "headers().get",
          "useSearchParams",
          "searchParams.get",
          "nextUrl.searchParams.get",
          "nextUrl.searchParams.getAll",
        ],
        callOnly: true,
      },
    },
    {
      id: "next.entrypoint.route_handler",
      kind: "entrypoint",
      category: "web_parameter",
      sourceType: "http_request",
      framework: "react-next",
      languages: LANGS,
      match: {
        nodeKind: "entrypoint",
        paramTypeNames: ["NextRequest", "Request"],
        taintedParamIndices: [0],
      },
    },
    {
      id: "react.sink.dangerously_set_inner_html",
      kind: "sink",
      category: "xss",
      severity: "medium",
      cwe: "CWE-79",
      owasp: "A03:2021-Injection",
      framework: "react-next",
      languages: LANGS,
      match: {
        nodeKind: "jsx_attribute",
        attributes: ["dangerouslySetInnerHTML"],
      },
      remediation: "Render values declaratively in JSX ({value}) instead of dangerouslySetInnerHTML, or sanitize with DOMPurify.",
    },
  ],
};
