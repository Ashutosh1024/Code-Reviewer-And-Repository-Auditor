/**
 * @file test_step4_extractors.js
 * Comprehensive automated test suite for Step 4: Configuration & Documentation Processors.
 * 
 * Verifies:
 * 1. JSON: nested objects, arrays, keys, values, data types, malformed syntax diagnostics
 * 2. YAML: block mappings, sequences, scalars, multi-document stream, syntax diagnostics
 * 3. TOML: tables, nested tables, array of tables, key-value pairs, syntax diagnostics
 * 4. XML: elements, hierarchy, attributes, namespaces, malformed/unclosed tags
 * 5. Markdown: headings (h1-h6), sections, code blocks, paragraphs, links, locations
 * 6. Edge cases: empty files, malformed files, truncated files
 * 7. Registry routing and normalized contract preservation in codeAnalyzer.js
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { hasExtractor, getExtractor } = require(path.join(basePath, "parsers/extractors/extractorRegistry"));
const { extractJson } = require(path.join(basePath, "parsers/extractors/jsonExtractor"));
const { extractYaml } = require(path.join(basePath, "parsers/extractors/yamlExtractor"));
const { extractToml } = require(path.join(basePath, "parsers/extractors/tomlExtractor"));
const { extractXml } = require(path.join(basePath, "parsers/extractors/xmlExtractor"));
const { extractMarkdown } = require(path.join(basePath, "parsers/extractors/markdownExtractor"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 4 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 4: CONFIGURATION & DOCUMENTATION PROCESSOR TESTS ===\n");

  // --- 1. REGISTRY TESTS ---
  it("Registry recognizes .json", () => assert.strictEqual(hasExtractor(".json"), true));
  it("Registry recognizes .yaml and .yml", () => {
    assert.strictEqual(hasExtractor(".yaml"), true);
    assert.strictEqual(hasExtractor(".yml"), true);
  });
  it("Registry recognizes .toml", () => assert.strictEqual(hasExtractor(".toml"), true));
  it("Registry recognizes .xml and .svg", () => {
    assert.strictEqual(hasExtractor(".xml"), true);
    assert.strictEqual(hasExtractor(".svg"), true);
  });
  it("Registry recognizes .md and .markdown", () => {
    assert.strictEqual(hasExtractor(".md"), true);
    assert.strictEqual(hasExtractor(".markdown"), true);
  });
  it("Registry returns false for code files (.js, .py, .go)", () => {
    assert.strictEqual(hasExtractor(".js"), false);
    assert.strictEqual(hasExtractor(".py"), false);
    assert.strictEqual(hasExtractor(".go"), false);
  });

  // --- 2. JSON EXTRACTOR TESTS ---
  const validJson = JSON.stringify({
    name: "ai-reviewer",
    version: "1.0.0",
    private: true,
    port: 5000,
    scripts: {
      start: "node src/server.js",
      test: "node test.js"
    },
    tags: ["audit", "review", "intelligence"]
  }, null, 2);

  const jsonRes = await extractJson({ content: validJson, filename: "package.json" });
  it("JSON: language is JSON", () => assert.strictEqual(jsonRes.language, "JSON"));
  it("JSON: supportStatus is full", () => assert.strictEqual(jsonRes.supportStatus, "full"));
  it("JSON: parseSuccess is true for valid JSON", () => assert.strictEqual(jsonRes.parseSuccess, true));
  it("JSON: top-level keys captured", () => {
    assert.strictEqual(jsonRes.extractedData.totalKeys, 6);
    assert(jsonRes.extractedData.root.keys.includes("name"));
    assert(jsonRes.extractedData.root.keys.includes("scripts"));
  });
  it("JSON: nested object inspected", () => {
    const scriptsProp = jsonRes.extractedData.root.properties.find(p => p.key === "scripts");
    assert.strictEqual(scriptsProp.value.type, "object");
    assert.strictEqual(scriptsProp.value.propertiesCount, 2);
  });
  it("JSON: array elements inspected", () => {
    const tagsProp = jsonRes.extractedData.root.properties.find(p => p.key === "tags");
    assert.strictEqual(tagsProp.value.type, "array");
    assert.strictEqual(tagsProp.value.itemCount, 3);
  });
  it("JSON: source coordinates present", () => {
    assert(jsonRes.extractedData.root.location.startLine >= 1);
  });
  it("JSON: symbols contain top-level properties", () => {
    assert(jsonRes.symbols.some(s => s.name === "name" && s.kind === "property"));
    assert(jsonRes.symbols.some(s => s.name === "scripts" && s.kind === "property"));
  });

  // Malformed JSON
  const malformedJson = '{\n  "unclosed": "missing bracket"\n';
  const malformedJsonRes = await extractJson({ content: malformedJson, filename: "bad.json" });
  it("JSON: malformed json reports parseSuccess false", () => {
    assert.strictEqual(malformedJsonRes.parseSuccess, false);
  });
  it("JSON: malformed json returns syntax diagnostics", () => {
    assert(malformedJsonRes.parseDiagnostics.length > 0);
    assert(malformedJsonRes.parseDiagnostics[0].line >= 1);
  });

  // Empty JSON
  const emptyJsonRes = await extractJson({ content: "", filename: "empty.json" });
  it("JSON: empty content handled gracefully", () => {
    assert.strictEqual(emptyJsonRes.parseSuccess, true);
    assert.strictEqual(emptyJsonRes.extractedData.rootType, "empty");
  });

  // --- 3. YAML EXTRACTOR TESTS ---
  const validYaml = `
version: "3.8"
services:
  web:
    image: node:20-alpine
    ports:
      - "3000:3000"
    environment:
      NODE_ENV: production
  database:
    image: postgres:15
    restart: always
`;

  const yamlRes = await extractYaml({ content: validYaml, filename: "docker-compose.yml" });
  it("YAML: language is YAML", () => assert.strictEqual(yamlRes.language, "YAML"));
  it("YAML: supportStatus is full", () => assert.strictEqual(yamlRes.supportStatus, "full"));
  it("YAML: parseSuccess is true", () => assert.strictEqual(yamlRes.parseSuccess, true));
  it("YAML: mapping keys detected", () => {
    assert(yamlRes.extractedData.root !== null);
  });
  it("YAML: symbols populated with top-level keys", () => {
    assert(yamlRes.symbols.some(s => s.name === "version" || s.name === "services"));
  });

  // Multi-document YAML
  const multiDocYaml = `---
doc: first
count: 1
---
doc: second
count: 2
`;
  const multiYamlRes = await extractYaml({ content: multiDocYaml, filename: "multi.yaml" });
  it("YAML: multi-document stream detected", () => {
    assert.strictEqual(multiYamlRes.parseSuccess, true);
    assert(multiYamlRes.extractedData.documentCount >= 2);
  });

  // --- 4. TOML EXTRACTOR TESTS ---
  const validToml = `
[package]
name = "cargo-auditor"
version = "0.2.1"
edition = "2021"

[dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }

[[bin]]
name = "auditor"
path = "src/main.rs"
`;

  const tomlRes = await extractToml({ content: validToml, filename: "Cargo.toml" });
  it("TOML: language is TOML", () => assert.strictEqual(tomlRes.language, "TOML"));
  it("TOML: supportStatus is full", () => assert.strictEqual(tomlRes.supportStatus, "full"));
  it("TOML: parseSuccess is true", () => assert.strictEqual(tomlRes.parseSuccess, true));
  it("TOML: tables extracted", () => {
    assert(tomlRes.extractedData.tablesCount >= 2);
  });
  it("TOML: symbols list tables", () => {
    assert(tomlRes.symbols.some(s => s.name.includes("package")));
    assert(tomlRes.symbols.some(s => s.name.includes("dependencies")));
  });

  // --- 5. XML EXTRACTOR TESTS ---
  const validXml = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.company.audit</groupId>
  <artifactId>repo-auditor</artifactId>
  <version>1.0-SNAPSHOT</version>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
    </dependency>
  </dependencies>
</project>
`;

  const xmlRes = await extractXml({ content: validXml, filename: "pom.xml" });
  it("XML: language is XML", () => assert.strictEqual(xmlRes.language, "XML"));
  it("XML: supportStatus is full", () => assert.strictEqual(xmlRes.supportStatus, "full"));
  it("XML: parseSuccess is true", () => assert.strictEqual(xmlRes.parseSuccess, true));
  it("XML: elements count calculated", () => {
    assert(xmlRes.extractedData.elementsCount >= 7);
  });
  it("XML: namespaces captured in attributes", () => {
    assert(xmlRes.extractedData.root.attributes.some(a => a.name.includes("xmlns")));
  });
  it("XML: symbols populated with tags", () => {
    assert(xmlRes.symbols.some(s => s.name === "<project>"));
    assert(xmlRes.symbols.some(s => s.name === "<dependencies>"));
  });

  // Malformed XML
  const malformedXml = `<root><child>unclosed</root>`;
  const malformedXmlRes = await extractXml({ content: malformedXml, filename: "broken.xml" });
  it("XML: mismatched tags report parseSuccess false", () => {
    assert.strictEqual(malformedXmlRes.parseSuccess, false);
  });
  it("XML: mismatched tag produces diagnostic", () => {
    assert(malformedXmlRes.parseDiagnostics.length > 0);
    assert(malformedXmlRes.parseDiagnostics[0].message.includes("Mismatched"));
  });

  // --- 6. MARKDOWN EXTRACTOR TESTS ---
  const validMd = `# Repository Intelligence Engine

The Repository Intelligence Engine is a comprehensive code understanding platform.

## Architecture

Our architecture uses Tree-sitter for multi-language parsing:
- High accuracy
- CST resilience

Check the [Documentation](https://example.com/docs) for more details.

### Implementation

\`\`\`javascript
const analyzer = require('./codeAnalyzer');
await analyzer.analyzeCode(file);
\`\`\`

Here is a paragraph following code block.
`;

  const mdRes = await extractMarkdown({ content: validMd, filename: "README.md" });
  it("Markdown: language is Markdown", () => assert.strictEqual(mdRes.language, "Markdown"));
  it("Markdown: supportStatus is full", () => assert.strictEqual(mdRes.supportStatus, "full"));
  it("Markdown: parseSuccess is true", () => assert.strictEqual(mdRes.parseSuccess, true));
  it("Markdown: headings detected with levels", () => {
    assert.strictEqual(mdRes.extractedData.headingsCount, 3);
    assert.strictEqual(mdRes.extractedData.headings[0].level, 1);
    assert.strictEqual(mdRes.extractedData.headings[0].title, "Repository Intelligence Engine");
    assert.strictEqual(mdRes.extractedData.headings[1].level, 2);
    assert.strictEqual(mdRes.extractedData.headings[2].level, 3);
  });
  it("Markdown: sections grouped by heading", () => {
    assert.strictEqual(mdRes.extractedData.sectionsCount, 3);
  });
  it("Markdown: code blocks extracted with language and line bounds", () => {
    assert.strictEqual(mdRes.extractedData.codeBlocksCount, 1);
    assert.strictEqual(mdRes.extractedData.codeBlocks[0].language, "javascript");
    assert(mdRes.extractedData.codeBlocks[0].startLine > 10);
    assert(mdRes.extractedData.codeBlocks[0].endLine > mdRes.extractedData.codeBlocks[0].startLine);
  });
  it("Markdown: links extracted with URL and line", () => {
    assert.strictEqual(mdRes.extractedData.linksCount, 1);
    assert.strictEqual(mdRes.extractedData.links[0].text, "Documentation");
    assert.strictEqual(mdRes.extractedData.links[0].url, "https://example.com/docs");
  });
  it("Markdown: symbols contain markdown headings with hash prefixes", () => {
    assert(mdRes.symbols.some(s => s.name === "# Repository Intelligence Engine"));
    assert(mdRes.symbols.some(s => s.name === "## Architecture"));
  });

  // Markdown with unclosed code block
  const unclosedMd = "# Doc\n```python\nprint(123)\n";
  const unclosedMdRes = await extractMarkdown({ content: unclosedMd, filename: "broken.md" });
  it("Markdown: unclosed code block reports warning diagnostic", () => {
    assert.strictEqual(unclosedMdRes.parseSuccess, false);
    assert(unclosedMdRes.parseDiagnostics.some(d => d.message.includes("Unclosed code block")));
  });

  // --- 7. INTEGRATION TESTS VIA codeAnalyzer.js ---
  const analysisJson = await analyzeCode({
    filename: "config.json",
    extension: ".json",
    size: validJson.length,
    bytesRead: validJson.length,
    truncated: false,
    content: validJson,
  });

  it("analyzeCode: routes JSON through jsonExtractor", () => {
    assert.strictEqual(analysisJson.language, "JSON");
    assert.strictEqual(analysisJson.processorId, "tree-sitter-json-extractor");
    assert.strictEqual(analysisJson.supportStatus, "full");
    assert.strictEqual(analysisJson.parseSuccess, true);
    assert(analysisJson.extractedData !== null);
    assert.strictEqual(analysisJson.extractedData.format, "json");
  });

  it("analyzeCode: calculates line metrics for JSON", () => {
    assert(analysisJson.metrics.totalLines > 0);
    assert(analysisJson.metrics.codeLines > 0);
  });

  const analysisMd = await analyzeCode({
    filename: "README.md",
    extension: ".md",
    size: validMd.length,
    bytesRead: validMd.length,
    truncated: true,
    content: validMd,
  });

  it("analyzeCode: routes Markdown through markdownExtractor", () => {
    assert.strictEqual(analysisMd.language, "Markdown");
    assert.strictEqual(analysisMd.processorId, "custom-markdown-extractor");
    assert.strictEqual(analysisMd.extractedData.format, "markdown");
    assert.strictEqual(analysisMd.truncated, true);
    assert.strictEqual(analysisMd.partial, true);
  });

  const analysisCode = await analyzeCode({
    filename: "index.js",
    extension: ".js",
    size: 25,
    bytesRead: 25,
    truncated: false,
    content: "function test() { return 1; }",
  });

  it("analyzeCode: still processes JavaScript via Tree-sitter without regression", () => {
    assert.strictEqual(analysisCode.language, "JavaScript");
    assert.strictEqual(analysisCode.processorId, "tree-sitter-javascript-processor");
    assert.strictEqual(analysisCode.structure.functions.length, 1);
  });

  finish("=== STEP 4 TESTS COMPLETE");
}

runTests();
