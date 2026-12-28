# Parser & Extraction Foundation: Detailed Implementation Plan

> **Document Status:** Pre-Implementation Specification & Architecture Blueprint  
> **Target System:** AI Code Reviewer & Repository Auditor — Repository Intelligence Engine  
> **Last Updated:** 2026-11-28  

---

## 1. Overall Architectural Direction & Format Taxonomy

The Repository Intelligence Engine must handle heterogeneous software repositories without attempting to force every file through a single monolithic parsing mechanism. Different categories of files serve fundamentally different roles in a codebase and require distinct processing pipelines:

```
                              Raw Repository File
                                      │
                         [Format & Type Classifier]
                                      │
     ┌────────────────┬───────────────┼───────────────┬────────────────┐
     ▼                ▼               ▼               ▼                ▼
[Source Code]   [Web / Markup]  [Config & Data] [Documentation] [Infra & Manifests]
  AST / CST       DOM / Tokens     Structured      Block/Outline   Entities/Deps
  Extraction      Extraction       KV / Trees      Extraction      Extraction
 (Tree-sitter)   (Tree-sitter)    (Native JSON/   (Markdown AST)   (Specialized
                                   YAML/TOML)                       Processors)
```

### Format Taxonomy & Target Coverage Matrix

| Category | Formats / Languages | Primary Role in Repository | Required Processing Method | Target Processor |
| :--- | :--- | :--- | :--- | :--- |
| **Compiled & Systems Languages** | C, C++, C#, Go, Rust, Java, Kotlin, Swift | Core business logic, backend services, high-performance engines | Error-tolerant Concrete Syntax Tree (CST) parsing, symbol table extraction, import/package identification | Tree-sitter WASM (`tree-sitter-c`, `cpp`, `c-sharp`, `go`, `rust`, `java`) |
| **Scripting & Dynamic Languages** | JavaScript, TypeScript, Python, Ruby, PHP | Web services, APIs, scripts, frontend logic | AST/CST parsing, function/class/method identification, multi-line import resolution, export tracking | Tree-sitter WASM + optional specialized tools (Babel / Python `ast`) |
| **Web & Template Technologies** | HTML, CSS, JSX, TSX | Frontend presentation, component hierarchies | Component boundary extraction, style token extraction, template binding analysis | Tree-sitter WASM (`html`, `css`, `javascript`, `tsx`) |
| **Database & Schema** | SQL (`.sql`), Prisma (`.prisma`), GraphQL (`.graphql`) | Persistence schema, queries, data contracts | Schema entity extraction (tables, columns, indexes, foreign keys, mutations) | Tree-sitter SQL / specialized schema regex/token extractors |
| **Configuration & Structured Data** | JSON, JSON5, YAML, TOML, XML, INI | Application settings, environment configs, routing | Native structured parsing into key-value hierarchies with line mapping | Native parsers (`JSON.parse`, `yaml`, `@iarna/toml`, `fast-xml-parser`) |
| **Documentation & Rich Text** | Markdown (`.md`, `.mdx`), Plain Text (`.txt`) | Architecture docs, developer guides, release notes | Document block extraction (headers, code snippets, lists, links) | CommonMark / `micromark` AST extractor |
| **Infrastructure & CI/CD** | Dockerfile, docker-compose, GitHub Actions (`.github/workflows`), Makefile, Shell (`.sh`) | Containerization, deployment topology, automation pipelines | Step/stage extraction, environment variables, base image identification, exposed ports | Tree-sitter Bash/Dockerfile / YAML extractor |
| **Dependency Manifests** | `package.json`, `requirements.txt`, `Pipfile`, `go.mod`, `pom.xml`, `Cargo.toml` | Third-party supply chain and package dependencies | Direct package & version extraction for CVE / SCA vulnerability matching | Specialized manifest parsers |

---

## 2. Parser & Extractor Architecture

### Responsibility & Design Principles
- **Separation of Concerns:** The registry routes files to processors; it contains zero parsing logic.
- **Lightweight Lookup:** Uses a direct Map lookup by normalized file extension (`.ts`, `.py`, `.json`). If multiple formats share an extension (or for extensionless files like `Dockerfile`), a lightweight secondary content inspector checks the filename or initial buffer.
- **Strict Isolation:** Code parsers, configuration extractors, and document processors run in isolated modules. A failure in one parser cannot affect any other file or parser.
- **Safe Fallback:** Any unrecognized or unsupported format falls back to a generic extractor that provides line metrics (SLOC, blanks, total lines) and marks `languageSupported: false`.

```
                    ┌─────────────────────────────────┐
                    │     codeAnalyzer Orchestrator   │
                    └────────────────┬────────────────┘
                                     │
                             Requests Processor
                                     │
                                     ▼
                    ┌─────────────────────────────────┐
                    │    Parser / Extractor Registry  │
                    └────────────────┬────────────────┘
                                     │
           ┌─────────────────────────┼─────────────────────────┐
           ▼                         ▼                         ▼
┌────────────────────┐    ┌────────────────────┐    ┌────────────────────┐
│   Code Processor   │    │  Config Extractor  │    │  Fallback Extractor│
│ (Tree-sitter/Babel)│    │   (JSON/YAML/etc)  │    │   (Generic Lines)  │
└────────────────────┘    └────────────────────┘    └────────────────────┘
```

### Processor Contract Interface

Every processor implements a uniform asynchronous method:

```typescript
interface FileProcessor {
  id: string;                      // e.g. "tree-sitter-javascript", "json-extractor"
  supportedExtensions: string[];   // e.g. [".js", ".jsx", ".mjs"]
  category: "code" | "config" | "document" | "data" | "fallback";

  process(context: ProcessingContext): Promise<ProcessorResult>;
}

interface ProcessingContext {
  filename: string;                // UUID-based disk filename
  originalName: string;            // Original relative path / filename
  extension: string;               // Normalized lower-case extension (.ts)
  content: string;                 // Text content (capped at 1 MB safety limit)
  size: number;                    // Full file byte size
  bytesRead: number;               // Bytes read before truncation
  truncated: boolean;              // True if content was capped
}
```

---

## 3. Evaluation of Tree-sitter as the Common Syntax Foundation

### Overview & Capabilities
Tree-sitter is a parser generator tool and an incremental parsing library. For web and server-side JavaScript applications, `web-tree-sitter` compiles Tree-sitter's C runtime into WebAssembly (WASM), allowing language grammars compiled to `.wasm` binaries to execute within Node.js without native C++ compilation (`node-gyp`).

### Detailed Evaluation Matrix

| Dimension | Assessment & Findings |
| :--- | :--- |
| **Language Coverage** | 40+ official and community grammars covering C, C++, C#, Java, Go, Rust, Python, JavaScript, TypeScript, Ruby, PHP, Kotlin, Swift, SQL, Bash, and Dockerfile. |
| **Licensing** | Tree-sitter core and official grammars (GitHub/tree-sitter) are licensed under permissive **MIT**. Completely safe for commercial and open-source embedding. |
| **WASM vs. Native Bindings** | **WASM (`web-tree-sitter`) is strongly recommended.** Native node bindings require Visual C++ on Windows and build tools on Linux/macOS, causing chronic deployment failures. WASM runs identically across all operating systems. |
| **Runtime Compatibility** | `web-tree-sitter` runs inside Node.js 18, 20, and 26. Memory is managed in the WASM heap; nodes are garbage collected when the AST tree is deleted. |
| **Performance & Memory** | Typical parse times are **1 to 5 milliseconds** per source file. Incremental re-parsing takes sub-millisecond times. Memory overhead is low (~2–10 MB per active parser instance). |
| **Error-Tolerant Parsing** | **Industry-leading.** Unlike traditional compilers that throw fatal syntax errors on the first unexpected token, Tree-sitter creates an error node (`(ERROR)`) and continues parsing the remainder of the file, preserving all valid surrounding symbols. |
| **Source Location Extraction** | Every CST node provides exact byte offsets, 1-based start/end line numbers, and 0-based column numbers (`node.startPosition.row`, `node.startPosition.column`). |
| **Critical Semantic Limitations** | **Tree-sitter does NOT provide semantic analysis.** It cannot resolve types across files, determine what interface a class implements if declared in another module, resolve inheritance across imports, or determine whether a function call is local or imported without separate symbol resolution logic. |

### Evaluation of Specialized Augmentation Tools

| Specialized Tool | Language Target | Capability Beyond Tree-sitter | Recommendation & Justification |
| :--- | :--- | :--- | :--- |
| **`@babel/parser`** | JS, JSX, TS, TSX | Rich ESTree-compliant AST with explicit Babel visitor ecosystem, full TypeScript type parameter representation, and zero WASM file-loading boilerplate. | **Recommended for JS/TS Stage 1.** Extremely mature in Node.js, zero native binaries, parses multiline imports, decorators, and modern TS syntax cleanly. |
| **Python stdlib `ast`** | Python (`.py`) | 100% specification-exact AST matching host Python 3.11+ runtime; native AST node categorization. | **Recommended as Optional Subprocess.** Best fidelity, but must be wrapped in timeout/failure guards so the backend never depends strictly on Python. |
| **Native JSON/YAML** | `.json`, `.yaml`, `.yml` | Tree-sitter syntax trees for JSON are needlessly heavy. Direct JSON/YAML parsers extract native objects and keys with minimal overhead. | **Recommended.** Use standard Node.js parsers for configuration formats. |
| **LSP / SCIP Indexers** | C++, Java, Go, Rust | True compiler-level type checking, cross-file Go-to-Definition, and full symbol graphs. | **Defer to Future Semantic Milestone.** Requires installing full language toolchains (JDK, Go, Rustc) inside host containers. Excessive for syntax foundation. |

---

## 4. Normalized Analysis Output Contract

Every processor in the system returns an object adhering to this schema. Downstream consumers (the CodeViewer UI, future dependency graph engines, SAST linters, and vector chunkers) interact exclusively with this normalized contract.

### Contract Schema Definition

```typescript
interface NormalizedAnalysisResult {
  // 1. File Identity & Processing Metadata
  filename: string;                // Storage UUID
  originalPath: string;            // Relative repo path (e.g. "src/auth/jwt.ts")
  extension: string;               // Normalized extension (.ts)
  fileType: "code" | "config" | "document" | "data" | "unknown";
  language: string;                // Formal name ("TypeScript", "Python", "JSON", "Plain Text")
  languageSupported: boolean;      // True if a specialized code/format parser processed it
  processorId: string;             // Identifier of the processor that executed

  // 2. Execution Status & Diagnostics
  parseSuccess: boolean;           // True if parsing completed without fatal parse errors
  parseDiagnostics: Array<{
    severity: "error" | "warning" | "info";
    message: string;
    line?: number;
    column?: number;
  }>;

  // 3. Safety & Truncation Metadata
  size: number;                    // Total disk byte size
  bytesRead: number;               // Bytes processed (e.g. 1048576 if truncated)
  truncated: boolean;              // True if file exceeded 1 MB safety ceiling
  partial: boolean;                // True if analysis reflects only partial file

  // 4. Independent Line Metrics
  metrics: {
    totalLines: number;
    blankLines: number;
    commentLines: number;
    codeLines: number;             // SLOC (totalLines - blankLines - commentLines)
  };

  // 5. Code Structural Entities (Empty arrays for non-code files)
  structure: {
    imports: Array<{
      source: string;              // Module specifier or path (e.g. "react", "./utils")
      importedSymbols: string[];   // ["useState", "useEffect"]
      isExternal: boolean;         // True for packages, false for relative/local files
      line: number;                // 1-based start line
      importType: string;          // "es_import", "commonjs", "python_from", "python_import"
    }>;
    functions: Array<{
      name: string;                // Function / method identifier
      line: number;                // 1-based start line
      endLine?: number;            // 1-based end line
      isAsync: boolean;
      isExported: boolean;
      kind: "function" | "arrow" | "method";
    }>;
    classes: Array<{
      name: string;                // Class identifier
      line: number;
      endLine?: number;
      isExported: boolean;
      extends: string | null;      // Superclass name
    }>;
    exports: Array<{
      name: string;                // Exported identifier
      line: number;
      isDefault: boolean;
    }>;
  };

  // 6. Non-Code Extracted Content (null for code files)
  extractedData?: {
    keys?: string[];               // Top-level configuration keys (JSON / YAML)
    entryCount?: number;           // Key count or document items
    summary?: string;              // High-level document summary / outline
    headings?: Array<{             // Markdown headings
      level: number;
      text: string;
      line: number;
    }>;
  } | null;

  // 7. Future Semantic Extension Slot (null in Foundation stage)
  semanticGraph?: {
    resolvedSymbols?: any[];
    callGraphEdges?: any[];
  } | null;
}
```

---

### Contract Examples

#### Example 1: JavaScript File (`src/utils/math.js`)
```json
{
  "filename": "a1b2c3d4-e5f6-7890-abcd-ef1234567890.js",
  "originalPath": "src/utils/math.js",
  "extension": ".js",
  "fileType": "code",
  "language": "JavaScript",
  "languageSupported": true,
  "processorId": "js-ts-ast-processor",
  "parseSuccess": true,
  "parseDiagnostics": [],
  "size": 620,
  "bytesRead": 620,
  "truncated": false,
  "partial": false,
  "metrics": {
    "totalLines": 28,
    "blankLines": 5,
    "commentLines": 4,
    "codeLines": 19
  },
  "structure": {
    "imports": [
      {
        "source": "decimal.js",
        "importedSymbols": ["Decimal"],
        "isExternal": true,
        "line": 1,
        "importType": "es_import"
      },
      {
        "source": "./constants",
        "importedSymbols": ["PRECISION"],
        "isExternal": false,
        "line": 2,
        "importType": "es_import"
      }
    ],
    "functions": [
      {
        "name": "calculateTotal",
        "line": 8,
        "endLine": 16,
        "isAsync": false,
        "isExported": true,
        "kind": "function"
      },
      {
        "name": "formatCurrency",
        "line": 18,
        "endLine": 22,
        "isAsync": false,
        "isExported": false,
        "kind": "arrow"
      }
    ],
    "classes": [],
    "exports": [
      {
        "name": "calculateTotal",
        "line": 8,
        "isDefault": false
      }
    ]
  },
  "extractedData": null,
  "semanticGraph": null
}
```

#### Example 2: Python File (`services/audit.py`)
```json
{
  "filename": "b2c3d4e5-f6a7-8901-bcde-f12345678901.py",
  "originalPath": "services/audit.py",
  "extension": ".py",
  "fileType": "code",
  "language": "Python",
  "languageSupported": true,
  "processorId": "python-ast-processor",
  "parseSuccess": true,
  "parseDiagnostics": [],
  "size": 1150,
  "bytesRead": 1150,
  "truncated": false,
  "partial": false,
  "metrics": {
    "totalLines": 45,
    "blankLines": 8,
    "commentLines": 10,
    "codeLines": 27
  },
  "structure": {
    "imports": [
      {
        "source": "os",
        "importedSymbols": ["os"],
        "isExternal": true,
        "line": 1,
        "importType": "python_import"
      },
      {
        "source": ".base_auditor",
        "importedSymbols": ["BaseAuditor"],
        "isExternal": false,
        "line": 3,
        "importType": "python_from"
      }
    ],
    "functions": [
      {
        "name": "run_audit",
        "line": 18,
        "endLine": 32,
        "isAsync": true,
        "isExported": false,
        "kind": "function"
      }
    ],
    "classes": [
      {
        "name": "SecurityAuditor",
        "line": 12,
        "endLine": 44,
        "isExported": false,
        "extends": "BaseAuditor"
      }
    ],
    "exports": []
  },
  "extractedData": null,
  "semanticGraph": null
}
```

#### Example 3: Configuration File (`package.json`)
```json
{
  "filename": "c3d4e5f6-a7b8-9012-cdef-123456789012.json",
  "originalPath": "package.json",
  "extension": ".json",
  "fileType": "config",
  "language": "JSON",
  "languageSupported": true,
  "processorId": "json-config-processor",
  "parseSuccess": true,
  "parseDiagnostics": [],
  "size": 840,
  "bytesRead": 840,
  "truncated": false,
  "partial": false,
  "metrics": {
    "totalLines": 35,
    "blankLines": 0,
    "commentLines": 0,
    "codeLines": 35
  },
  "structure": {
    "imports": [],
    "functions": [],
    "classes": [],
    "exports": []
  },
  "extractedData": {
    "keys": ["name", "version", "scripts", "dependencies", "devDependencies"],
    "entryCount": 5,
    "summary": "Valid JSON Object with 5 top-level keys."
  },
  "semanticGraph": null
}
```

#### Example 4: Unsupported File (`data/archive.xyz`)
```json
{
  "filename": "d4e5f6a7-b8c9-0123-def1-234567890123.xyz",
  "originalPath": "data/archive.xyz",
  "extension": ".xyz",
  "fileType": "unknown",
  "language": "Plain Text",
  "languageSupported": false,
  "processorId": "fallback-generic-processor",
  "parseSuccess": true,
  "parseDiagnostics": [
    {
      "severity": "info",
      "message": "No dedicated structural parser registered for extension .xyz. Basic line metrics provided."
    }
  ],
  "size": 320,
  "bytesRead": 320,
  "truncated": false,
  "partial": false,
  "metrics": {
    "totalLines": 14,
    "blankLines": 3,
    "commentLines": 0,
    "codeLines": 11
  },
  "structure": {
    "imports": [],
    "functions": [],
    "classes": [],
    "exports": []
  },
  "extractedData": null,
  "semanticGraph": null
}
```

---

## 5. Separation of Line Metrics (`lineMetrics.js`)

Line counting must be completely isolated from AST parsing so that syntactic errors, parser timeouts, or missing language grammars never impede calculating basic SLOC and line metrics.

### Proposed Architecture & Interface
File: `server/src/services/lineMetrics.js`

```javascript
function calculateLineMetrics(content, extension) {
  // Returns { totalLines, blankLines, commentLines, codeLines }
}
```

### Algorithm & Language Rules
1. **Total Lines:** `content.split("\n").length` (or 0 for empty content).
2. **Blank Lines:** Lines where `trimmed.length === 0`.
3. **Comment Lines (Language-Aware):**
   - **C-Style & Web (`.js`, `.jsx`, `.ts`, `.tsx`, `.c`, `.cpp`, `.cs`, `.java`, `.go`, `.rust`, `.php`, `.swift`):**
     - Single-line comments starting with `//` or JSDoc continuation `*`.
     - Multi-line block comments `/* ... */` tracked across lines with an `inBlockComment` flag.
   - **Hash-Style (`.py`, `.rb`, `.sh`, `.yaml`, `.yml`, `.toml`, `Dockerfile`, `.env`):**
     - Single-line comments starting with `#`.
     - Python docstrings (`"""..."""` or `'''...'''`) tracked as block comments across lines.
   - **SQL-Style (`.sql`):**
     - Single-line comments starting with `--`.
     - Block comments `/* ... */`.
   - **HTML / XML (`.html`, `.xml`):**
     - Block comments `<!-- ... -->`.
4. **SLOC (Source Lines of Code):**
   `codeLines = Math.max(0, totalLines - blankLines - commentLines)`.

### Documented Limitations
- **Inline Comments:** Lines containing both code and comments (e.g. `const x = 1; // note`) are categorized as executable code lines, not comment-only lines.
- **Embedded Strings:** Multi-line string literals containing comment delimiters (e.g. SQL queries inside a JS template literal with `/* comment */`) may be counted as comment lines by line-based heuristics.

---

## 6. JavaScript & TypeScript Processing

### Implementation Approach
For the first stage of the Parser Foundation, **`@babel/parser`** is selected as the primary parser for JS/TS:
- Standard in Node.js tooling.
- Zero WebAssembly/binary file management.
- Handles ES6-ESNext, JSX, TS, TSX, decorators, and modern syntax seamlessly.

### Extraction Rules (AST Visitor)
- **Imports:**
  - `ImportDeclaration`: Extracts `node.source.value` (path). Determines `isExternal` if it does not begin with `.` or `/`. Extracts all `specifiers` (default, namespace, or named). Supports multi-line imports naturally because the AST groups the entire declaration.
  - `CallExpression` matching `require(...)`: Extracts literal argument as CommonJS import.
- **Functions:**
  - `FunctionDeclaration`: Extracts function name, `async` flag, and 1-based start line.
  - `VariableDeclaration` with `ArrowFunctionExpression` or `FunctionExpression`: Extracts variable name, `async` flag, and 1-based start line.
- **Classes:**
  - `ClassDeclaration`: Extracts class name and `superClass.name` if present.
- **Exports:**
  - `ExportNamedDeclaration` and `ExportDefaultDeclaration`: Captures exported identifiers.

### Error Handling & Fault Isolation
If `@babel/parser` encounters invalid syntax (e.g. unclosed brackets), it throws a `SyntaxError`.
- **Catch Block:** Catches the error, records `parseSuccess: false`, appends the syntax error to `parseDiagnostics`, and leaves `structure` as empty arrays.
- **Guarantee:** The API returns HTTP 200 with the normalized response and complete line metrics. It **never crashes** Express.

---

## 7. Python Processing

### Comparative Evaluation

| Feature | Tree-sitter Python (`web-tree-sitter`) | Python Native `ast` Subprocess |
| :--- | :--- | :--- |
| **Portability** | Universal (runs inside WASM on any machine). | Requires Python 3.8+ executable installed in host `PATH`. |
| **Syntax Error Tolerance** | Recovers from broken code, continues parsing surrounding symbols. | Fails completely on `SyntaxError` (cannot parse partial trees). |
| **Operational Overhead** | In-process execution (~2ms per file). | Subprocess spawn overhead (~30–50ms per file). |
| **Spec Accuracy** | Grammar-based approximation. | 100% exact Python interpreter AST. |

### Architectural Recommendation
- **Primary Foundation:** Use Python native `ast` via an **optional subprocess helper script** (`pythonAstHelper.py`), with Tree-sitter Python as the long-term universal engine.
- **Subprocess Security & Safety Rules:**
  1. **Strictly Optional:** If `python` or `python3` is not found (`ENOENT`), the system logs an informational warning, returns `parseSuccess: false` with a clear diagnostic, and proceeds without crashing.
  2. **Never Execute User Code:** The helper script is `pythonAstHelper.py`. User code is passed as text over `stdin` (or via a temporary read-only file); user code is **never imported or executed** (`ast.parse()` only).
  3. **Strict Resource Bounds:**
     - Execution timeout: 3,000 milliseconds max.
     - Max output buffer: 2 MB max.
  4. **Syntax Error Handling:** Catches Python's `SyntaxError` from stdout/stderr and packages it into `parseDiagnostics`.

---

## 8. Analyzer Orchestration (`codeAnalyzer.js`)

The file `server/src/services/codeAnalyzer.js` is strictly an orchestrator:

```javascript
async function analyzeCode(fileData) {
  const ext = fileData.extension ? fileData.extension.toLowerCase() : "";
  const content = fileData.content || "";

  // 1. Calculate independent line metrics
  const metrics = calculateLineMetrics(content, ext);

  // 2. Select processor from registry
  const processor = parserRegistry.getProcessor(ext, fileData.originalName);

  // 3. Execute processor safely
  let processResult;
  try {
    processResult = await processor.process({
      filename: fileData.filename,
      originalName: fileData.originalName || fileData.filename,
      extension: ext,
      content,
      size: fileData.size,
      bytesRead: fileData.bytesRead,
      truncated: !!fileData.truncated
    });
  } catch (err) {
    processResult = fallbackProcessor.createFailureResult(err, ext);
  }

  // 4. Merge safety metadata and return normalized contract
  return {
    filename: fileData.filename,
    originalPath: fileData.originalName || fileData.filename,
    extension: ext,
    size: fileData.size,
    bytesRead: fileData.bytesRead,
    truncated: !!fileData.truncated,
    partial: !!fileData.truncated,
    metrics,
    ...processResult
  };
}
```

---

## 9. Error Handling & Security Matrix

| Failure Scenario | System Behavior & Fallback | Client Impact |
| :--- | :--- | :--- |
| **Invalid / Broken Syntax** | Parser catches syntax error, populates `parseDiagnostics`, returns `parseSuccess: false` with empty structure. | CodeViewer displays code and SLOC; shows syntax error warning instead of crashing. |
| **Unsupported Language** | Registry selects `FallbackProcessor`. Returns `languageSupported: false`. | Outline shows generic line metrics with notice explaining unsupported extraction. |
| **Missing Parser Engine** | Registry logs warning, defaults to fallback processor. | Graceful degradation to line metrics. |
| **Python Unavailable** | `pythonParser` detects spawn failure (`ENOENT`), records `parseSuccess: false`. | Python code and line metrics display normally; warning states Python runtime missing. |
| **Subprocess Timeout** | `child_process` killed with `SIGKILL` after 3,000ms. Error logged. | Returns timeout error in diagnostics; server remains responsive. |
| **File > 1 MB (Truncation)** | `fileReader.js` caps read at 1 MB. Parser processes first 1 MB. Sets `truncated: true` and `partial: true`. | Yellow warning banner in CodeViewer informing user that symbols reflect partial file. |
| **Binary / Non-UTF8 File** | `fileReader.js` rejects binary/invalid encoding with HTTP 400. Parser is never called. | Upload or preview error card displayed. Host memory protected. |

---

## 10. Future Integration Boundaries

The Parser & Extraction Foundation serves as the foundational data provider for the remaining 10+ milestones of the Repository Intelligence Engine:

```
[Normalized Analysis Output]
        │
        ├──► 1. Semantic Symbol Resolution (Links imported symbols to def locations)
        ├──► 2. Module Dependency Graph (Constructs file-to-file import DAG in MongoDB)
        ├──► 3. Symbol Call Graph (Maps function caller/callee relationships)
        ├──► 4. AST-Guided Structural Chunking (Cuts chunks at function/class boundaries)
        │         └─► Vector Embeddings & Pinecone Indexing
        ├──► 5. Static Security Auditing (Inspects AST nodes for SQLi, XSS, hardcoded keys)
        ├──► 6. Software Composition Analysis (Feeds package manifests to OSV vulnerability DB)
        └──► 7. Grounded LLM Code Review (Provides AST breadcrumbs + lines to Gemini/GPT-4o)
```

---

## 11. Technology Decision Table

| Technology / Tool | Purpose in Architecture | Status | Recommended Option | Alternatives Considered | Trade-off / Justification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`@babel/parser`** | JS, JSX, TS, TSX AST parsing | **Stage 1 (Now)** | `@babel/parser` | TypeScript Compiler API, Acorn, `web-tree-sitter` | Pure JS, zero binary compilation, highly mature, supports modern TS/JSX. |
| **Python `ast` (Subprocess)** | Python AST extraction | **Stage 1 (Now)** | Native Python stdlib `ast` | `filbert`, `tree-sitter-python` | 100% Python 3.11 syntax accuracy. Subprocess isolated with strict timeout and fallback. |
| **`web-tree-sitter` (WASM)** | Common multi-language syntax parser (Java, Go, C++, Rust, etc.) | **Stage 2 (Next)** | `web-tree-sitter` | Native `tree-sitter`, language-specific CLI tools | WASM eliminates Windows `node-gyp` native build friction; uniform API across 40+ languages. |
| **Native JSON/YAML** | Structured config extraction | **Stage 1 (Now)** | Node `JSON.parse` + `yaml` | Tree-sitter JSON | Native parsers are lightweight, fast, and return native objects directly. |
| **SCIP / LSIF** | Compiler-grade cross-file symbol resolution | **Stage 3 (Future)** | SCIP indexers | Custom heuristic linkers | Provides true compiler-level Go-to-Definition; deferred because it requires installing full compilers. |
| **Pinecone Vector DB** | Vector search for RAG | **Future Milestone** | Pinecone Serverless | Qdrant, Chroma, Weaviate | Existing project tech stack; managed serverless infrastructure with metadata filtering. |
| **MongoDB** | Manifests, graph DAGs, audit findings | **Existing Stack** | MongoDB + Mongoose | Neo4j, PostgreSQL | Existing project tech stack; handles graph adjacency lists cleanly without adding infrastructure. |
