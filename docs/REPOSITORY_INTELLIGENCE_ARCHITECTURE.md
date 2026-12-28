# Repository Intelligence Engine: Technical Architecture

> **Document Status:** Architectural Reference Specification  
> **Target Audience:** Engineering, AI Systems Architects, Security & Infrastructure  
> **Last Updated:** 2026-11-28  

---

## Executive Summary & System Mission

The **Repository Intelligence Engine** is the core analytical backbone of the *AI Code Reviewer & Repository Auditor*. It transitions the platform from a single-file viewing and basic upload utility into a holistic, repository-wide intelligence platform capable of deep static analysis, semantic graph construction, architectural auditing, vulnerability scanning, and grounded Retrieval-Augmented Generation (RAG).

Rather than relying purely on LLM heuristic prompting or naive line-by-line regex scanning, the architecture adopts a multi-stage compilation and intelligence pipeline:
1. **Deterministic Syntax & Structure:** Tree-sitter and AST parsers construct robust Concrete and Abstract Syntax Trees.
2. **Deterministic Semantics & Graph Topology:** Cross-file symbol resolution, definition-reference tracking, dependency DAGs, and call graphs.
3. **Deterministic Rules & Auditing:** Deterministic security, linting, and architectural compliance rules.
4. **Context-Grounded Neural Intelligence:** AST-guided structural chunking, hybrid vector search (Dense + BM25), graph-augmented RAG, and multi-turn architectural reasoning powered by frontier LLMs.

---

## System Capability Matrix

To preserve clear architectural visibility, capabilities throughout this specification are categorized into two explicit tiers:

| Tier | Status | Description |
| :--- | :--- | :--- |
| **Confirmed Current Capabilities** | **LIVE** | Existing, tested code in the workspace (UUID-isolated file uploads, safe 1MB-capped disk streaming, basic line metrics calculation, syntax outline preview in Next.js UI, Express API routes). |
| **Target & Proposed Integrations** | **ROADMAP** | Production specifications defined in this document for upcoming milestones (Tree-sitter parser registry, SCIP/LSP symbol graphs, LangChain/Pinecone hybrid RAG, SAST rules, and LLM code auditing). |

---

## High-Level Architecture Flow

```mermaid
flowchart TD
    subgraph INGESTION["1. Ingestion & Pre-flight"]
        Upload[Multi-file / Zip Upload] --> Reader[fileReader.js Safety Guard]
        Reader --> Classification[Format & Binary Classifier]
        Classification --> Manifest[Repository Manifest & Batch Registry]
    end

    subgraph SYNTAX["2. Syntax & Structural Extraction"]
        Manifest --> ParserReg[Parser & Extractor Registry]
        ParserReg --> TS[Tree-sitter WASM Engine]
        ParserReg --> SpecParsers[Specialized Parsers: Babel / Python AST / Config]
        TS --> CST[Normalized CST / AST Nodes]
        SpecParsers --> CST
    end

    subgraph SEMANTICS["3. Semantic & Graph Topology"]
        CST --> SymRes[Symbol Resolution & Scoping]
        SymRes --> DepGraph[Module & File Dependency Graph]
        SymRes --> CallGraph[Call Graph & Hierarchy Extractor]
        DepGraph --> ArchMetrics[Modularity, Cycles & Coupling Analysis]
    end

    subgraph AUDITING["4. Deterministic Quality & Security"]
        CST --> SecretScan[Secret & Credential Scanner]
        CST --> SASTRules[Deterministic Pattern / AST Linter]
        DepGraph --> VulnScan[SCA / Dependency CVE Audit]
    end

    subgraph RAG_AI["5. Embeddings, Vector Search & AI Engine"]
        CST & SymRes --> Chunker[AST-Guided Structural Chunker]
        Chunker --> Embedder[Code Embeddings Model]
        Embedder --> VectorDB[(Pinecone Vector DB)]
        
        UserQuery[User Question / PR Review Request] --> RAGOrch[LangChain RAG Orchestrator]
        VectorDB -->|Dense Retrieval| RAGOrch
        Manifest -->|Lexical / File Metadata| RAGOrch
        DepGraph & CallGraph -->|Topology & Context Expansion| RAGOrch
        RAGOrch --> LLM[Google Gemini / OpenAI Frontier Model]
        LLM --> UI[Next.js Client Review Dashboard]
    end
```

---

## Detailed Component Specifications

---

### 1. Repository Ingestion and Secure File Handling

#### Responsibility
Safely receive, validate, unpack, and persist uploaded code repositories (multi-file archives, `.zip` bundles, tarballs, or multi-part uploads) into ephemeral and persistent storage without risking host compromise.

#### Technical Implementation
- **Current State (Confirmed):** Multer-based multipart disk storage storing UUID-named flat files in `server/uploads/` with UUID-format filename validation, path traversal prevention, UTF-8 validity verification, and a 1 MB preview truncation limit implemented in `fileReader.js`.
- **Target Architecture (Proposed):**
  - Zip Bomb Protection: Decompression stream limits validating uncompressed ratio (< 100:1) and total uncompressed size limit (< 250 MB per repository upload).
  - Path Traversal Sanitization: Strict rejection of any archive entry containing `../`, absolute paths, null bytes (`\0`), or Windows drive prefixes (`C:`).
  - Symlink & Hardlink Neutralization: Symlinks within archives must be either resolved within the repository sandbox root or stripped to prevent directory traversal outside the tenant workspace.
  - Storage Layer: Local sandboxed directories keyed by `batchId` (`server/uploads/<batchId>/...`) mirrored into MongoDB as a repository manifest record.

#### Inputs & Outputs
- **Inputs:** Multipart upload streams, zip/tar archives, repository archive blobs.
- **Outputs:** Validated disk directory tree, repository file manifest record in MongoDB.

#### Boundaries & Security Considerations
- **Boundary:** Ingestion terminates at raw filesystem persistence; files are unparsed and untrusted.
- **Security:** DoS protection against decompression bombs, path traversal attacks, and arbitrary disk overwrites. File execution permissions (`chmod -x`) are stripped on disk.

---

### 2. File Detection, Classification, and Format Identification

#### Responsibility
Inspect every file in the repository tree to determine whether it is machine-generated, vendored, minified, binary, configuration, documentation, or analyzable source code.

#### Recommended Technologies & Implementation
- **Binary vs. Text Detection:** Scan the initial 8 KB byte buffer for null bytes (`0x00`) and high percentages of non-printable ASCII/UTF-8 control characters.
- **Format Classification:**
  - *Source Code:* Target programming languages (`.js`, `.ts`, `.py`, `.java`, `.go`, `.rs`, `.c`, `.cpp`, `.cs`, etc.).
  - *Configuration & Infrastructure:* JSON, YAML, TOML, XML, Dockerfile, Terraform (`.tf`), GitHub Actions workflows.
  - *Documentation:* Markdown (`.md`, `.mdx`), AsciiDoc, reStructuredText (`.rst`).
  - *Vendored / Generated Ignore Engine:* Automatically exclude dependencies (`node_modules/`, `venv/`, `vendor/`, `target/`, `dist/`, `build/`, `.git/`) and lockfiles (`package-lock.json`, `poetry.lock`, `pnpm-lock.yaml`) from deep semantic parsing and vector embedding to prevent index poisoning.

#### Inputs & Outputs
- **Inputs:** Raw filesystem path and byte buffer.
- **Outputs:** File classification metadata object (`{ fileType: 'source' | 'config' | 'doc' | 'binary' | 'vendored', language: string, isAnalyzable: boolean }`).

---

### 3. Multi-Language Parsing via Tree-sitter & Specialized Compilers

#### Responsibility
Convert raw source code strings into precise, structured syntax trees with exact byte offsets and line/column source coordinates.

#### Core Parsing Foundation: Tree-sitter
- **Why Tree-sitter:**
  - **Error Tolerance:** Real-world uploaded code is often incomplete, syntactically invalid, or mid-refactor. Tree-sitter produces a concrete syntax tree (CST) even in the presence of severe syntax errors.
  - **Multi-language Standard:** Over 40+ language grammars share a uniform CST node traversal API.
  - **WASM Engine (`web-tree-sitter`):** Employs WebAssembly language grammars, eliminating Windows `node-gyp` native C++ compilation failures and ensuring pure, isolated execution inside Node.js.
- **Important Distinction (Syntax vs. Semantics):** Tree-sitter provides syntax trees (grammar nodes like `function_declaration`, `identifier`), but **does not** perform semantic analysis, type-checking, cross-file reference resolution, or type inference.

#### Specialized Parsing Augmentation
Where Tree-sitter only provides grammar trees, specialized language front-ends augment specific deep analysis requirements:
- **JavaScript / TypeScript:** `@babel/parser` for rich TS/JSX AST inspection and Babel-compatible transform/visitor pipelines.
- **Python:** Python stdlib `ast` module (via secure subprocess) for 100% Python 3.11+ syntax and decorator validation.
- **Configuration Parsing:** Standard YAML/JSON/TOML native parsers (e.g. `yaml`, `@iarna/toml`) to construct structural object graphs of build configs.

---

### 4. Parser/Extractor Registry & Specialized Processors

#### Responsibility
Provide an open, pluggable dispatch registry that binds classified file extensions to their corresponding parser and extractor implementations.

#### Implementation Architecture
```javascript
class ParserRegistry {
  constructor() {
    this.parsers = new Map(); // extension -> ParserInstance
    this.fallbackParser = new GenericTextParser();
  }
  register(extensions, parser) { ... }
  getParser(ext) { return this.parsers.get(ext) || this.fallbackParser; }
}
```

#### Specialized Processors
- **`JsTsProcessor`:** Handles ES modules, CommonJS, TypeScript interfaces, types, decorators, JSX components.
- **`PythonProcessor`:** Handles Python modules, classes, functions, async definitions, docstrings, imports (`import x`, `from x import y`).
- **`JavaProcessor`:** Handles packages, class hierarchies, annotations, imports.
- **`GoProcessor`:** Handles package declarations, struct definitions, interfaces, imports, goroutine calls.
- **`ConfigProcessor`:** Extracts service definitions, ports, environment variables, dependency manifests (`package.json`, `requirements.txt`, `go.mod`, `pom.xml`).
- **`FallbackProcessor`:** Provides generic line metrics (SLOC, blank lines, raw text) for unrecognized formats.

---

### 5. Normalized Representation (IR) with Source Coordinates

#### Responsibility
Decouple downstream consumers (semantic analysis, dependency graphs, RAG chunkers, UI visualizers) from language-specific parser peculiarities by emitting a uniform Intermediate Representation (IR).

#### Normalized Schema Definition
```typescript
interface NormalizedRepositoryIR {
  repoId: string;
  batchId: string;
  timestamp: string;
  files: NormalizedFileIR[];
}

interface NormalizedFileIR {
  filePath: string;           // Normalized relative path (e.g., "src/core/auth.ts")
  language: string;           // "TypeScript", "Python", "Go", etc.
  metrics: {
    totalLines: number;
    blankLines: number;
    commentLines: number;
    codeLines: number;        // SLOC
    byteSize: number;
  };
  imports: NormalizedImport[];
  exports: NormalizedExport[];
  symbols: NormalizedSymbol[];
  syntaxErrors: ParsingDiagnostic[];
}

interface SourceLocation {
  startLine: number;          // 1-based line number
  startColumn: number;        // 0-based character offset
  endLine: number;
  endColumn: number;
  byteOffsetStart: number;
  byteOffsetEnd: number;
}

interface NormalizedImport {
  source: string;             // e.g. "express", "./utils/crypto"
  importedSymbols: string[];  // ["Router", "Request"]
  isExternal: boolean;        // true for packages, false for local files
  location: SourceLocation;
  importType: "es_import" | "commonjs" | "python_from" | "python_import" | "go_import";
}

interface NormalizedSymbol {
  name: string;
  kind: "function" | "class" | "method" | "interface" | "variable" | "struct" | "enum";
  scope: string;              // Parent scope or enclosing namespace
  isExported: boolean;
  isAsync?: boolean;
  extendsClass?: string | null;
  implementsInterfaces?: string[];
  docstring?: string;
  location: SourceLocation;
}
```

---

### 6. AST/CST Traversal and Structural Extraction

#### Responsibility
Efficiently walk concrete and abstract syntax trees to harvest definitions, usages, assignments, and nested blocks without recursive call-stack exhaustion.

#### Methodology
- **Non-recursive Iterative Walkers:** Traverse tree nodes using explicit stack queues or visitor patterns to safeguard Node.js against stack overflows on deeply nested ASTs (e.g., heavily nested callbacks, large JSON structures, or generated code).
- **Tree-sitter Query Engine (`tree-sitter-queries`):** Utilize S-expression pattern queries (Lisp-like pattern matching native to Tree-sitter) for declarative extraction:
  ```scheme
  ;; Example: Extract function declarations in JS/TS
  (function_declaration
    name: (identifier) @function.name
    parameters: (formal_parameters) @function.params) @function.def
  ```
- **Docstring & Comment Association:** Map comment blocks preceding a declaration to the symbol’s `docstring` field using token proximity heuristics.

---

### 7. Semantic Analysis, Symbol Resolution, and Cross-File Relationships

#### Responsibility
Connect symbols across the repository: resolve where an imported function was declared, track variable scope, and determine which class implements an interface.

#### Semantic Resolution Pipeline
1. **Module Resolution Engine:**
   - Emulates language-specific path resolution algorithms:
     - Node.js / TypeScript: Resolves relative paths (`./utils`), directory index files (`./utils/index.ts`), and path aliases defined in `tsconfig.json` (`@/components/*`).
     - Python: Resolves dot notation (`from .services.auth import verify`) and `sys.path` package roots.
2. **Symbol Table & Scoping:**
   - Constructs lexical scope hierarchies (Global &rarr; Module &rarr; Class &rarr; Function &rarr; Block).
   - Differentiates symbol definitions (`def foo`) from symbol references (`foo()`).
3. **Cross-File Symbol Linking:**
   - Replaces naive string-matching with a Def-Use graph: linking an import in `controller.ts` directly to the exported symbol definition in `service.ts`.
4. **SCIP / LSIF Integration Path (Future Roadmap):**
   - For industrial-grade multi-language symbol resolution (C++, Java, Go, Rust), integrate SCIP (Source Code Intelligence Protocol) indexers where available to import production-grade compiler symbol graphs directly into the repository model.

---

### 8. Dependency Graphs, Call Graphs, and Flow Analysis

#### Responsibility
Model the topological structure of the entire codebase as a queryable graph.

#### Core Graph Topologies
1. **File & Module Dependency DAG:**
   - Nodes: Files / Modules.
   - Edges: Import / Require statements.
   - Computations: Cycle detection (strongly connected components via Tarjan’s algorithm), topological sorting, module depth.
2. **Symbol Call Graph:**
   - Nodes: Functions and methods.
   - Edges: Function invocations (`Caller -> Callee`).
   - Resolution: Direct calls resolved deterministically; dynamic / polymorphic calls marked as probabilistic edges.
3. **Control-Flow & Data-Flow Foundations:**
   - Intra-procedural CFG (Control Flow Graph) for vulnerability tracking (taint analysis): tracing unvalidated user inputs from API entry points (`req.body`, `req.query`) to sensitive sinks (database queries, shell executions, filesystem writes).

#### Storage in MongoDB
Graph structures are persisted in MongoDB collections (`RepositoryGraph`, `GraphNodes`, `GraphEdges`) indexed by `repoId` and `batchId`, enabling fast adjacency list lookups.

---

### 9. Code Quality, Bug Detection, and Security Auditing

#### Responsibility
Subject every repository to deterministic static analysis to catch vulnerabilities, anti-patterns, and compliance issues before any LLM is queried.

#### Audit Dimensions
1. **Secret & Credential Detection:**
   - Regex + Shannon Entropy analysis detecting exposed API keys (AWS, Google Cloud, OpenAI, GitHub tokens, private keys, database connection URIs).
2. **Static Application Security Testing (SAST):**
   - AST pattern rules identifying:
     - SQL / NoSQL Injection (unparameterized query concatenations).
     - Command Injection (`child_process.exec`, `os.system` with dynamic inputs).
     - Path Traversal (unsanitized inputs concatenated into `fs.readFile` or `open()`).
     - Insecure Cryptography (MD5/SHA1 for passwords, hardcoded salts).
     - Cross-Site Scripting (XSS) in frontend templates (`dangerouslySetInnerHTML`).
3. **Software Composition Analysis (SCA):**
   - Parse package manifests (`package.json`, `requirements.txt`, `go.mod`).
   - Query vulnerability databases (OSV.dev / CVE feeds) to flag vulnerable third-party dependencies with severity ratings (CVSS).
4. **Code Quality & Maintainability Index:**
   - Compute Halstead metrics, Cyclomatic Complexity (via branch counting in AST), and maintainability scores per module.

---

### 10. Repository Architecture & Impact Analysis

#### Responsibility
Provide macro-level architectural insights and blast-radius estimations for pull requests or refactoring proposals.

#### Analytical Capabilities
- **Layering & Modularity Violations:** Detect illegal architectural dependencies (e.g. database access code directly imported inside UI presentation components).
- **Circular Dependency Detection:** Pinpoint circular import loops that degrade build times and cause runtime initialization bugs.
- **Blast Radius / Change Impact Estimation:**
  - Given a modified file or function, perform reverse-reachability traversal on the dependency and call graphs to compute all downstream components, APIs, and tests that could break as a result of the change.
- **Coupling & Cohesion Metrics:** Calculate Afferent Coupling ($Ca$), Efferent Coupling ($Ce$), and Instability ($I = \frac{Ce}{Ca + Ce}$) per package.

---

### 11. Documentation and Configuration-File Intelligence

#### Responsibility
Extract architecture, deployment constraints, and operational context from non-code repository artifacts.

#### Capabilities
- **Infrastructure-as-Code (IaC) & Container Analysis:**
  - Parse `Dockerfile` to detect base images, exposed ports, non-root user enforcement, and unnecessary build secrets.
  - Parse `docker-compose.yml` and Kubernetes manifests to infer service topologies and inter-service dependencies.
- **API Specification Extraction:**
  - Detect and parse OpenAPI / Swagger definitions (`swagger.json`, `openapi.yaml`) to map API surface areas.
- **Documentation Alignment:**
  - Parse `README.md` and documentation markdown. Contrast documented setup steps or environment variables against actual codebase configuration readers (`process.env.XYZ`, `os.environ.get('XYZ')`) to identify stale documentation.

---

### 12. Structural Chunking, Embeddings, Vector Search & RAG

#### Responsibility
Transform the repository into a high-precision, semantic retrieval index optimized for code reasoning rather than naive text search.

#### AST-Guided Structural Chunking
- **The Problem with Naive Chunking:** Arbitrary character or token chunking splits functions in half, separates docstrings from signatures, and destroys variable scope.
- **AST-Aware Chunking Strategy:**
  - Chunk boundaries are anchored to syntactic units: entire classes, methods, or functions.
  - Parent Context Injection: Every chunk is prepended with its hierarchical breadcrumb header:
    ```typescript
    // File: src/services/authService.ts
    // Class: AuthService extends BaseService
    // Method: async verifyToken(token: string): Promise<UserSession>
    ```
  - Small helper functions are grouped together; oversized functions (> 1500 tokens) are split at logical block or statement boundaries while preserving the enclosing signature.

#### Vector Storage & Hybrid Search Engine
- **Vector Database:** **Pinecone** (serverless index with namespace isolation per repository `repoId`).
- **Embedding Models:** Code-optimized embedding models (e.g. OpenAI `text-embedding-3-large`, Voyage-Code-2, or Google Vertex Code Embeddings).
- **Hybrid Search Architecture (Dense + Sparse / BM25):**
  - Pure vector search fails on exact keyword identifiers (`calculateUserScoreV2`).
  - Pure keyword search fails on conceptual queries (*"Where is the user authentication token verified?"*).
  - **Solution:** Hybrid retrieval combining Pinecone dense vector similarities with BM25 sparse keyword scores via Reciprocal Rank Fusion (RRF).
- **Graph-Augmented Filtering:** Query filters leverage metadata:
  ```json
  {
    "repoId": "repo-uuid",
    "language": "TypeScript",
    "isExported": true
  }
  ```

---

### 13. LLM-Powered Repository Q&A and Grounded AI Code Review

#### Responsibility
Synthesize semantic search, graph topology, and code snippets into grounded, hallucination-free code reviews and conversational architectural answers.

#### RAG Orchestration Pipeline (LangChain.js)
1. **Query Deconstruction:** Classify user intent (e.g. *"Audit PR for security bugs"*, *"Explain system architecture"*, *"Find where payment events are handled"*).
2. **Context Assembly:**
   - Retrieve top-k semantic code chunks from Pinecone.
   - Query MongoDB graph engine for callers, callees, and imports of the retrieved files.
   - Include relevant SAST rule violation findings.
3. **Strict Grounding Prompting:**
   - Prompts mandate that the model cite file paths and 1-based line ranges (`file.ts#L45-L62`).
   - If the requested logic is absent from the retrieved repository context, the model must explicitly state that the component was not found rather than hallucinating implementation details.
4. **Frontier Model Integration:**
   - Google Gemini 1.5 Pro / Flash (leveraging large context windows when broad repository synthesis is needed) and OpenAI GPT-4o.

---

### 14. Testing, Evaluation, Performance, Scalability & Security

#### Scalability & Performance SLAs
- **Parsing Throughput:** Tree-sitter WASM processes typical source files in < 5ms per file. A 1,000-file repository must complete syntax and structural indexing in under 15 seconds.
- **Vector Indexing Queue:** Chunking and embedding generation must run in a background worker queue with concurrency rate-limiting to adhere to AI embedding API rate limits.
- **Memory Management:** Stream processing over files. Large files (> 1 MB) are capped to prevent V8 heap exhaustion.

#### Evaluation & Grounding Benchmarks
- Benchmark retrieval accuracy against real-world repositories using hit-rate@k and Mean Reciprocal Rank (MRR).
- Synthetic evaluation measuring hallucination rates in AI code review comments.

#### Tenant Isolation & Security
- Every repository upload is sandboxed by `batchId` and `repoId`.
- Pinecone vectors are segregated into tenant-specific namespaces (`namespace: repoId`).
- No user-uploaded source code is transmitted to external AI endpoints without explicit user consent, and models are instructed not to retain customer data for training.

---

### 15. Deployment Requirements and Extensibility

#### Infrastructure Prerequisities
- **Node.js Environment:** Node.js v20+ LTS / v26.x.
- **Python Runtime:** Python 3.8+ (optional host runtime for native Python AST parsing; falls back gracefully if absent).
- **Databases:**
  - MongoDB 6.0+ (Repository manifests, normalized IR, dependency graphs, SAST audit findings).
  - Pinecone Serverless Vector Database.
- **Hosting Topology:**
  - Client: Next.js (Vercel or Docker container).
  - Backend API: Express.js (Containerized on AWS ECS / Google Cloud Run / DigitalOcean).
  - Background Workers: BullMQ / Redis worker processes for asynchronous repository parsing and vector indexing.

---

## Architectural Summary, Key Technology Decisions & Open Trade-offs

### Major Technology Decisions

1. **Tree-sitter WASM as Common Syntax Foundation:**
   - *Decision:* Adopt `web-tree-sitter` with WebAssembly language grammars rather than native C++ bindings or language-specific CLIs.
   - *Rationale:* Eliminates Windows compilation friction, prevents host crashes, supports 40+ languages uniformly, and provides error-tolerant parsing for incomplete code.
2. **Hybrid Static Analysis + RAG:**
   - *Decision:* Do not rely exclusively on LLMs for code auditing.
   - *Rationale:* Deterministic tasks (secret detection, cycle detection, CVE matching, SLOC counting) are instantaneous, free, and 100% accurate via static analyzers. The LLM is reserved for high-level semantic reasoning, architectural review, and natural language synthesis.
3. **AST-Guided Structural Chunking:**
   - *Decision:* Discard arbitrary token sliding windows in favor of AST node boundaries with breadcrumb context headers.
   - *Rationale:* Eliminates fractured code context and dramatically improves retrieval relevance in Pinecone.

### Open Trade-offs & Strategic Considerations

| Architectural Area | Choice A | Choice B | Trade-off Analysis |
| :--- | :--- | :--- | :--- |
| **Parsing Engine** | Pure Tree-sitter WASM for all languages | Hybrid: Tree-sitter + Babel (JS/TS) + Python stdlib | Tree-sitter provides universal consistency; however, Babel and Python stdlib offer richer language-specific semantic AST tokens and type details for our two primary languages. |
| **Graph Storage** | MongoDB Adjacency Collections | Dedicated Graph DB (Neo4j) | MongoDB avoids adding another infrastructure service to our stack and handles our DAG lookups efficiently; Neo4j offers richer Cypher queries but adds operational overhead. |
| **Cross-file Semantics** | In-house heuristics (import path crawler) | SCIP / LSP daemon subprocesses | In-house is lightweight and portable; SCIP/LSP provides true compiler-grade type resolution but requires installing full language toolchains (javac, rustc, gopls) in the host environment. |
| **Python AST Execution** | Subprocess invocation of `python` | WASM / JS port of Python | Native Python subprocess is 100% accurate and fast, but requires Python on the host machine. Graceful fallback is mandatory. |
