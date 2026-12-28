# AI Code Reviewer & Repository Auditor

A full-stack code review and repository auditing platform that ingests multi-language source repositories, parses and normalizes code and configuration files into a unified model, runs eight static and security analysis engines across files, and presents per-file inspection alongside repository-wide audit reports.

> This `README.md` serves as the project's **living Project Diary + Technical Rulebook**: what we built, why we built it, how the pieces connect, what bugs and design questions we hit along the way, and what is verified versus still planned.

---

## Table of Contents

1. [Project Status at a Glance](#1-project-status-at-a-glance)
2. [Supported Languages & File Formats](#2-supported-languages--file-formats)
3. [Architecture & Complete Data Flow](#3-architecture--complete-data-flow)
4. [Project Structure](#4-project-structure)
5. [Backend API Reference](#5-backend-api-reference)
6. [Getting Started & Commands](#6-getting-started--commands)
7. [Project Diary & Technical Rulebook (Chronological Log)](#7-project-diary--technical-rulebook-chronological-log)
8. [README Maintenance Rules](#8-readme-maintenance-rules)

---

## 1. Project Status at a Glance

### Implemented & Verified
- **File Ingestion & Metadata Persistence:** Multi-file upload (`multer`, max 20 files, 5 MB each), UUID disk storage, sidecar `.meta/*.json` ownership/path metadata (`repositoryId`, `batchId`, `relativePath`), and strict path-traversal protection (`server/src/middleware/upload.js`, `server/src/services/fileReader.js`, `server/src/controllers/uploadController.js`).
- **Universal Parsing & Normalized Envelope (Schema `1.0.0`):** Line metrics, Tree-sitter WASM parsing across 12 programming languages, dedicated extractors for 6 config/doc formats (`json`, `yaml`/`yml`, `toml`, `xml`/`svg`, `md`/`markdown`), and unified normalization (`server/src/services/codeAnalyzer.js`, `server/src/parsers/`).
- **Repository Indexer & Eight Analysis Engines:** Cross-file dependency resolution, call graph, control flow graph (CFG), data flow graph (DFG), taint analysis, static analysis, repository architecture analysis, and change impact analysis (`server/src/services/`).
- **Phase 1 & Phase 2 Correctness Fixes:** Completed and verified across parser extraction, dependency/call-graph resolution, CFG, DFG, taint analysis, and static analysis.
- **Zero-Dependency Backend Test Suite:** Organized under `server/tests/` with **31 suites** (29 unit including 6 Milestone 1–6 security suites and 4 ecosystem suites, 2 integration) all passing via `npm test`.
- **Complete Six-Milestone Security & Taint Engine:**
  - **M1 Declarative Registry (`server/src/security/registry/`):** Versioned language packs (all 12 languages) & 8 framework packs, exact import/namespace symbol resolution first and strict receiver allowlists second (no loose substring matching), with CWE/OWASP/remediation metadata.
  - **M2 Extended Intra-Procedural Taint (`server/src/services/taintAnalysisService.js`):** Unique per-sink-offset IDs, member-property assignments, multi-argument sink evaluation, `innerHTML`/`outerHTML`/`new Function`/` dangeroulsySetInnerHTML`/PHP `include` sinks (keeping `.textContent` safe), HTML template-return `potential` XSS, closure captures, CFG unreachable pruning, and conditional top-level module analysis.
  - **M3 Inter-Procedural Taint (`server/src/security/interproceduralTaintService.js`):** Bounded fixed-point worklist solver (`maxDepth = 8`) over JSON-serializable `taintSummary` objects (zero retained WASM handles) handling cross-file param-to-sink, return-value propagation, wrapper sanitizer upgrades, cycles, and ambiguous dynamic dispatch conservatism.
  - **M4 Framework & Ecosystem Awareness (`manifestExtractor.js`, `ecosystemService.js`):** Offline dependency/version parsing for `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `pom.xml`, `build.gradle`/`build.gradle.kts`, `Cargo.toml`, `composer.json`, `*.csproj`, and `Package.swift`; framework entrypoint/route taint seeding for Express/Fastify, Flask/Django/FastAPI, Spring, and ASP.NET.
  - **M5 Advanced Data Flow:** Bounded field-sensitive object tracking (`depth <= 3`), alias/copy propagation, syntactic validation guards (`typeof`, `Number.isInteger`, `startsWith`, allowlists, early-return guards), and higher-order array callback propagation.
  - **M6 Precision, Suppressions & Reporting (`suppressionService.js`, `auditService.js`, `RepositoryAuditPanel.tsx`):** Deterministic `fp_*` fingerprints, inline `// audit-ignore` & `baselineFingerprints` support, synchronized `taintAnalysis`/`staticAnalysis` security views, CWE/OWASP/scope/framework badges, cross-file path steps, and collapsible suppressed findings.
- **Backend Repository Audit API (`POST /api/audit`):** Orchestrates uploaded batch/repository lookup, per-file analysis (isolating individual file errors), cross-file indexing, ecosystem detection, inter-procedural security analysis, and JSON-serializable audit report output (`server/src/services/auditService.js`, `server/src/controllers/auditController.js`).
- **Frontend Build & Type Safety:** Upload UI, `CodeViewer` (`code` tab with line numbers + target-line highlighting, and `outline` tab), and the 6-section Repository Intelligence Report (`FileUploader.tsx` -> `POST /api/audit` -> `RepositoryAuditPanel.tsx`, deduplicating security/taint findings across `security` and `static`) verified via `npm run lint`, `npx tsc --noEmit`, and `npm run build` in `client/`.
- **Level 1, 2 & 3 Analyzer Refinements:** Verified Call Graph JS/TS built-in global & provable chained function/member/factory/optional-chaining resolution (`callGraphService.js`, `universalProcessor.js`), CFG non-executable comment/semicolon filtering (`controlFlowService.js`), DFG unread-variable overwritten `DEAD_ASSIGNMENT` detection (`dataFlowService.js`), and consistent CFG/fallback ternary cyclomatic complexity (`staticAnalysisService.js`).

### Implemented, Pending Live Browser E2E Check
- **Live Browser Workflow (`FileUploader` -> `Audit Repository` -> `RepositoryAuditPanel` -> `CodeViewer` navigation):** Backend APIs (`npm test`: 31 suites) and frontend checks (`npm run lint`, `npx tsc --noEmit`) pass cleanly, and payload deduplication was verified via Node script, but live Chrome UI interaction has not yet been completed because Chrome DevTools remote debugging (`DevToolsActivePort`) was unavailable in the test environment.

### Planned / Not Yet Implemented
- **Persistence Layer:** Storing audit reports and repository history in MongoDB (`connectDB` connects Mongoose, but audit reports are currently returned synchronously in memory).
- **AI Review & RAG Pipeline:** AI-generated code review comments (Google Gemini / OpenAI), vector indexing (Pinecone), and LangChain.js retrieval.
- **Authentication:** User accounts and JWT protection.
- **Enhanced UI Features:** Monaco Editor integration (currently uses a custom line-numbered code viewer), folder-picker upload (`webkitdirectory`), interactive visual graph diagrams, and on-demand Change Impact (`POST /api/impact`) UI.

---

## 2. Supported Languages & File Formats

Allowed extensions are strictly controlled from one central source of truth (`server/src/config/supportedExtensions.js`), shared by Multer upload validation, `fileReader.js`, and the frontend `<input accept="...">`:

| Category | Supported Languages / Formats | Extensions | Processor |
|---|---|---|---|
| **12 Official Programming Languages** | JavaScript, TypeScript / TSX, Python, Java, C, C++, C#, Go, Rust, PHP, Kotlin, Swift | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.py`, `.pyw`, `.java`, `.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.cs`, `.go`, `.rs`, `.php`, `.kt`, `.kts`, `.swift` | Tree-sitter WASM (`treeSitterEngine.js`, `universalProcessor.js`, `languageAdapters.js`) |
| **Configuration, Data & Docs (6 formats)** | JSON, YAML, TOML, XML, SVG, Markdown | `.json`, `.yaml`, `.yml`, `.toml`, `.xml`, `.svg`, `.md`, `.markdown` | Specialized extractors (`parsers/extractors/`) |
| **Package & Build Manifests (Offline M4)** | npm, Composer, PyPI, Cargo, Go Modules, Maven, Gradle, NuGet, SwiftPM | `package.json`, `composer.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod` (`.mod`), `pom.xml`, `build.gradle` (`.gradle`), `build.gradle.kts`, `*.csproj`, `Package.swift` | `manifestExtractor.js` + `ecosystemService.js` |
| **Plain Text** | Plain text fallback (line metrics only) | `.txt` | `lineMetrics.js` |

---

## 3. Architecture & Complete Data Flow

```text
User selects files in client/ (FileUploader.tsx)
   │
   ▼  POST /api/upload (multipart/form-data: files + relativePaths)
server/src/middleware/upload.js + controllers/uploadController.js
   ├─ Generates repositoryId & batchId
   ├─ Saves files under server/uploads/<uuid>.<ext>
   └─ Writes sidecar metadata under server/uploads/.meta/<uuid>.<ext>.json
   │
   ├──► Per-file inspection (CodeViewer.tsx)
   │       ├─ GET /api/upload/:filename/content
   │       └─ GET /api/upload/:filename/analysis  (runs analyzeCode for one file)
   │
   └──► Repository-wide audit (FileUploader.tsx "Audit Repository" button)
           │
           ▼  POST /api/audit ({ batchId, repositoryId, fileIds })
        server/src/controllers/auditController.js -> services/auditService.js
           ├─ 1. findUploadedFiles() verifies batch/repo ownership via .meta/
           ├─ 2. readFileContent() + analyzeCode() per file (failures isolated as partial results)
           │      └─ Runs Tree-sitter / extractors + CFG + DFG + Taint + Single-file Static
           ├─ 3. repositoryIndexer.buildRepositoryIndex() across all file envelopes
           │      └─ Runs Dependency Resolver -> Call Graph -> Repo CFG/DFG/Taint/Static -> Architecture -> Change Impact
           └─ 4. Returns JSON report -> rendered by client/src/components/RepositoryAuditPanel.tsx
```

---

## 4. Project Structure

```text
├── client/                              # Next.js 16 (React 19, Tailwind CSS 4, TypeScript)
│   ├── package.json
│   └── src/
│       ├── app/
│       │   ├── layout.tsx               # Root layout & Geist fonts
│       │   ├── globals.css
│       │   └── page.tsx                 # Landing page + backend /api/health indicator
│       └── components/
│           ├── FileUploader.tsx         # Multi-file upload, Audit Repository trigger & error states
│           ├── RepositoryAuditPanel.tsx # Displays audit status, file counts, security/static findings, errors & diagnostics
│           └── CodeViewer.tsx           # Per-file code viewer (line numbers) & Outline tab (metrics, imports, symbols)
│
├── server/                              # Express 5 backend (Node.js)
│   ├── package.json
│   ├── uploads/                         # Runtime uploaded UUID files + .meta/ sidecar JSONs (gitignored)
│   ├── src/
│   │   ├── server.js                    # Express app setup, CORS, /api/upload, /api/audit, /api/health
│   │   ├── config/
│   │   │   ├── db.js                    # Mongoose MongoDB connection helper
│   │   │   └── supportedExtensions.js   # Single source of truth for allowed extensions & path sanitization
│   │   ├── middleware/
│   │   │   └── upload.js                # Multer disk storage, 5 MB/file & 20 files/request limits
│   │   ├── routes/
│   │   │   ├── upload.js                # /api/upload routes
│   │   │   └── audit.js                 # /api/audit routes
│   │   ├── controllers/
│   │   │   ├── uploadController.js      # Upload + /content + /analysis handlers
│   │   │   └── auditController.js       # POST /api/audit validation & HTTP error mapping
│   │   ├── parsers/
│   │   │   ├── treeSitterEngine.js      # Safe web-tree-sitter WASM initialization & handle cleanup
│   │   │   ├── grammarRegistry.js       # Maps extensions to Tree-sitter grammar IDs
│   │   │   ├── languageAdapters.js      # 12 official language adapters & AST helpers
│   │   │   ├── universalProcessor.js    # Unified CST extraction + invokes CFG, DFG, Taint, Static
│   │   │   ├── jsTsProcessor.js         # Shared JS/TS structural helpers
│   │   │   ├── normalizedEnvelope.js    # Normalized Repository Representation schema v1.0.0
│   │   │   └── extractors/              # JSON, YAML, TOML, XML/SVG, Markdown extractors
│   │   └── services/
│   │       ├── fileReader.js            # Safe UUID/meta reader & findUploadedFiles lookup
│   │       ├── lineMetrics.js           # SLOC, blank, comment, total lines
│   │       ├── codeAnalyzer.js          # Single-file analysis orchestrator
│   │       ├── auditService.js          # Repository audit orchestrator (runRepositoryAudit)
│   │       ├── repositoryIndexer.js     # Aggregates envelopes & connects 8 repo-level analyzers
│   │       ├── dependencyResolver.js    # Cross-file import & symbol resolution
│   │       ├── callGraphService.js      # Inter-procedural call graph & cycle detection
│   │       ├── controlFlowService.js    # Intraprocedural CFG & unreachable code detection
│   │       ├── dataFlowService.js       # Reaching definitions DFG & variable diagnostics
│   │       ├── taintAnalysisService.js  # Source-to-sink taint tracking & sanitizer checks
│   │       ├── staticAnalysisService.js # Unified rule engine + CFG/DFG/Taint finding integration
│   │       ├── architectureService.js   # Logical modules, coupling metrics (Ca/Ce/I), entry points, hotspots
│   │       └── changeImpactService.js   # Blast radius & transitive dependency/caller impact simulation
│   └── tests/
│       ├── run.js                       # Sequential child-process test runner (--unit, --integration, --suite, --phase)
│       ├── helpers/                     # testRunner.js & fixtures.js
│       ├── unit/                        # 29 unit suites grouped by subsystem
│       └── integration/                 # phase1IngestionApi.test.js & repositoryAuditApi.test.js
│
├── .gitignore
└── README.md
```

---

## 5. Backend API Reference

### `GET /api/health`
Returns `{ status: "ok", message, timestamp }`. Used by `client/src/app/page.tsx` to display connection status.

### `POST /api/upload`
- **Request:** `multipart/form-data` with `files` (up to 20 files, max 5 MB each) and optional `relativePaths`, `repositoryId`, `batchId`.
- **Response (`201`):**
  ```json
  {
    "success": true,
    "message": "2 file(s) uploaded successfully.",
    "count": 2,
    "repositoryId": "repo-<uuid>",
    "batchId": "batch-<uuid>",
    "files": [
      {
        "originalName": "app.js",
        "relativePath": "app.js",
        "savedAs": "<uuid>.js",
        "repositoryId": "repo-<uuid>",
        "batchId": "batch-<uuid>",
        "size": 512,
        "mimetype": "application/javascript"
      }
    ]
  }
  ```

### `GET /api/upload/:filename/content`
Reads text content safely (up to 1 MB read cap; rejects binary files and invalid/non-UUID filenames to block path traversal).

### `GET /api/upload/:filename/analysis`
Runs `analyzeCode()` on a single uploaded file and returns its normalized envelope (`metrics`, `structure`, `symbols`, diagnostics, etc.).

### `POST /api/audit`
- **Request (`application/json`):**
  ```json
  {
    "batchId": "batch-<uuid>",
    "repositoryId": "repo-<uuid>",
    "fileIds": ["<uuid>.js"],
    "repositoryName": "optional-name"
  }
  ```
  Requires at least one of `batchId`, `repositoryId`, or a non-empty `fileIds` array. Validates ownership consistency via sidecar metadata (`400` invalid selection/filename/metadata, `403` cross-repo ownership mismatch, `404` unknown batch/files).
- **Response (`200`):** `{ "success": true, "audit": { ... } }`
  Key `audit` fields:
  - `schemaVersion` (`"1.0.0"`), `auditId`, `status` (`"completed" | "completed_with_diagnostics" | "partial" | "failed"`)
  - `repository`: `{ id, name, batchId, auditedAt, durationMs, status, totalFiles, succeededFiles, failedFiles }`
  - `files[]`: per-file metrics, symbol/import/diagnostic counts, and finding counts (`staticFindingsCount`, `taintFindingsCount`)
  - `summary`: aggregated file/language/category metrics plus stats for `dependencies`, `callGraph`, `controlFlow`, `dataFlow`, `taintAnalysis`, `staticAnalysis`, and `architecture`
  - `findings`: `{ security, static, byCategoryGroups, bySeverityGroups, byFileGroups, byLanguageGroups }`
  - `diagnostics`: `{ totalDiagnostics, items }`
  - `fileErrors`: per-file failures (isolated so healthy files still complete)
  - `repositoryIndex`: JSON-serializable cross-file repository index (raw file content and live function hooks stripped)

---

## 6. Getting Started & Commands

### Backend (`server/`)
```bash
cd server
npm install
npm start          # Runs Express API on PORT (default 5000)
npm run dev        # Runs with nodemon
```

#### Running Backend Tests
```bash
cd server
npm test                                  # Runs all 31 suites in isolated child processes
npm run test:unit                         # Runs all 29 unit suites
npm run test:integration                  # Runs both HTTP/disk integration suites
node tests/run.js --suite cfg             # Run one suite: ingestion|indexing|dependencies|cfg|dfg|taint|security|ecosystem|static-analysis|repository-insights|audit
node tests/run.js --phase phase2          # Filter by phase: foundation|phase1|phase2|phase3
node tests/unit/dfg/dfgComplete.test.js   # Run any individual test file directly
```

### Frontend (`client/`)
```bash
cd client
npm install
npm run dev        # Starts Next.js dev server on http://localhost:3000
npm run lint       # Runs ESLint
npx tsc --noEmit   # Runs TypeScript type checking
npm run build      # Builds Next.js production bundle (requires network access for next/font/google)
npm run start      # Serves built Next.js app
```

> **Note:** On `next build`, `src/app/layout.tsx` uses `next/font/google` (`Geist` & `Geist Mono`), which requires outbound HTTPS access to `fonts.googleapis.com` during build time in offline/sandboxed environments.

---

## 7. Project Diary & Technical Rulebook (Chronological Log)

Each major milestone below records **What**, **Why**, **How**, **Implementation**, **Errors & Resolution**, and **Questions & Decisions**.

---

### Topic 1: Phase 1 — File Ingestion, Extension Control, & Normalized Envelope (`1.0.0`)

- **What:** Safe upload pipeline, file validation, sidecar metadata storage, specialized config/doc extractors, and a canonical per-file output format (`NormalizedEnvelope`).
- **Why:** If raw uploads can write or read arbitrary paths (`../../.env`) or crash on malformed files, the server is unsafe and fragile. Downstream analyzers also need one predictable structure regardless of whether a file is TypeScript, Rust, or JSON.
- **How:**
  - `upload.js` stores files with random `<uuid><ext>` names (`crypto.randomUUID()`), never raw user filenames, and enforces a 5 MB/file and 20-file limit.
  - `supportedExtensions.js` sanitizes `relativePath` values (POSIX style, rejects drive letters, UNC paths, null bytes, and `..` traversal) and enforces the extension allowlist.
  - `uploadController.js` generates `batchId` and `repositoryId` and saves sidecar JSON files under `server/uploads/.meta/`.
  - `treeSitterEngine.js` wraps `web-tree-sitter` WASM parsing in `try/finally` so `parser.delete()` and `tree.delete()` always release WASM heap memory.
  - `codeAnalyzer.js` routes `.json`/`.yaml`/`.toml`/`.xml`/`.svg`/`.md` to lightweight extractors and supported source code to `universalProcessor.js`, wrapping every result via `normalizedEnvelope.js`.
- **Implementation:** `server/src/config/supportedExtensions.js`, `middleware/upload.js`, `controllers/uploadController.js`, `services/fileReader.js`, `services/codeAnalyzer.js`, `parsers/treeSitterEngine.js`, `parsers/normalizedEnvelope.js`, `parsers/extractors/*`.
- **Errors & Resolution:**
  - *Problem:* Tree-sitter WASM memory leaks when syntax trees or failed parses weren't freed; Ruby (`.rb`) appeared in `grammarRegistry.js` despite not being part of the 12-language commitment.
  - *Resolution:* Guaranteed `try/finally` WASM handle disposal and locked runtime code analysis strictly to the 12 official languages (`LANGUAGE_ADAPTERS`), treating `.rb` and unknown extensions safely as `unsupported`.
  - *Problem:* Uploading files from different folders with identical names (e.g., `src/index.js` and `tests/index.js`) or distinguishing batches failed without saved path/ownership metadata.
  - *Resolution:* Persisted `originalName`, `relativePath`, `repositoryId`, and `batchId` in `.meta/<savedAs>.json` while gracefully tolerating legacy UUID files that predate sidecars.
- **Questions & Decisions:**
  - *Decision (Extension Allowlist — "Option B"):* Only the 12 programming languages + 6 config/doc formats + `.txt` are accepted at upload and read endpoints; binaries and unknown extensions are rejected cleanly.
  - *Decision (12 Official Languages Locked):* Do not expand language count prematurely; make all 12 languages genuinely accurate across every analyzer first.

---

### Topic 2: Phase 2 — Parser Extraction, Dependency Resolution, & Call Graph Correctness

- **What:** Extracting accurate functions, classes, imports, exports, and symbol IDs across all 12 languages, then linking cross-file imports and function calls.
- **Why:** If parser extraction duplicates symbols or misses exports, then the dependency resolver, call graph, CFG, DFG, taint engine, and static analyzer all inherit wrong data.
- **How:**
  - `universalProcessor.js` + `languageAdapters.js` extract AST structures into normalized symbols (`createSymbolId` anchored on `fileId`, kind, name, and line).
  - `dependencyResolver.js` resolves relative imports across normalized POSIX `relativePath` values (including JS/TS index files, Python modules, Go/Java/C#/Rust/PHP/C/C++/Kotlin/Swift conventions) and distinguishes internal files from external packages.
  - `callGraphService.js` resolves local and imported callers/callees and detects recursive call cycles.
- **Implementation:** `parsers/universalProcessor.js`, `parsers/languageAdapters.js`, `parsers/jsTsProcessor.js`, `services/dependencyResolver.js`, `services/callGraphService.js`.
- **Errors & Resolution:**
  - Verified canonical symbol deduplication, multi-language import/export extraction, and cross-file call linking in `unit/indexing/parserExtraction.test.js` and `unit/dependencies/crossLanguageResolution.test.js`.
- **Questions & Decisions:**
  - *Decision:* Keep language-specific AST node handling inside the parsing/extraction layer or dedicated language adapters whenever possible so higher-level graph and analysis logic works on common shapes.

---

### Topic 3: Control Flow Graph (CFG) Fixes

- **What:** Building accurate per-function CFGs (entry, exit, branches, loops, early returns, unreachable code detection).
- **Why:** Downstream DFG, static complexity/dead-code checks, and unreachable-code diagnostics depend on truthful control-flow edges.
- **Errors & Resolution:**
  1. **Statement wrapper unwrapping:** Wrapper nodes around statements in certain grammars prevented statement/branch extraction (`cfgUnwrapping.test.js`). Fixed unwrapping logic in `controlFlowService.js`.
  2. **Branch & `if / else-if / else` merging:** Incorrect branch linking caused wrong merge edges and false unreachable-code alerts (`cfgBranches.test.js`, `cfgComplete.test.js`). Corrected conditional chain construction across all 12 languages.
- **Implementation:** `server/src/services/controlFlowService.js`. Verified with `unit/cfg/cfgFoundation.test.js`, `cfgUnwrapping.test.js`, `cfgBranches.test.js`, and `cfgComplete.test.js`.

---

### Topic 4: Data Flow Graph (DFG) Fixes (Five Confirmed Errors)

- **What:** Tracking parameter definitions, variable declarations/assignments/updates, expression reads, reaching definitions, `DEAD_ASSIGNMENT`, `UNUSED_VARIABLE`, and `USED_BEFORE_DEFINITION`.
- **Why:** Variable diagnostics were producing false positives/negatives across languages, nested functions, branches, and loops.
- **Errors & Resolution (All 5 Fixed in `server/src/services/dataFlowService.js`):**
  1. **Missing variable event extraction:** Added semantic AST extraction for PHP `variable_name`, Kotlin/Swift `simple_identifier`, C/C++ declarators & compound assignments, Go `var_declaration`/`var_spec`/`assignment_statement`, Rust `let_declaration`/`compound_assignment_expr`/`return_expression`, single-param JS arrow functions, and loop init/condition/update expressions—without blindly counting arbitrary identifiers.
  2. **Scope isolation & nested functions:** Isolated block scopes (`let`/`const`/block declarations), prevented variable shadowing collisions using scope-aware symbol tracking, and stopped nested functions/closures/lambdas from leaking locals into the enclosing function's DFG (while keeping captured outer reads).
  3. **Standalone expression reads & member access:** Extracted reads from standalone expression statements and fixed `selector_expression` (Go), `field_expression` (Rust), `member_access_expression` (C#/PHP), and `navigation_expression` (Kotlin/Swift) so property/field names aren't miscounted as variable reads.
  4. **Branch reaching-definition merges:** Fixed `if / else-if / else` reaching-definition propagation, eliminated duplicate def-to-use edges in chained `else-if`, and properly killed overwritten definitions after unconditional reassignments.
  5. **Loop back-edge data flow:** Wired the previously unused `cfg` parameter into a bounded fixed-point reaching-definitions calculation so definitions flow across loop back-edges without infinite cycles and assignments read in subsequent iterations are not falsely flagged as `DEAD_ASSIGNMENT`.
- **Implementation & Verification:** `server/src/services/dataFlowService.js`; verified by `unit/dfg/dfgFoundation.test.js` and `unit/dfg/dfgComplete.test.js`.

---

### Topic 5: Taint Analysis Fixes (Six Confirmed Errors)

- **What:** Tracing untrusted inputs (sources) through assignments, expressions, branches, and loops to dangerous operations (sinks) while respecting sanitization (`taintAnalysisService.js`).
- **Why:** Security findings lose credibility if strings like `"req.body"` trigger false alarms or sanitized/compound expressions misreport risk.
- **Errors & Resolution (All 6 Fixed in `server/src/services/taintAnalysisService.js`):**
  1. **Multi-language coverage:** Updated source, sink, sanitizer, and identifier extraction across all 12 languages inside the shared taint engine.
  2. **False-positive substring source detection:** Removed naive substring matching on raw expression text so string literals or unrelated identifiers containing source names aren't marked tainted.
  3. **Inline source & sanitizer ordering:** Corrected evaluation order so `sanitize(source)` or wrapper calls are not prematurely flagged as unsanitized confirmed taint; preserves `confirmed`, `potential`, and `sanitized` statuses and confidence.
  4. **Compound expressions:** Evaluated all operands in compound expressions (`a + b`, concatenations, etc.) so one sanitized operand never hides another unsanitized tainted operand.
  5. **Destructured / unpacked assignments:** Extracted actual bound identifiers (`const { a, b: alias } = req.body`, tuple unpacking, etc.) instead of storing taint on raw destructuring pattern text.
  6. **Scope isolation & loop back-edges:** Added lexical block/shadow scope tracking, isolated nested functions from outer scope contamination, and added bounded fixed-point iteration over loops so taint introduced later in a loop reaches sinks in subsequent iterations.
- **Questions & Decisions:**
  - *Decision:* Keep taint analysis intraprocedural (within each callable) for now rather than inventing cross-file interprocedural taint before repository audit orchestration existed.
- **Verification:** `unit/taint/taintFoundation.test.js` and `unit/taint/taintComplete.test.js`.

---

### Topic 6: Static Analysis Fixes (Eight Confirmed Issue Groups)

- **What:** Structural bug rules (`BUG-SELF-ASSIGNMENT`, `BUG-IDENTICAL-BRANCHES`, CFG/DFG integration), quality metrics (`QUAL-HIGH-COMPLEXITY`, `QUAL-EXCESSIVE-LENGTH`, `QUAL-EXCESSIVE-PARAMETERS`, `QUAL-EMPTY-BLOCK`), taint integration, severity statistics, and language metadata (`staticAnalysisService.js`).
- **Errors & Resolution (All 8 Groups Fixed):**
  1. **Self-assignment:** Checks actual assignment operator (`=` vs `+=`/`*=`) and supports Go's `assignment_statement` expression lists.
  2. **Identical branches:** Supports Rust/Kotlin `if_expression`, Swift alternative blocks, JS/TS `else if`, Python `elif`, and removes the arbitrary `consText.length > 5` filter in favor of non-empty checking.
  3. **Empty exception handlers:** Supports C++/PHP `compound_statement` and Kotlin/Swift `catch_block` while still treating explanatory comments as non-empty.
  4. **Parameter counting:** Handles C/C++ declarators, Go grouped parameter names (`a, b int` -> 2), Kotlin `function_value_parameters`, Swift direct parameters, and excludes Python `/` & `*` markers as well as implicit `self`/`cls`/`&self`.
  5. **Nested function isolation:** Skips traversing into nested functions/lambdas when analyzing an enclosing function and anchors finding IDs with `functionSymbolId` hash suffixes so repository deduplication attributes findings to the right callable.
  6. **Sanitized taint integration:** Never promotes `status: "sanitized"` or `isSanitized: true` to a confirmed security vulnerability; null-safe handling on `tf.source.expression` and `tf.sink.callee`.
  7. **CFG-less fallback complexity & locations:** Covers multi-language branch/loop/exception AST nodes when CFG is missing, reports accurate branch/loop evidence, uses real function start coordinates, and generates collision-free finding IDs.
  8. **Severity stats & language metadata:** Consistently tracks `warning` in `bySeverity` / `bySeverityGroups`, preserves `language`/`grammarId` per finding, and supports language filtering/grouping.
- **Implementation & Verification:** `server/src/services/staticAnalysisService.js` (with function metadata preserved cleanly from `universalProcessor.js`); verified by `unit/static-analysis/staticFoundation.test.js` and `unit/static-analysis/staticComplete.test.js` (38 assertions).

---

### Topic 7: Backend Test Structure Overhaul

- **What:** Moved 20 ad-hoc permanent test scripts out of `server/scratch/` into a clean hierarchy under `server/tests/` and built a centralized runner (`server/tests/run.js`).
- **Why:** Tests previously lived in a scratch folder with inconsistent names and no single command to run all suites or target one service cleanly—while needing child-process isolation for integration tests that bind ports, write uploads, or patch modules.
- **How:**
  - `server/tests/run.js` discovers suites and runs each in an isolated Node.js child process sequentially via `spawnSync`, reporting per-suite pass/fail and non-zero exit status on failure.
  - Shared genuinely identical boilerplate lives in `tests/helpers/testRunner.js` and `tests/helpers/fixtures.js` without changing any original assertions.
- **Implementation:** `server/tests/run.js`, `server/tests/helpers/*`, `server/tests/unit/*`, `server/tests/integration/*`, `server/package.json` (`test`, `test:unit`, `test:integration`). Verified all 21 suites pass (`npm test` -> 21/21 passed).

---

### Topic 8: Live Workflow Integration — Backend Audit Orchestration (`Task 1`)

- **What:** Connected previously standalone upload storage, single-file `codeAnalyzer.analyzeCode()`, and `repositoryIndexer.buildRepositoryIndex()` into one live HTTP audit endpoint (`POST /api/audit`).
- **Why:** Earlier inspection showed a critical gap: `FileUploader` and `CodeViewer` only hit `/api/upload`, `/content`, and `/analysis`, meaning cross-file `repositoryIndexer.js` and all 8 repo-level analyzers were never invoked during live app usage.
- **How:**
  1. `findUploadedFiles({ batchId, repositoryId, fileIds })` in `fileReader.js` scans `.meta/*.json` (with safe fallback for explicitly named files), validates filename & cross-repo ownership (`403 OWNERSHIP_MISMATCH` if mixed repositories without override), and preserves `relativePath`, `repositoryId`, and `batchId`.
  2. `runRepositoryAudit()` in `auditService.js` runs `analyzeCode()` per file, catches individual file read/binary errors into `fileErrors` + fallback partial envelopes (so one bad file doesn't abort the batch), invokes `buildRepositoryIndex()`, and strips raw file payloads and non-JSON functions via `toSerializableRepositoryIndex()`.
  3. `auditController.js` exposes `POST /api/audit` with strict input validation and HTTP status mapping.
- **Implementation & Verification:** `server/src/services/fileReader.js`, `server/src/services/auditService.js`, `server/src/controllers/auditController.js`, `server/src/routes/audit.js`, `server/src/server.js`, and `server/tests/integration/repositoryAuditApi.test.js` (5 integration tests passing; full 21-suite `npm test` passing).

---

### Topic 9: Minimal Frontend Repository Audit Integration (`Task 2`)

- **What:** Wired `FileUploader.tsx` to preserve `repositoryId` and `batchId` from `POST /api/upload`, call `POST /api/audit` on demand via an `"Audit Repository"` button, and render the returned audit report in `RepositoryAuditPanel.tsx` alongside the existing `CodeViewer`.
- **Why:** Without frontend wiring, users could upload files and view one file's outline at a time, even though the upload button said `"Upload & Audit Files"`, without ever triggering or seeing repository-wide findings.
- **How:**
  - Updated `UploadSuccessResponse` in `FileUploader.tsx` to store `repositoryId` and `batchId`.
  - Added `handleAuditRepository` with in-flight deduplication (`isAuditing` + `auditInFlightRef`), stale-batch protection (`uploadGenerationRef`) when users pick or upload new files, meaningful error banners, and re-run capability.
  - Created `RepositoryAuditPanel.tsx` typed directly to the `POST /api/audit` JSON response to show audit status, file counts (`totalFiles`, `succeededFiles`, `failedFiles`), security and static finding counts, detailed security/static finding lists, and conditional `fileErrors` and `diagnostics.items`.
  - Kept `CodeViewer.tsx` (`code` and `outline` tabs) unchanged.
- **Implementation:** `client/src/components/FileUploader.tsx`, `client/src/components/RepositoryAuditPanel.tsx`.
- **Verification & Current Limitation:**
  - Verified cleanly: `npm run lint` (pass), `npx tsc --noEmit` (pass), and `npm run build` (pass when run with network access to `fonts.googleapis.com`; fails offline because of `next/font/google`).
  - **Not yet verified:** Live Chrome E2E interaction against the running backend could not be automated because Chrome DevTools remote debugging was not active in this session.
- **Questions & Decisions:**
  - *Decision (Scope Control):* Keep Task 2 strictly minimal—explicit `"Audit Repository"` trigger and summary/findings panel only—deferring folder-picker UI (`webkitdirectory`), MongoDB persistence, and RAG/AI review to later focused milestones.

---

### Topic 10: Repository Intelligence Report UI (`RepositoryAuditPanel.tsx` & `CodeViewer.tsx`)

- **What:** Expanded the frontend audit panel into the full 6-section **Repository Intelligence Report** and added line-numbered source viewing + click-to-line navigation in `CodeViewer.tsx`.
- **Why:** Inspection of the backend `/api/audit` payload showed rich repository data (dependency graph, call graph, architecture hotspots/modules/layers, file rollups) that was previously hidden, and revealed that `audit.findings.static` repeats taint findings already present in `audit.findings.security` under the same `id` (`SEC-*`).
- **How:**
  - `RepositoryAuditPanel.tsx` organizes results into: (1) Executive Overview, (2) Security & Taint Risks (separating Active Risks from Sanitized Data Flows with propagation paths), (3) Bugs & Code Quality (filtering out `category === "security"` and `securityIdSet` IDs so security findings are never shown twice, while preserving `id`, `evidence`, `remediation`, and enclosing `functionName`), (4) Dependencies & Call Graph, (5) Architecture Insights, and (6) File Breakdown & Diagnostics.
  - Added optional `navigationTarget` to `CodeViewer.tsx` and rendered individual numbered lines with target-line highlighting and smooth scroll when clicking a finding's file/line button.
- **Implementation & Verification:** `client/src/components/RepositoryAuditPanel.tsx`, `client/src/components/CodeViewer.tsx`, `client/src/components/FileUploader.tsx`. Verified via `npm run lint`, `npx tsc --noEmit`, `npm run build`, and Node payload deduplication check; live Chrome UI interaction remains pending Chrome DevTools remote debugging.

---

### Topic 11: Level 1 Call Graph Built-in Globals & String Method Chains

- **What:** Fixed Call Graph `unresolved` classifications on JavaScript built-in globals (`String(name)`, `new Date()`) and provable built-in string method chains (`String(name).trim()`, `String(name).trim().toLowerCase()`), while keeping untyped parameter calls (`values.reduce(...)`) unresolved.
- **Why:** Built-in constructors existed only in `KNOWN_EXTERNAL_RECEIVERS` (for static calls like `String.fromCharCode`), not non-member calls (`receiver: null`), and chained receivers stored only raw expression text (`"String(name)"`), hiding built-in types from Strategy C.
- **Implementation & Verification:** `server/src/services/callGraphService.js` (`JS_TS_BUILTIN_GLOBALS`, `inferJsBuiltinStringReceiver`, `JS_STRING_PROTOTYPE_METHODS`, precedence-safe Strategy C checks scoped strictly to JS/TS files) and `server/tests/unit/dependencies/callGraph.test.js` (9 new assertions; **19 passed, 0 failed**). Remaining limitation: assigned local string variables (e.g. `const s = String(x); s.trim();`) and TS parameter type annotations are not yet tracked across variable bindings in Call Graph.

---

### Topic 12: Level 2 Static Analysis Correctness Improvements (`CFG`, `DFG`, & `Complexity`)

- **What:** Addressed three issues discovered during Level 2 testing (`intentional-bugs.js` and `complexity.js`):
  1. **Unreachable comment false positives:** Trailing comments after early exits (such as `console.log(...); // expected: unreachable code` at line 13) generated a duplicate `BUG-UNREACHABLE-CODE` finding pointing at the comment text, and comments inside blocks produced bogus CFG `basic_block` nodes.
  2. **Unread variable overwritten dead assignments:** Variables with `0` total reads (`let temporary = 10; temporary = 20;`) reported only `UNUSED_VARIABLE` and skipped all `DEAD_ASSIGNMENT` checks, hiding the overwritten earlier assignment at line 8.
  3. **Cyclomatic complexity discrepancy:** `classifyRecord()` reported complexity `9` with CFG (8 `if`/`else if` statements + 1) versus `10` in the CFG-less fallback because ternary/conditional expressions inside statements were omitted when `cfg.metrics` was present.
- **Why:** False unreachable findings on comments erode developer trust, missing `DEAD_ASSIGNMENT` on overwritten unread variables hides redundant stores, and CFG vs fallback complexity should agree cleanly without lowering `maxCyclomaticComplexity`.
- **How & Implementation:**
  1. **CFG non-executable filtering (`server/src/services/controlFlowService.js`):** Added `NON_EXECUTABLE_STATEMENT_TYPES` (`comment`, `line_comment`, `block_comment`, `multiline_comment`, `empty_statement`) + `isExecutableStatementNode()`, applied in `unwrapStatements()`, conditional `else`/alternative extraction, switch default cases, `finally` bodies, and guarded in `processStatements()` before the `currentIn === null` check. Python `pass_statement` remains executable syntax, and `staticAnalysisService.js`'s independent `QUAL-EMPTY-BLOCK` comment check is unchanged.
  2. **CFG exit-kill analysis (`server/src/services/dataFlowService.js`):** Extended `solveReachingDefinitionsWithCfg()` to track reachable mapped definitions (`mappedReachableDefIds`) and definitions still live at CFG `"exit"` (`exitLiveDefIds` when `"exit"` is reachable). When `varReads.length === 0`, `buildFunctionDataFlowGraph()` still emits `UNUSED_VARIABLE` on `primaryDef`, and emits `DEAD_ASSIGNMENT` **only** for earlier initialized/assigned definitions killed along all paths before function exit—never on single-assignment unread vars (`let unusedValue = 42;`), final unread stores (`temporary = 20;`), or surviving/mutually-exclusive branch assignments.
  3. **Consistent complexity (`server/src/services/staticAnalysisService.js`):** Added `INLINE_CONDITIONAL_EXPR_TYPES` (`ternary_expression`, `conditional_expression`) counted in `analyzeCodeQuality()` when `cfg` is present, skipping nested functions (`NESTED_FUNCTION_TYPES`) and keeping `maxCyclomaticComplexity` unchanged at `10` (and without introducing Cognitive Complexity).
- **Questions & Decisions:**
  - *Decision (No threshold lowering):* `classifyRecord()` in `complexity.js` has cyclomatic complexity `10` (8 `if`/`else if` + 1 ternary + 1). Because `QUAL-HIGH-COMPLEXITY` triggers at `> 10` (`>= 11`), NOT flagging `classifyRecord()` is expected under McCabe complexity; nesting-penalized Cognitive Complexity was intentionally deferred rather than conflating the two metrics.
- **Regression Tests & Verification:**
  - `server/tests/unit/cfg/cfgComplete.test.js`: Added tests for unreachable statement + comment, comment-only after `return`, reachable comments, comment-only `if`/`else`/`finally` blocks, empty `;` statements, and Python `pass_statement` preservation (**32 passed, 0 failed**; all 4 CFG suites passed).
  - `server/tests/unit/dfg/dfgComplete.test.js`: Added tests for unread single assignment, unread overwritten assignment (`DEAD_ASSIGNMENT` on first store only), conditional surviving definitions, and mutually exclusive unread branches (**23 passed, 0 failed**; both DFG suites passed).
  - `server/tests/unit/static-analysis/staticComplete.test.js`: Added tests for Level 2 `intentional-bugs` patterns, ternary/conditional CFG vs fallback parity (`classifyRecord()` = `10` without triggering), triggering at `11 > 10`, and nested-function boundary isolation (**40 passed, 0 failed**; both static suites passed).
  - Complete backend regression suite (`cd server && npm test`): **21 passed, 0 failed, 21 total** (`exit=0`).
- **Remaining Limitations:**
  - Cognitive Complexity (nesting-depth penalties) is still unimplemented.
  - When `cfg` is unavailable (`cfg = null`), `varReads.length === 0` falls back cleanly to reporting only `UNUSED_VARIABLE` rather than guessing `DEAD_ASSIGNMENT` without CFG exit paths.
  - Inline switch-expression branches (if any exist outside `ternary_expression`/`conditional_expression`) are still counted per switch statement in CFG vs per case in fallback.

---

### Topic 13: Level 3 Call Graph Expansion — Chained Function, Member & Factory Resolution (2026-12-09)

- **What:** Expanded JavaScript/TypeScript Call Graph receiver inference in `callGraphService.js` (with lightweight CST hint extraction in `universalProcessor.js`) so provable chained calls across built-in return types, typed/initialized class instances, factory functions, and optional chaining resolve cleanly without speculative guessing.
- **Confirmed Root Causes:**
  1. **Raw Text Receiver Flattening:** Chained calls stored only the raw receiver string (`Number(total)` or `order.items`), preventing structured inspection of inner `call_expression` or `member_expression` nodes.
  2. **Missing Non-String Built-in Prototypes & Static Factories:** Only string primitives/constructors were modeled, leaving numeric (`Number(total).toFixed(2)`), array literal / factory (`Array.from(values).map(...)`, `Object.keys(data).filter(...)`), and collection prototype chains unresolved.
  3. **No Local Initializer, Class Field, or Return-Type Evidence:** Even within single-repo OOP classes (`new User().getProfile().getName()`, `new Order().items.reduce(...)`, `factory().create().execute()`), the analyzer did not record local bindings, TS type annotations, initialized class fields (`this.items = []`), or simple callable return expressions.
- **Patterns Now Supported:**
  - **Built-in constructor & static factory chains:** `Number(x).toFixed(2)`, `Number(x).toFixed(2).trim()`, `String(x).trim()`, `Array.from(v).map(...)`, `Object.keys(d).filter(...)`, and typed array literals (`const nums = [1, 2]; nums.map(...).filter(...).reduce(...)`).
  - **Typed / initialized class & factory chains (same-file & cross-file):** `order.items.reduce(...)` when `order` is typed/instantiated as `Order` with typed/initialized `items: number[]` or `this.items = []`, `user.getProfile().getName()`, `svc.getClient().connect()`, and `factory().create().execute()` when return types or constructors are statically observable.
  - **Optional chaining & nested calls:** `user?.getProfile()?.getName()`, `Number(total)?.toFixed(2)`, `format(Number(total))`, and `calculate(getValue())`, extracting independent edges with accurate caller attribution and zero duplicates.
- **Deliberately Left Unresolved / Ambiguous (and Why):**
  - **Untyped parameters & unknown receivers (`values.reduce(...)`, `order.items.reduce(...)` on untyped `order`, `getItems().filter(...).map(...).join()`):** Parameter or property names alone do not prove runtime types, so keeping them `unresolved` (`dynamic_or_unknown_receiver`) prevents false positives.
  - **Shadowed built-in names (`function Number(x) { ... }`, imported `String`):** Local or imported declarations take precedence over global built-ins, preventing false external prototype edges on shadowed calls.
  - **Unimported multi-candidate symbols (`notifyAll()`):** Remain `ambiguous` (`multiple_global_candidates`).
- **Files Changed & Verification:** Updated `server/src/services/callGraphService.js`, `server/src/parsers/universalProcessor.js`, and `server/tests/unit/dependencies/callGraph.test.js`. Initial Level 3 suite passed 29/29; see Topic 14 for follow-up edge-case hardening and current 37/37 verification results.
- **Remaining Limitations:** Evidence-based chaining currently covers provable JS/TS single-hop initializers, class fields, TS annotations, and unambiguous return expressions; runtime dynamic mutations, complex control-flow unions, dependency-injection containers, and deep Python/Go/Rust/Java multi-hop return-type chains remain conservatively `unresolved`.

---

### Topic 14: Call Graph Edge-Case Hardening — Reassignment Tombstones & Shadowed Built-in Receivers (2026-12-09)

- **What:** Fixed two edge-case defects identified during the final Level 3 Call Graph inspection in `server/src/services/callGraphService.js`: stale `localClassBindingsByScope` retention after non-constructor reassignments, and missing shadowing guards on JS/TS `KNOWN_EXTERNAL_RECEIVERS`.
- **Issues & Root Causes:**
  1. **Stale `localClassBindingsByScope` after reassignment:** `localClassBindingsByScope` only detected conflicts between two class constructor assignments, so `let x = new User(); x = getUnknown();` or `x = "text";` invalidated `scopeVarHints` to `null` while leaving `x -> User` active in Strategy A and `resolveExprType`'s `localBindings` check.
  2. **Shadowed built-in receivers in Strategy C:** Checking `KNOWN_EXTERNAL_RECEIVERS.has(receiver)` without a JS/TS shadowing check caused `Array.from(data)` to be marked `external` even when `Array` was locally declared or imported.
- **How They Were Fixed:**
  - Added conflict-tombstone propagation (`scopeVarHints[scope][var] === null`) in `resolveExprType()`, `localClassBindingsByScope` construction cleanup, Strategy A lookup, and `augmented_assignment_expression` handling without introducing flow-sensitive type inference.
  - Guarded JS/TS `KNOWN_EXTERNAL_RECEIVERS` and `isKnownJsBuiltinGlobal` in Strategy C with `!hasSameFileOrImportedSymbol(fileId, ...)`, matching `resolveExprType()` while leaving unshadowed `Array.from`, `console.log`, `Math.max`, external imports, and non-JS/TS languages unchanged.
- **Files Changed & Exact Verification Results:**
  - Updated `server/src/services/callGraphService.js` and `server/tests/unit/dependencies/callGraph.test.js` (Sections `12.1`–`12.8`). Initial edge-case suite passed 37/37; see Topic 15 for scope-aware lexical shadowing and current 49/49 verification results.
- **Remaining Limitations:** Type checking remains per-function flow-insensitive without full CFG/DFG alias or control-flow narrowing; see Topic 15 for ordinary variable and parameter shadowing support added afterward.

---

### Topic 15: Scope-Aware JavaScript/TypeScript Built-in Lexical Shadowing (2026-12-09)

- **The Problem:**
  1. Ordinary JS/TS bindings (`const`, `let`, `var`, function/method parameters, parenthesized and single-parameter arrow functions, default/rest/destructured parameters, `catch`, and `for...of`/`for...in` bindings) are not registered as call-graph symbols in `symbolInventory`, so built-in receivers or constructors with those names (`const Array = customObject; Array.from(data)`, `function f(Array) { Array.from(data); }`) were still falsely classified as global built-in external calls.
  2. File-wide `symbolsByFileAndName` lookup (`hasSameFileOrImportedSymbol()`) flattened nested `function`/`class` declarations across the entire file, causing a nested `function Array()` or `class String` inside one function to wrongly suppress global built-ins or mismatch direct calls in unrelated sibling functions.
  3. Cross-function return inference needed to evaluate returned expressions under the callee's own lexical shadow environment (not the caller's or an unshadowed global assumption).
- **Why File-Wide Symbol Lookup Was Insufficient:** `symbolInventory` does not model local variables, untyped parameters, block scope (`let`/`const` vs hoisted `var`), or closure nesting, and cannot distinguish a top-level declaration from an unreachable declaration nested inside an unrelated function body.
- **The Scope-Aware Solution (`server/src/services/callGraphService.js`):**
  - Added `extractBoundPatternNames()` and `createJsScopeTracker()` over the JS/TS Tree-sitter CST (`javascript`, `typescript`, `tsx`) using span-based node keys (`nodeSpanKey`) safe across WASM `SyntaxNode` wrapper allocations.
  - Modeled ECMAScript function scopes (parameters, named function expressions, body-hoisted `var` without crossing inner functions), block scopes (`program`, `statement_block`, `for_statement`, `for_in_statement`, `catch_clause`, `switch_body`), and closure inheritance from enclosing scopes without leaking nested bindings back out to parent or sibling functions.
  - Attached per-call-site `shadowedBuiltins` and `localVarParamShadows` in `extractCallSitesFromCst()`, extracted `moduleShadowedBuiltins` and per-callable `callableShadowedBuiltins` (including block-scoped `return_statement` checks) in `extractCallGraphHintsFromCst()`, and applied `isJsBuiltinShadowed()` + `getCallableShadowSet()` consistently across `resolveExprType()`, Strategy A (preventing unreachable nested functions/classes from intercepting built-ins), Strategy B2, and Strategy C without altering the 10 other supported languages.
- **Files Changed & Exact Verification Results:**
  - Updated `server/src/services/callGraphService.js` and `server/tests/unit/dependencies/callGraph.test.js` (Sections `13.1`–`13.12`).
  - `node tests/unit/dependencies/callGraph.test.js` (from `server/`): **49 passed, 0 failed**.
  - `node tests/unit/dependencies/crossLanguageResolution.test.js` (from `server/`): **10 passed, 0 failed**.
  - `npm test` (from `server/`): **21 passed, 0 failed, 21 total suites** (`exit=0`).
- **Remaining Limitations:** Lexical shadowing accurately tracks built-in/external identifier shadowing in JS/TS across blocks, functions, and closures; however, positive *type* propagation via `scopeVarHints` remains per-function flow-insensitive without full CFG/DFG type narrowing, and dynamic property mutations or cross-language built-in shadowing in the remaining 10 languages remain unchanged by design.

---

### Topic 16: Six-Milestone Security & Taint Analysis Engine (2026-12-09)

- **What:** Implemented the complete six-milestone Security & Taint Analysis Engine across declarative rules (`M1`), extended intra-procedural analysis (`M2`), bounded cross-file inter-procedural analysis (`M3`), offline ecosystem & framework detection (`M4`), field-/path-sensitive data flow & HOF callbacks (`M5`), and precision reporting/suppressions/baseline matching (`M6`).
- **Locked Architectural Decisions:**
  1. **Strict Exported Function Handling:** Uncalled exported functions produce 0 findings by default (`strictPublicEntrypoints: false`) and emit `"potential"` (never `"confirmed"`) only when `strictPublicEntrypoints: true`.
  2. **HTML Template Returns vs DOM/Response Sinks:** Returning interpolated HTML strings from pure helpers emits `"potential"` XSS unless confirmed at a browser/response rendering sink (`res.send`, `innerHTML`, `outerHTML`, `dangerouslySetInnerHTML`). `.textContent` is explicitly excluded.
  3. **Targeted Manifest Allowlist:** Expanded `server/src/config/supportedExtensions.js` strictly for approved build/manifest extensions (`.mod`, `.gradle`, `.csproj`) alongside `.json`, `.toml`, `.xml`, `.txt`, `.kts`, `.swift`, while keeping unsafe binary/script extensions blocked.
  4. **Evidence-First Sink Matching:** Sink rules prioritize exact imported module+symbol bindings first and strict explicit receiver allowlists second (eliminating unsafe partial substring receiver matches like `rLower.includes(...)`); unknown receivers stay unflagged/`potential`.
  5. **WASM Resource Lifecycle Safety:** All cross-function summaries (`taintSummary`) and inline suppression directives (`inlineSuppressions`) are pure serializable JSON extracted during `processSourceCode` before `releaseParseResources()` runs.
- **How It Works & Key Files:**
  - **Registry (`server/src/security/registry/`):** `baseCategories.js`, `ruleSchema.js`, `index.js`, 10 language rule packs under `languages/`, and 8 framework packs under `frameworks/`.
  - **Intra & Field/Path/HOF Data Flow (`server/src/services/taintAnalysisService.js`):** Evaluates expressions under sanitizer-first ordering, tracks bounded member properties (`depth <= 3`), copy aliases, `switch`/`try-catch`/CFG unreachable ranges, path-sensitive validation guards (`typeof`, negative early returns, allowlist checks), HOF `.map`/`.forEach` callbacks, closure captures, and module-level top scripts.
  - **Framework & Manifest Detection (`server/src/parsers/extractors/manifestExtractor.js`, `server/src/security/ecosystemService.js`, `server/src/parsers/universalProcessor.js`):** Extracts dependency packages/versions offline (explicitly reporting `vulnerabilityDatabaseAvailable: false` rather than fabricating CVEs) and seeds Express/Fastify, Flask/Django/FastAPI, Spring, and ASP.NET route/controller entrypoints.
  - **Inter-Procedural Solver (`server/src/security/interproceduralTaintService.js`):** Bounded fixed-point worklist (`MAX_CALL_DEPTH = 8`, `MAX_WORKLIST_ITERATIONS = 500`) solving caller-to-callee param sinks, source-getter returns, wrapper sanitizer upgrades, and recursive cycles via Call Graph edges (conservatively ignoring ambiguous dynamic dispatch).
  - **Suppressions, Baselines & Reporting (`server/src/security/suppressionService.js`, `staticAnalysisService.js`, `repositoryIndexer.js`, `auditService.js`, `auditController.js`, `client/src/components/RepositoryAuditPanel.tsx`):** Computes deterministic `fp_*` hashes, applies inline `// audit-ignore` and optional `baselineFingerprints`, keeps `staticAnalysis` security findings synchronized 1:1 with `taintAnalysis`, and surfaces CWE/scope/framework badges, cross-file steps, ecosystem summary, and suppressed items additively in the UI.
- **Verification:**
  - `cd server && node tests/run.js --suite security`: **6 passed, 0 failed, 6 total** (`registryValidation` 6/6, `taintIntraExtended` 8/8, `taintInterprocedural` 5/5, `frameworkEcosystem` 4/4, `advancedDataFlowTaint` 5/5, `securityRegressionPrecision` 4/4 including live `/api/upload` + `/api/audit`).
  - `cd server && npm test`: **27 passed, 0 failed, 27 total suites (`exit=0`)**.
- **Known Scope Boundaries & Limitations:**
  - Offline dependency version extraction does **not** perform CVE advisory matching (`vulnerabilityDatabaseAvailable: false`).
  - Field sensitivity caps at depth 3 / 16 fields per object root and inter-procedural propagation caps at depth 8 to guarantee predictable latency and termination.
  - Path-sensitive guards recognize syntactic patterns (`typeof`, `Number.isInteger/isFinite`, `startsWith`, allowlist checks, negative early returns) rather than full SMT constraint solving.

---

### Topic 17: Security Report — Individual Detected Sources & Sinks Visibility (2026-12-11)

- **What & Why:** Previously, the **Security & Taint Risks** section of `RepositoryAuditPanel.tsx` showed only aggregate counters (`Sources: N · Sinks: M`), hiding individual source and sink detections that did not participate in an active or sanitized vulnerability finding (for example, uncalled helper sinks or unused input reads).
- **Where Records Originate & How They Flow:**
  1. Per-function `analyzeFunctionTaint()` in `server/src/services/taintAnalysisService.js` already records individual `sourcesIdentified` (`ruleId`, `type`, `category`, `framework`, `confidence`, `expression`, `line`, `location`) and `sinksIdentified` (`ruleId`, `category`, `severity`, `confidence`, `matchEvidence`, `cwe`, `owasp`, `framework`, `callee`, `receiver`, `line`, `location`).
  2. `buildRepositoryTaintAnalysis()` now aggregates deduplicated repository-level `sources[]` and `sinks[]` arrays across all analyzed files and functions (keyed by file, rule/category, callee, line, column, and byte span so distinct occurrences of the same API remain separate while preventing aggregation duplicates), setting `stats.totalSourcesIdentified === sources.length` and `stats.totalSinksIdentified === sinks.length` with zero changes to detection rules, vulnerability classification, suppressions, or finding counts.
  3. `auditService.js` (`runRepositoryAudit`) exposes `audit.findings.sources` and `audit.findings.sinks` alongside `audit.repositoryIndex.taintAnalysis.{sources,sinks}`.
  4. `client/src/components/RepositoryAuditPanel.tsx` adds collapsible **Detected Sources (N)** and **Detected Sinks (N)** sections with category/rule/confidence/CWE/framework badges, empty states (`No sources detected.` / `No sinks detected.`), and click-to-open line navigation via `CodeViewer`.
- **Files Changed:** `server/src/services/taintAnalysisService.js`, `server/src/services/auditService.js`, `client/src/components/RepositoryAuditPanel.tsx`, `server/tests/unit/security/securityRegressionPrecision.test.js`, and `README.md`.
- **Verification Results:**
  - `cd server && node tests/run.js --suite security`: **6 passed, 0 failed** (including multi-file same-API occurrences, non-finding sources/sinks, empty inventories, count consistency, and live HTTP `/api/upload` + `/api/audit` verification in `securityRegressionPrecision.test.js` 5/5).
  - `cd server && node tests/run.js --suite audit`: **1 passed, 0 failed** (`repositoryAuditApi.test.js` 5/5).
  - `cd server && npm test`: **27 passed, 0 failed, 27 total suites (`exit=0`)**.
  - `cd client && npx tsc --noEmit`: passed (`exit=0`).
  - `cd client && npx eslint src/components/RepositoryAuditPanel.tsx`: passed (`exit=0`).
- **Remaining Limitations / Unverified Status:** Interactive browser rendering of the new **Detected Sources** and **Detected Sinks** accordions against the running UI was not executed in Chrome in this step; only TypeScript, component ESLint, backend unit tests, and live Express HTTP API responses were verified directly.

---

### Topic 18: Language Ecosystem Metadata Layer (E1–E4) (2026-12-11)

- **What:** Implemented the complete **Language Ecosystem Metadata Layer (Milestones E1–E4)** across offline standard-library catalogs, hardened manifest & lockfile intelligence, early repository pipeline orchestration, dependency/call-graph API origin tagging, security/static provenance alignment, and UI reporting.
- **Why:** Previously, ecosystem detection ran late in `repositoryIndexer.js` after dependency resolution and call-graph construction, global built-in receiver sets leaked across unrelated languages (e.g., `fmt` or `console`), internal Go/Composer module prefixes resolved as unknown external imports, CommonJS `module.exports = require(...)` barrels lost exported symbols, and dependency/call/finding records lacked structured `apiOrigin` and `packageRef` provenance.
- **How & Architecture Decisions:**
  1. **E1 — Offline Language-Scoped Registry (`server/src/services/ecosystemCatalogs.js`):** Centralized language-scoped built-in globals, receivers, and standard-library modules/prefixes for all 12 supported languages (JS, TS/TSX, Python, Java, Kotlin, C, C++, Go, C#, Rust, PHP, Swift), fixed `goWeb.js` ecosystem identifier (`"go"` instead of `"gomod"`), and eliminated cross-language global built-in leakage in `callGraphService.js`.
  2. **E2 — Manifest & Package Intelligence Hardening (`server/src/parsers/extractors/manifestExtractor.js`, `server/src/security/ecosystemService.js`, `client/src/components/FileUploader.tsx`):** Added lockfile/manifest support within existing extensions (`package-lock.json` v1 & v2/v3, `npm-shrinkwrap.json`, `vcpkg.json`, `conanfile.txt`, `package.json` workspaces/exports, `composer.json` PSR-4 autoload, `go.mod` module/`go` version/`// indirect`, `pom.xml` `<properties>` substitution, `.csproj` `Sdk`/`TargetFramework` ASP.NET detection), correlated declared vs. locked & direct vs. transitive versions into Schema `1.0.0`, flagged malformed manifests and version conflicts (`MALFORMED_MANIFEST`, `MANIFEST_VERSION_CONFLICT`), used PEP-503/npm exact canonical matching without substring false positives, updated `FileUploader.tsx` `<input accept>` with `.mod,.gradle,.csproj`, and preserved `vulnerabilityDatabaseAvailable: false`.
  3. **E3 — Early Orchestration & API Origin Resolution (`server/src/services/repositoryIndexer.js`, `dependencyResolver.js`, `callGraphService.js`, `universalProcessor.js`):** Moved `buildEcosystemMetadata()` to **Step 6.5** ahead of Dependency Resolution and Call Graph construction; resolved Go `module`-prefixed imports and Composer PSR-4 namespaces locally; propagated CommonJS `module.exports = require(...)` wildcard re-exports; attached additive `apiOrigin` (`project` | `builtin` | `stdlib` | `third_party` | `framework` | `unknown` plus `unresolved` | `ambiguous` in call graph) and `packageRef` while preserving existing `isExternal`/`status`/`resolutionMethod` fields; tracked `usedInFiles` and emitted `UNDECLARED_EXTERNAL_IMPORT` & `UNUSED_DECLARED_DEPENDENCY` diagnostics.
  4. **E4 — Security & Reporting Alignment (`server/src/parsers/universalProcessor.js`, `server/src/security/interproceduralTaintService.js`, `server/src/services/taintAnalysisService.js`, `staticAnalysisService.js`, `client/src/components/RepositoryAuditPanel.tsx`):** Wired `paramTypeNames` matching (`NextRequest`/`Request` for `react-next`) in `detectEntrypointSpec()`, carried `apiOrigin`, `packageRef`, `ecosystemConfidence`, and `frameworkProvenance` additively onto sources, sinks, taint findings, and synchronized static findings without altering finding status/severity/suppression rules, and expanded `RepositoryAuditPanel.tsx` with structured **Ecosystem, Manifests & Frameworks** tables/diagnostics and per-item `apiOrigin`/`packageRef` badges (explicitly noting CVE lookup is offline/disabled).
- **Files Created & Changed:**
  - Created: `server/src/services/ecosystemCatalogs.js`, `server/tests/unit/ecosystem/manifestIntelligence.test.js`, `server/tests/unit/ecosystem/apiOriginResolution.test.js`, `server/tests/unit/ecosystem/ecosystemIntegration.test.js`.
  - Updated: `server/src/security/registry/frameworks/goWeb.js`, `server/src/parsers/extractors/manifestExtractor.js`, `server/src/security/ecosystemService.js`, `server/src/parsers/universalProcessor.js`, `server/src/services/repositoryIndexer.js`, `server/src/services/dependencyResolver.js`, `server/src/services/callGraphService.js`, `server/src/security/interproceduralTaintService.js`, `server/src/services/taintAnalysisService.js`, `server/src/services/staticAnalysisService.js`, `server/tests/run.js`, `client/src/components/FileUploader.tsx`, `client/src/components/RepositoryAuditPanel.tsx`, and `README.md`.
- **Errors Encountered & Resolved:** During new suite creation, `testRunner.js` exports `runTest` (not `test`), `extractManifestData` expects an options object `{ content, filename, relativePath }`, React/Next framework pack uses ID `"react-next"`, `manifestExtractor` emits `MALFORMED_MANIFEST` diagnostics and `exportsField`/`psr4Autoload` project metadata keys, and `npm` package canonicalization preserves underscores (`lodash_es`) while `pypi` collapses `_` and `.` per PEP-503. Fixing the new test helpers and assertions to match actual Schema `1.0.0` contracts brought all new tests to green without modifying core semantics.
- **Exact Verification Results:**
  - `cd server && node tests/run.js --suite ecosystem`: **3 passed, 0 failed, 3 total** (`manifestIntelligence.test.js` 6/6, `apiOriginResolution.test.js` 3/3, `ecosystemIntegration.test.js` 2/2).
  - `cd server && npm test`: **30 passed, 0 failed, 30 total suites (`exit=0`)**.
  - `cd client && npx tsc --noEmit`: passed (`exit=0`).
  - `cd client && npx eslint src/components/FileUploader.tsx src/components/RepositoryAuditPanel.tsx`: passed (`exit=0`).
  - `cd client && npm run build`: failed (`exit=1`) solely due to offline Google Fonts fetch (`fonts.googleapis.com` unreachable inside the sandbox).
- **Remaining Limitations:** Live interactive UI testing in Chrome with multi-file uploads containing lockfiles/manifests was not performed in this step; CVE vulnerability matching remains intentionally disabled offline (`vulnerabilityDatabaseAvailable: false`).

---

### Topic 19: Metadata Intelligence, Analysis Reliability & Human-Readable Report Clarity (2026-12-11)

- **What & Why:** Follow-up repository audit testing revealed three systemic usability and accuracy issues across backend metadata parsing, security/taint completeness, and frontend reporting:
  1. **Manifest vs. Build Script Separation:** Dedicated build/manifest scripts (`Package.swift`, `build.gradle.kts`, `build.gradle`, `settings.gradle`, `settings.gradle.kts`) were routed into Tree-sitter source parsing, creating false `UNDECLARED_EXTERNAL_IMPORT` (`PackageDescription`) diagnostics and polluting the application call graph with build-DSL calls (`plugins`, `mavenCentral`, `.package`).
  2. **Hidden Partial Security Failures & Missing Taint Flows:** Repositories without recognized web entrypoints or sources sometimes showed zero security findings without explaining why, while top-level script sinks (`moduleTaint` with `sourcesCount === 0`), multi-hop cross-file call results (`callDeps` returning tainted data), Python `typed_default_parameter` signatures (`FastAPI Query(...)`), CJS `exports.<handler> = (...) => ...` arrows, and unreached DOM/JSX/include sinks were dropped or misattributed.
  3. **UI Duplication & Overly Jargon-Heavy Reporting:** `RepositoryAuditPanel.tsx` rendered duplicate tail blocks (Sources, Sinks, Suppressed Findings, and Ecosystem summaries appeared twice), displayed confusing `"0 files"` package usage counts, and surfaced raw diagnostic codes (`UNDECLARED_EXTERNAL_IMPORT`, `MANIFEST_VERSION_CONFLICT`, `MALFORMED_MANIFEST`) without developer-friendly explanations.
- **How & Architecture Decisions:**
  1. **Manifest Separation & Hardened Parsing (`manifestExtractor.js`, `normalizedEnvelope.js`, `codeAnalyzer.js`, `ecosystemCatalogs.js`, `ecosystemService.js`):**
     - Added `package.swift`, `build.gradle`, `build.gradle.kts`, `settings.gradle`, and `settings.gradle.kts` to `isDedicatedManifestOnlyFile` so they classify cleanly as `fileCategory: "config"` with `supportStatus: "manifest"` (never entering source Call Graph or static analysis).
     - Preserved `supportStatus: "manifest"` in `normalizedEnvelope.js` instead of letting `!languageSupported` overwrite it to `"unsupported"`.
     - Updated `parsePyprojectToml()` to capture `[project.optional-dependencies]`, `[dependency-groups]`, and `[tool.poetry.*]` across bracketed extras (e.g., `python-jose[cryptography]`), added `cargo` hyphen-to-underscore canonicalization (`actix-web` ↔ `actix_web`), normalized specifier whitespace before flagging `MANIFEST_VERSION_CONFLICT`, supported 2-segment Maven org-family correlation, and added `"PackageDescription"` / `"PackagePlugin"` to Swift `stdlibModules`.
     - Distinguished framework provenance explicitly with `declaredInManifest`, `usedInSource`, `usageStatus` (`confirmed_in_source` | `declared_only_inferred`), and `evidenceSources`, capping manifest-only inferences at `confidence: "medium"`.
  2. **Taint Reliability & Analysis Completeness (`universalProcessor.js`, `taintAnalysisService.js`, `callGraphService.js`, `interproceduralTaintService.js`, `djangoFlask.js`, `repositoryIndexer.js`, `auditService.js`):**
     - Named CJS `exports.<name> = (...) => ...` / `module.exports.<name> = (...) => ...` consistently in both `universalProcessor.js` (`extractCallableDescriptor`) and `callGraphService.js` (`extractCallSitesFromCst`) so cross-file call edges attach `callerSymbolId`.
     - Enabled Python `typed_parameter` / `typed_default_parameter` parameter extraction, added `Request`/`WebSocket` parameter type hints in `djangoFlask.js` + `Query`/`Path`/`Body` recognition in `detectEntrypointSpec()`, recorded `callDeps` even when arguments evaluate cleanly for multi-hop cross-file propagation (`callSiteReturnStates` in `interproceduralTaintService.js`), retained `moduleTaint` whenever sinks or outbound calls exist, and recorded clean DOM/JSX/include sinks in `sinksIdentified`.
     - Added structured `analysisCompleteness` (`status`: `"completed"` | `"completed_with_limitations"` | `"partial"` | `"failed"`, `securitySummaryReason`, `limitations[]`, and file/source/sink counters) at audit root, `repository`, and `summary` levels while keeping `vulnerabilityDatabaseAvailable: false`.
  3. **UI Deduplication & Plain-English Formatting (`client/src/utils/ecosystemFormatters.ts`, `client/src/components/RepositoryAuditPanel.tsx`):**
     - Deleted both duplicate tail blocks from `RepositoryAuditPanel.tsx` so Sections 1–6 each appear once, added Analysis Coverage notices to Sections 1 and 2, and replaced the technical ecosystem table with **Section 7: Project Technologies, Dependencies & Frameworks**.
     - Added `ecosystemFormatters.ts` (`formatEcosystemDisplayName`, `formatCompletenessLabel`, `describeManifestFile`, `formatPackageUsage`, `describeFrameworkDetection`, `translateEcosystemDiagnostic`) to separate Dependency Declaration files vs. Lockfiles, replace `"0 files"` with `"Not found in analyzed source"` plus caveats, separate Confirmed-in-source vs. Declared-only frameworks, and translate internal diagnostic codes with plain summaries + collapsible technical evidence.
- **Files Created & Updated:**
  - Created: `client/src/utils/ecosystemFormatters.ts`, `server/tests/unit/ecosystem/uiEcosystemFormatting.test.js`.
  - Updated: `server/src/parsers/extractors/manifestExtractor.js`, `server/src/parsers/normalizedEnvelope.js`, `server/src/services/codeAnalyzer.js`, `server/src/services/ecosystemCatalogs.js`, `server/src/security/ecosystemService.js`, `server/src/security/registry/frameworks/djangoFlask.js`, `server/src/parsers/universalProcessor.js`, `server/src/services/callGraphService.js`, `server/src/services/taintAnalysisService.js`, `server/src/security/interproceduralTaintService.js`, `server/src/services/repositoryIndexer.js`, `server/src/services/auditService.js`, `client/src/components/RepositoryAuditPanel.tsx`, `server/tests/run.js`, `server/tests/unit/ecosystem/manifestIntelligence.test.js`, `server/tests/unit/ecosystem/apiOriginResolution.test.js`, `server/tests/unit/ecosystem/ecosystemIntegration.test.js`, and `README.md`.
- **Errors Encountered & Resolved:**
  - `parsePyprojectToml`'s non-greedy regex `\[([\s\S]*?)\]` truncated on bracket extras like `python-jose[cryptography]>=3.3.0`; replaced with quote-aware character scanning inside brackets.
  - `normalizedEnvelope.js` overwrote `supportStatus: "manifest"` to `"unsupported"` whenever `languageSupported` was `false`; preserved `"manifest"` explicitly.
  - `callGraphService.js` (`extractCallSitesFromCst`) omitted CJS `exports.<name> = (...) => ...` naming, leaving `callerSymbolId: null` on outbound edges and breaking multi-hop cross-file propagation; aligned caller naming with `universalProcessor.js`.
- **Exact Verification Results:**
  - `cd server && node tests/run.js --suite ecosystem`: **4 passed, 0 failed, 4 total** (`manifestIntelligence.test.js` 7/7, `apiOriginResolution.test.js` 4/4, `ecosystemIntegration.test.js` 4/4, `uiEcosystemFormatting.test.js` 7/7).
  - `cd server && npm test`: **31 passed, 0 failed, 31 total suites (`exit=0`)**.
  - `cd client && npx tsc --noEmit`: passed (`exit=0`).
  - `cd client && npx eslint src/components/RepositoryAuditPanel.tsx src/utils/ecosystemFormatters.ts`: passed (`exit=0`).
  - `cd client && npm run build`: failed (`exit=1`) solely due to offline Google Fonts fetch (`fonts.googleapis.com` unreachable inside sandbox).
- **Remaining Limitations:** Live browser verification against an uploaded multi-ecosystem repository was not executed in Chrome in this pass; upload UI/routes and CVE matching (`vulnerabilityDatabaseAvailable: false`) remain intentionally unchanged and out of scope.

---

### Topic 20: Repository Intelligence Accuracy & Reporting Corrections (2026-12-13)

- **What & Why (Four Verified Benchmark Issues):** Manual verification of the 15-file manifest-only benchmark repository surfaced four remaining accuracy and reporting problems:
  1. **False Version Conflict:** Raw normalized string equality flagged `fastapi >=0.110.0` (`pyproject.toml`) vs. `fastapi ==0.110.2` (`requirements.txt`) as `MANIFEST_VERSION_CONFLICT`, even though `0.110.2` satisfies both constraints.
  2. **Misleading Analysis Status:** When a repository contained 0 application source files, Sections 2 and 3 displayed *"No active confirmed or potential security taint vulnerabilities detected."* / *"No bug or code quality findings detected."*, falsely implying code analysis had assessed application safety.
  3. **Inferred Application Entry Layer on Manifest-Only Repo:** `architectureService.js` labeled repository `root` as architectural layer `entry` (*"Application bootstrap, CLI entry points, and root orchestrators."*) even when `codeFiles === 0`.
  4. **Unclear Repository Metric Scope:** Total indexed symbols (`48`) and non-blank content lines (`271`) from manifests, configuration, and documentation could be misread as application source code metrics.
- **Root Causes & Implementation Changes:**
  1. **Semantic Constraint Compatibility (`server/src/security/versionConstraint.js`, `ecosystemService.js`, `manifestExtractor.js`):** Implemented interval-based version compatibility parsing (`checkVersionConstraintCompatibility`, `evaluatePackageVersionCompatibility`) supporting Python PEP 440 (`>=`, `==`, `~=`, `<`, `!=`, comma clauses), npm/SemVer/Cargo/Composer (`^`, `~`, wildcards, hyphen/OR ranges, Cargo bare caret rules), Go MVS, and Maven `[min,max)` intervals; updated `parseRequirementsTxt()` to retain comma-separated multi-clause bounds (e.g. `>= 2.0, < 3.0`); treated unparseable/unsupported constraints (`git+https://`, `workspace:*`, `${prop}`) as `status: "unknown"` rather than emitting false conflicts.
  2. **Analysis Completeness Distinction (`repositoryIndexer.js`, `auditService.js`):** Added `securityAnalysisPerformed`, `staticAnalysisPerformed`, `architectureAnalysisPerformed`, `staticSummaryReason`, and `architectureSummaryReason` onto `analysisCompleteness`, emitting explicit not-performed messaging whenever `codeFilesCount === 0` or all uploaded files fail.
  3. **Manifest-Only Architecture Handling (`architectureService.js`):** Prevented `inferArchitecturalLayer()` and `buildRepositoryArchitecture()` from inferring an application `entry` layer or `layers[]` buckets when `codeFiles === 0` (keeping `root` as `layer: "configuration_only"`, `classificationType: "non_application"`, `status: "not_inferred"`, and emitting `ARCHITECTURE_NOT_INFERRED` info diagnostics).
  4. **Separated Application vs. Repository-Wide Metrics (`repositoryIndexer.js`, `auditService.js`):** Added `metrics.applicationCode`, `metrics.byCategory` (`code`, `config`, `document`, `data`, `unknown`), `symbols.applicationSymbolsCount`, `symbols.nonCodeSymbolsCount`, and `symbols.byCategory` while keeping all existing totals intact.
  5. **Frontend Report Clarity (`client/src/utils/ecosystemFormatters.ts`, `client/src/components/RepositoryAuditPanel.tsx`):** Added `formatAnalysisSectionState()` and `formatRepositoryMetricScope()` so Sections 1, 2, 3, and 5 explicitly show **Not assessed** / **Not inferred** vs. **Completed with limitations** vs. **Assessed**, clarify `"0 application symbols · all from manifests, config, or docs"`, separate `Application Source SLOC` from repository-wide content lines, and keep all 7 report sections deduplicated.
- **Files Created & Updated:**
  - Created: `server/src/security/versionConstraint.js`.
  - Updated: `server/src/security/ecosystemService.js`, `server/src/parsers/extractors/manifestExtractor.js`, `server/src/services/repositoryIndexer.js`, `server/src/services/architectureService.js`, `server/src/services/auditService.js`, `client/src/utils/ecosystemFormatters.ts`, `client/src/components/RepositoryAuditPanel.tsx`, `server/tests/unit/ecosystem/manifestIntelligence.test.js`, `server/tests/unit/ecosystem/ecosystemIntegration.test.js`, `server/tests/unit/repository-insights/architecture.test.js`, `server/tests/unit/ecosystem/uiEcosystemFormatting.test.js`, and `README.md`.
- **Regression Tests Added:** Covered all required compatibility matrix cases (`>=0.110.0` + `==0.110.2`, `^3.0` + `^3.2`, `>=2.0,<3.0` + `>=3.0`, `~1.2.0` + `==1.2.5`, `>=0.110.0` + `==0.109.0`), whitespace normalization, unparseable specs, manifest-only vs. partial vs. completed completeness states, manifest-only architecture handling vs. real entry points, separated metric totals, and frontend state/scope formatters.
- **Exact Verification Results:**
  - `cd server && node tests/run.js --suite ecosystem`: **4 passed, 0 failed, 4 total** (`manifestIntelligence.test.js` 8/8, `apiOriginResolution.test.js` 4/4, `ecosystemIntegration.test.js` 4/4, `uiEcosystemFormatting.test.js` 9/9).
  - `cd server && npm test`: **31 passed, 0 failed, 31 total suites (`exit=0`, including `architecture.test.js` 11/11)**.
  - Direct backend audit verification on the uploaded 15-file manifest-only benchmark batch (`batchId: e3f45c8e-41b8-4a67-8662-3e30a34e2562`): confirmed `ecosystem.diagnostics: []`, `securityAnalysisPerformed: false`, `staticAnalysisPerformed: false`, `architecture.status: "not_inferred"`, `architecture.layers: []`, `applicationSymbols: 0`, `totalSymbols: 48`, `applicationCode.codeLines: 0`, and `metrics.codeLines: 271`.
  - `cd client && npx tsc --noEmit`: **passed (`exit=0`)**.
  - `cd client && npx eslint src/components/RepositoryAuditPanel.tsx src/utils/ecosystemFormatters.ts`: **passed (`exit=0`)**.
  - `cd client && npm run build`: **failed (`exit=1`)** solely due to offline Google Fonts fetch (`fonts.googleapis.com` unreachable inside sandbox; `layout.tsx` left untouched per scope rules).
- **Pending Verification / Limitations:** Browser-based Chrome DevTools UI verification was **pending / blocked** because Chrome remote debugging was not active (`DevToolsActivePort` missing in `AppData\Local\Google\Chrome\User Data`). All pre-release/build-metadata qualifiers (e.g. `1.0.0-alpha.1`) intentionally resolve to `compatibilityStatus: "unknown"` to avoid false conflict warnings; CVE lookup remains offline (`vulnerabilityDatabaseAvailable: false`).

## 8. README Maintenance Rules

Whenever a concept is learned, a technical decision is made, a feature is implemented, an error is resolved, or a question is answered:

1. Update the relevant section of `README.md` (and add a new chronological topic in [Section 7](#7-project-diary--technical-rulebook-chronological-log) when a new milestone occurs) rather than blindly appending disconnected notes.
2. Cover **What**, **Why**, **How**, **Implementation**, **Errors & Resolution**, and **Questions & Decisions** in plain, project-grounded language.
3. Keep statuses honest: clearly separate **Implemented & Verified**, **Implemented / Pending Verification**, and **Planned**—never mark something verified unless tests or checks actually ran and passed against the current code.
