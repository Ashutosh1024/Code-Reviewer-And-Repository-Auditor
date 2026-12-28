# Normalized Repository Representation Specification
**Schema Version:** `1.0.0`  
**Engine:** Repository Intelligence Engine  

This document defines the common, versioned normalized representation across all file categories (code, configuration, documentation, markup/data, and unsupported formats). It serves as the single source of truth for repository indexing, static auditing, symbol resolution, and grounded LLM code review.

---

## 1. Top-Level File Envelope

Every analyzed file is wrapped in a standard `NormalizedEnvelope`:

```typescript
interface NormalizedEnvelope {
  schemaVersion: "1.0.0";
  identity: FileIdentity;
  classification: FileClassification;
  safety: FileSafety;
  diagnostics: FileDiagnostics;
  metrics: LineMetrics;

  // Category-specific payloads (mutually exclusive per category)
  code: CodeStructure | null;
  configuration: ConfigurationStructure | null;
  documentation: DocumentationStructure | null;
  data: DataStructure | null;

  // Backward compatibility fields for legacy clients
  filename: string;
  extension: string;
  size: number;
  bytesRead: number;
  truncated: boolean;
  partial: boolean;
  language: string;
  languageSupported: boolean;
  supportStatus: "full" | "partial" | "unsupported";
  processorId: string;
  parseSuccess: boolean;
  parseDiagnostics: DiagnosticItem[];
  structure: {
    imports: ImportItem[];
    functions: FunctionItem[];
    classes: ClassItem[];
    exports: ExportItem[];
  };
  symbols: SymbolItem[];
  extractedData: any;
}
```

---

## 2. Standard Sub-Structures & Semantics

### A. Identity (`identity`)
- `filename`: Internal stored filename / UUID
- `originalName`: Original uploaded file name
- `relativePath`: Repository-relative path (e.g. `src/auth/service.ts`), or `null` for standalone uploads
- `extension`: Lowercase file extension with leading dot (e.g. `.ts`, `.json`)
- `size`: Total file size on disk in bytes
- `bytesRead`: Number of bytes read into memory (capped at 1 MB)

### B. Classification & Support Status Semantics (`classification`)
- `language`: Canonical display name (`"TypeScript"`, `"Python"`, `"JSON"`, `"XML"`, `"Markdown"`, etc.)
- `languageSupported`: `true` if recognized by specialized extractors or CST grammar; `false` otherwise
- `fileCategory`: `"code"` | `"config"` | `"document"` | `"data"` | `"unknown"`
- `supportStatus`:
  - `"full"`: Complete file-level structural parsing and construct extraction according to the currently implemented capabilities of that processor/grammar. (Note: Cross-file symbol resolution is a repository-level capability of the upcoming graph indexer, not a prerequisite for `full` single-file structural support).
  - `"partial"`: Basic extraction or runtime limitation (e.g. Ruby scanner runtime limitation).
  - `"unsupported"`: Generic fallback with line metrics only.
- `processingStatus`:
  - `"completed"`: Full parsing completed without fatal errors or truncation
  - `"partial"`: File truncated at size limit or partial grammar extraction
  - `"failed"`: Fatal parse crash
- `processorId`: Unique extractor identifier (`"tree-sitter-typescript-processor"`, `"tree-sitter-json-extractor"`, `"custom-xml-extractor"`, etc.)

### C. Standard Source Location & Coordinate Semantics (`SourceLocation`)
All coordinate boundaries adhere strictly to the following standard:
- `startLine`: **1-based** line number (first line = 1, **inclusive**).
- `startColumn`: **0-based** character offset within `startLine` (**inclusive**).
- `endLine`: **1-based** line number (**inclusive**).
- `endColumn`: **0-based** character offset within `endLine` (**exclusive boundary**).
- `byteOffsetStart`: **0-based** byte index from file start (**inclusive**).
- `byteOffsetEnd`: **0-based** byte index from file start (**exclusive boundary**).

```typescript
interface SourceLocation {
  startLine: number;              // 1-based, inclusive
  startColumn: number;            // 0-based, inclusive
  endLine: number;                // 1-based, inclusive
  endColumn: number;              // 0-based, exclusive boundary
  byteOffsetStart: number | null; // 0-based, inclusive
  byteOffsetEnd: number | null;   // 0-based, exclusive boundary
}
```

### D. Diagnostics (`diagnostics`)
```typescript
interface DiagnosticItem {
  severity: "error" | "warning" | "info";
  message: string;
  line: number;    // 1-based
  column: number;  // 0-based
  location: SourceLocation;
}
```

### E. Line Metrics (`metrics`)
```typescript
interface LineMetrics {
  totalLines: number;
  blankLines: number;
  commentLines: number;
  codeLines: number; // Source Lines of Code (SLOC)
}
```

---

## 3. Representative Envelope Examples

### Example 1: Code File (`TypeScript`)
```json
{
  "schemaVersion": "1.0.0",
  "identity": {
    "filename": "auth.ts",
    "originalName": "auth.ts",
    "relativePath": "src/services/auth.ts",
    "extension": ".ts",
    "size": 312,
    "bytesRead": 312
  },
  "classification": {
    "language": "TypeScript",
    "languageSupported": true,
    "fileCategory": "code",
    "supportStatus": "full",
    "processingStatus": "completed",
    "processorId": "tree-sitter-typescript-processor"
  },
  "safety": {
    "truncated": false,
    "partial": false,
    "analyzedBytes": 312
  },
  "diagnostics": {
    "parseSuccess": true,
    "diagnosticsCount": 0,
    "items": []
  },
  "metrics": {
    "totalLines": 18,
    "blankLines": 3,
    "commentLines": 2,
    "codeLines": 13
  },
  "code": {
    "imports": [
      {
        "source": "jsonwebtoken",
        "importedSymbols": ["sign", "verify"],
        "isExternal": true,
        "line": 1,
        "location": { "startLine": 1, "startColumn": 0, "endLine": 1, "endColumn": 45, "byteOffsetStart": 0, "byteOffsetEnd": 45 }
      }
    ],
    "functions": [
      {
        "name": "generateToken",
        "line": 8,
        "isAsync": true,
        "isExported": true,
        "kind": "function"
      }
    ],
    "classes": [
      {
        "name": "TokenService",
        "line": 4,
        "isExported": true,
        "extends": null
      }
    ],
    "exports": [
      { "name": "TokenService", "line": 4, "isDefault": false }
    ],
    "symbols": [
      { "name": "TokenService", "kind": "class", "line": 4 },
      { "name": "generateToken", "kind": "function", "line": 8 }
    ]
  },
  "configuration": null,
  "documentation": null,
  "data": null
}
```

---

### Example 2: Configuration File (`JSON`)
```json
{
  "schemaVersion": "1.0.0",
  "identity": {
    "filename": "package.json",
    "originalName": "package.json",
    "relativePath": "package.json",
    "extension": ".json",
    "size": 480,
    "bytesRead": 480
  },
  "classification": {
    "language": "JSON",
    "languageSupported": true,
    "fileCategory": "config",
    "supportStatus": "full",
    "processingStatus": "completed",
    "processorId": "tree-sitter-json-extractor"
  },
  "safety": {
    "truncated": false,
    "partial": false,
    "analyzedBytes": 480
  },
  "diagnostics": {
    "parseSuccess": true,
    "diagnosticsCount": 0,
    "items": []
  },
  "metrics": {
    "totalLines": 24,
    "blankLines": 2,
    "commentLines": 0,
    "codeLines": 22
  },
  "code": null,
  "configuration": {
    "format": "json",
    "symbols": [
      { "name": "name", "kind": "property", "line": 2 },
      { "name": "version", "kind": "property", "line": 3 },
      { "name": "dependencies", "kind": "property", "line": 12 }
    ],
    "data": {
      "format": "json",
      "rootType": "object",
      "totalKeys": 5,
      "root": { "type": "object", "keys": ["name", "version", "dependencies"] }
    }
  },
  "documentation": null,
  "data": null
}
```

---

### Example 3: Data & Markup File (`XML` / `SVG` / `HTML`)
```json
{
  "schemaVersion": "1.0.0",
  "identity": {
    "filename": "pom.xml",
    "originalName": "pom.xml",
    "relativePath": "pom.xml",
    "extension": ".xml",
    "size": 520,
    "bytesRead": 520
  },
  "classification": {
    "language": "XML",
    "languageSupported": true,
    "fileCategory": "data",
    "supportStatus": "full",
    "processingStatus": "completed",
    "processorId": "custom-xml-extractor"
  },
  "safety": {
    "truncated": false,
    "partial": false,
    "analyzedBytes": 520
  },
  "diagnostics": {
    "parseSuccess": true,
    "diagnosticsCount": 0,
    "items": []
  },
  "metrics": {
    "totalLines": 16,
    "blankLines": 1,
    "commentLines": 0,
    "codeLines": 15
  },
  "code": null,
  "configuration": null,
  "documentation": null,
  "data": {
    "format": "xml",
    "elementsCount": 8,
    "symbols": [
      { "name": "<project>", "kind": "element", "line": 2 },
      { "name": "<dependencies>", "kind": "element", "line": 7 }
    ],
    "root": {
      "tag": "project",
      "attributes": [{ "name": "xmlns", "value": "http://maven.apache.org/POM/4.0.0" }]
    }
  }
}
```

---

### Example 4: Documentation File (`Markdown`)
```json
{
  "schemaVersion": "1.0.0",
  "identity": {
    "filename": "README.md",
    "originalName": "README.md",
    "relativePath": "README.md",
    "extension": ".md",
    "size": 1240,
    "bytesRead": 1240
  },
  "classification": {
    "language": "Markdown",
    "languageSupported": true,
    "fileCategory": "document",
    "supportStatus": "full",
    "processingStatus": "completed",
    "processorId": "custom-markdown-extractor"
  },
  "safety": {
    "truncated": false,
    "partial": false,
    "analyzedBytes": 1240
  },
  "diagnostics": {
    "parseSuccess": true,
    "diagnosticsCount": 0,
    "items": []
  },
  "metrics": {
    "totalLines": 45,
    "blankLines": 12,
    "commentLines": 0,
    "codeLines": 33
  },
  "code": null,
  "configuration": null,
  "documentation": {
    "format": "markdown",
    "symbols": [
      { "name": "# Repository Intelligence", "kind": "heading-1", "level": 1, "line": 1 },
      { "name": "## Architecture", "kind": "heading-2", "level": 2, "line": 10 }
    ],
    "headings": [
      { "title": "Repository Intelligence", "level": 1, "slug": "repository-intelligence", "line": 1 },
      { "title": "Architecture", "level": 2, "slug": "architecture", "line": 10 }
    ],
    "sections": [
      { "heading": "Repository Intelligence", "level": 1, "startLine": 1, "endLine": 9 }
    ],
    "codeBlocks": [
      { "language": "bash", "startLine": 15, "endLine": 18, "linesCount": 2 }
    ],
    "links": [
      { "text": "Docs", "url": "https://example.com", "line": 22 }
    ]
  },
  "data": null
}
```

---

### Example 5: Unsupported File (`.xyz`)
```json
{
  "schemaVersion": "1.0.0",
  "identity": {
    "filename": "raw-dump.xyz",
    "originalName": "raw-dump.xyz",
    "relativePath": "data/raw-dump.xyz",
    "extension": ".xyz",
    "size": 150,
    "bytesRead": 150
  },
  "classification": {
    "language": "Plain Text",
    "languageSupported": false,
    "fileCategory": "unknown",
    "supportStatus": "unsupported",
    "processingStatus": "completed",
    "processorId": "unsupported-fallback"
  },
  "safety": {
    "truncated": false,
    "partial": false,
    "analyzedBytes": 150
  },
  "diagnostics": {
    "parseSuccess": true,
    "diagnosticsCount": 0,
    "items": []
  },
  "metrics": {
    "totalLines": 10,
    "blankLines": 1,
    "commentLines": 0,
    "codeLines": 9
  },
  "code": null,
  "configuration": null,
  "documentation": null,
  "data": null
}
```
