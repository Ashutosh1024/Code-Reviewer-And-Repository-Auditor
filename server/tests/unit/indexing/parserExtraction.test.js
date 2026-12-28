const assert = require("assert");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeSnippet } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("Point 1 Results", { includeStack: true });

async function main() {
  console.log("=== Phase 2 Point 1: Parser & Structural Extraction Tests ===");

  const all12Samples = [
    {
      lang: "JavaScript",
      filename: "service.js",
      expectedMethod: "Service.run",
      code: `
class Service {
  helper(v) { return v + 1; }
  run(x) {
    if (x > 0) return this.helper(x);
    return 0;
  }
}
`,
    },
    {
      lang: "TypeScript",
      filename: "service.ts",
      expectedMethod: "Service.run",
      code: `
class Service {
  helper(v: number): number { return v + 1; }
  run(x: number): number {
    if (x > 0) return this.helper(x);
    return 0;
  }
}
`,
    },
    {
      lang: "Python",
      filename: "service.py",
      expectedMethod: "Service.run",
      code: `
class Service:
    def helper(self, v):
        return v + 1
    def run(self, x):
        if x > 0:
            return self.helper(x)
        return 0
`,
    },
    {
      lang: "Java",
      filename: "Service.java",
      expectedMethod: "Service.run",
      code: `
public class Service {
    public int helper(int v) {
        return v + 1;
    }
    public int run(int x) {
        if (x > 0) {
            return helper(x);
        }
        return 0;
    }
}
`,
    },
    {
      lang: "C",
      filename: "service.c",
      expectedMethod: "compute",
      code: `
int helper(int v) {
    return v + 1;
}
int* compute(int x) {
    if (x > 0) {
        int y = helper(x);
    }
    return 0;
}
`,
    },
    {
      lang: "C++",
      filename: "service.cpp",
      expectedMethod: "Service.run",
      code: `
class Service {
public:
    int helper(int v) {
        return v + 1;
    }
    int run(int x) {
        if (x > 0) {
            return helper(x);
        }
        return 0;
    }
};
`,
    },
    {
      lang: "Go",
      filename: "service.go",
      expectedMethod: "Service.Run",
      code: `
package main
type Service struct{}
func (s *Service) Helper(v int) int {
    return v + 1
}
func (s *Service) Run(x int) int {
    if x > 0 {
        return s.Helper(x)
    }
    return 0
}
`,
    },
    {
      lang: "C#",
      filename: "Service.cs",
      expectedMethod: "Service.Run",
      code: `
public class Service {
    public int Helper(int v) {
        return v + 1;
    }
    public int Run(int x) {
        if (x > 0) {
            return Helper(x);
        }
        return 0;
    }
}
`,
    },
    {
      lang: "Rust",
      filename: "service.rs",
      expectedMethod: "Service.run",
      code: `
struct Service {}
impl Service {
    fn helper(&self, v: i32) -> i32 {
        v + 1
    }
    pub fn run(&self, x: i32) -> i32 {
        if x > 0 {
            return self.helper(x);
        }
        0
    }
}
`,
    },
    {
      lang: "PHP",
      filename: "service.php",
      expectedMethod: "Service.run",
      code: `<?php
class Service {
    public function helper($v) {
        return $v + 1;
    }
    public function run($x) {
        if ($x > 0) {
            return $this->helper($x);
        }
        return 0;
    }
}
`,
    },
    {
      lang: "Kotlin",
      filename: "Service.kt",
      expectedMethod: "Service.run",
      code: `
class Service {
    fun helper(v: Int): Int {
        return v + 1
    }
    fun run(x: Int): Int {
        if (x > 0) {
            return helper(x)
        }
        return 0
    }
}
`,
    },
    {
      lang: "Swift",
      filename: "Service.swift",
      expectedMethod: "Service.run",
      code: `
class Service {
    func helper(_ v: Int) -> Int {
        return v + 1
    }
    func run(_ x: Int) -> Int {
        if x > 0 {
            return helper(x)
        }
        return 0
    }
}
`,
    },
  ];

  for (const sample of all12Samples) {
    await test(`${sample.lang}: canonical symbols, zero duplicates, CFG/DFG/Taint/Static & caller linking`, async () => {
      const env = await analyzeSnippet(sample.code, sample.filename);
      assert.strictEqual(env.classification.processingStatus, "completed", `Unexpected status ${env.classification.processingStatus} for ${sample.lang}`);

      const index = buildRepositoryIndex({ files: [env] });
      const syms = index.symbols.items;

      // Zero duplicate IDs
      const ids = syms.map((s) => s.id);
      assert.strictEqual(new Set(ids).size, ids.length, `Duplicate symbol IDs found in ${sample.lang}`);

      // Zero duplicate callable (kind + qualifiedName + line) entries
      const callableKeys = syms
        .filter((s) => ["function", "method", "arrow"].includes(s.kind))
        .map((s) => `${s.kind}:${s.qualifiedName || s.name}@${s.line}`);
      assert.strictEqual(
        new Set(callableKeys).size,
        callableKeys.length,
        `Duplicate callable entries in ${sample.lang}: ${callableKeys.join(", ")}`
      );

      // Expected canonical callable symbol exists
      const targetSym = syms.find((s) => (s.qualifiedName || s.name) === sample.expectedMethod);
      assert(targetSym, `Missing canonical symbol '${sample.expectedMethod}' in ${sample.lang}. Found: ${callableKeys.join(", ")}`);

      // CFG / DFG / Taint / Static functionSymbolId match symbolInventory ID
      assert(index.controlFlow.functions.length >= 2, `${sample.lang} should produce CFGs for both helper and run`);
      const targetCfg = index.controlFlow.functions.find((g) => g.functionSymbolId === targetSym.id);
      assert(targetCfg, `${sample.lang} CFG functionSymbolId mismatch for '${targetSym.id}'`);
      assert(targetCfg.nodes.length >= 2, `${sample.lang} CFG for ${sample.expectedMethod} should contain body nodes`);

      const targetDfg = index.dataFlow.functions.find((d) => d.functionSymbolId === targetSym.id);
      assert(targetDfg, `${sample.lang} DFG functionSymbolId mismatch for '${targetSym.id}'`);

      const targetTaint = env.taintAnalysis.find((t) => t.functionSymbolId === targetSym.id);
      assert(targetTaint, `${sample.lang} Taint functionSymbolId mismatch for '${targetSym.id}'`);

      const targetStatic = env.staticAnalysis.find((s) => s.functionSymbolId === targetSym.id);
      assert(targetStatic, `${sample.lang} Static functionSymbolId mismatch for '${targetSym.id}'`);

      // Call graph links helper call inside expectedMethod back to targetSym.id
      const edge = index.callGraph.edges.find(
        (e) => e.callerSymbolId === targetSym.id && e.calleeName.toLowerCase() === "helper"
      );
      assert(edge, `${sample.lang} callGraph should resolve callerSymbolId '${targetSym.id}' calling helper`);
    });
  }

  await test("Same-named methods in two classes within one file stay distinct", async () => {
    const code = `
class Alpha {
  process() { return 1; }
}
class Beta {
  process() { return 2; }
}
`;
    const env = await analyzeSnippet(code, "multi.js");
    const index = buildRepositoryIndex({ files: [env] });
    const processSyms = index.symbols.items.filter((s) => s.name === "process" && s.kind === "method");
    assert.strictEqual(processSyms.length, 2);
    assert(processSyms.some((s) => s.qualifiedName === "Alpha.process"));
    assert(processSyms.some((s) => s.qualifiedName === "Beta.process"));
    assert.notStrictEqual(processSyms[0].id, processSyms[1].id);
  });

  await test("JS/TS default exports, CommonJS destructured require, and inline callbacks", async () => {
    const code = `
const { readFile, writeFile: saveFile } = require("./fsUtils");

function helper(x) { return x * 2; }

export default class DefaultHandler {
  run(items) {
    return items.map((item) => {
      const doubled = helper(item);
      return doubled;
    });
  }
}
`;
    const env = await analyzeSnippet(code, "handler.js");
    const cjsImports = env.code.imports.filter((i) => i.source === "./fsUtils");
    assert.strictEqual(cjsImports.length, 1, "Destructured require should produce one import declaration");
    assert.deepStrictEqual(cjsImports[0].importedSymbols, ["readFile", "writeFile"]);

    const defaultExports = env.code.exports.filter((e) => e.isDefault);
    assert.strictEqual(defaultExports.length, 1);
    assert.strictEqual(defaultExports[0].name, "DefaultHandler");
    const nonDefaultDup = env.code.exports.filter((e) => !e.isDefault && e.name === "DefaultHandler");
    assert.strictEqual(nonDefaultDup.length, 0, "export default class must not also emit non-default duplicate export");

    // Inline callback inside items.map(...) should have callable symbol, CFG, and caller edge to helper
    const index = buildRepositoryIndex({ files: [env] });
    const cbSym = index.symbols.items.find((s) => s.name.startsWith("callback_L"));
    assert(cbSym, "Inline callback should be present in symbolInventory");
    const cbCfg = index.controlFlow.functions.find((g) => g.functionSymbolId === cbSym.id);
    assert(cbCfg, "Inline callback should have a CFG matching its symbolInventory ID");
    const cbEdge = index.callGraph.edges.find((e) => e.callerSymbolId === cbSym.id && e.calleeName === "helper");
    assert(cbEdge, "Call inside inline callback should attribute callerSymbolId to callback symbol");
  });

  await test("C/C++ declarator extraction avoids return type tokens like int/void", async () => {
    const cCode = `
void noop() {}
static inline int* ptrFn(int n) { return 0; }
int main() {
  noop();
  return 0;
}
`;
    const env = await analyzeSnippet(cCode, "main.c");
    const fnNames = env.code.functions.map((f) => f.name);
    assert(fnNames.includes("noop"));
    assert(fnNames.includes("ptrFn"));
    assert(fnNames.includes("main"));
    assert(!fnNames.includes("int") && !fnNames.includes("void"), `Return type leaked into function names: ${fnNames}`);
  });

  await test("PHP require_once extraction", async () => {
    const phpCode = `<?php
require_once './db.php';
function fetchUser($id) {
    return $id;
}
`;
    const env = await analyzeSnippet(phpCode, "db_user.php");
    const req = env.code.imports.find((i) => i.source === "./db.php");
    assert(req, "PHP require_once should be extracted as import");
    assert.strictEqual(req.importType, "php_require");
  });

  await test("Duplicate fileId propagation updates CFG/DFG/Taint/Static & finding IDs without mutating input", async () => {
    const code = `
function badQuery(req, db) {
  const unused = 1;
  const sql = "SELECT * FROM users WHERE id=" + req.query.id;
  db.query(sql);
}
`;
    const baseEnv = await analyzeSnippet(code, "dup.js");
    const copy1 = { ...baseEnv, identity: { ...baseEnv.identity, relativePath: "dirA/dup.js" } };
    const copy2 = { ...baseEnv, identity: { ...baseEnv.identity, relativePath: "dirB/dup.js" } };

    const origFileIdBefore = baseEnv.controlFlowGraphs[0].fileId;
    const origSymIdBefore = baseEnv.controlFlowGraphs[0].functionSymbolId;

    const index = buildRepositoryIndex({ files: [copy1, copy2] });

    // Input must NOT be mutated
    assert.strictEqual(baseEnv.controlFlowGraphs[0].fileId, origFileIdBefore);
    assert.strictEqual(baseEnv.controlFlowGraphs[0].functionSymbolId, origSymIdBefore);

    const dupGraphs = index.controlFlow.functions.filter((g) => g.fileId === "dup.js__dup1");
    assert.strictEqual(dupGraphs.length, 1, "Duplicate file CFG should carry renamed fileId dup.js__dup1");
    assert.strictEqual(dupGraphs[0].relativePath, "dirB/dup.js");
    assert(dupGraphs[0].functionSymbolId.startsWith("dup.js__dup1#"));

    const dupDfg = index.dataFlow.functions.filter((d) => d.fileId === "dup.js__dup1");
    assert.strictEqual(dupDfg.length, 1);

    const dupTaint = index.taintAnalysis.findings.filter((t) => t.fileId === "dup.js__dup1");
    assert(dupTaint.length >= 1, "Duplicate file taint findings should carry renamed fileId dup.js__dup1");

    // Static findings from BOTH files must be preserved (no finding.id collision)
    const dirAFindings = index.staticAnalysis.findings.filter((f) => f.fileId === "dup.js");
    const dirBFindings = index.staticAnalysis.findings.filter((f) => f.fileId === "dup.js__dup1");
    assert(dirAFindings.length >= 1, "Original file should retain static findings");
    assert.strictEqual(dirBFindings.length, dirAFindings.length, "Duplicate file should retain identical count of static findings with remapped IDs");
    assert(dirBFindings.every((f) => f.relativePath === "dirB/dup.js"));
  });

  finish("Point 1 Results");
}

main();
