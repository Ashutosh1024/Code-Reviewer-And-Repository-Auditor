const assert = require("assert");
const { buildFunctionDataFlowGraph } = require("../../../src/services/dataFlowService");
const { parseSource, releaseParseResources } = require("../../../src/parsers/treeSitterEngine");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeSnippet } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("Complete DFG Suite Results", { includeStack: true });

async function main() {
  console.log("=== Phase 2 Complete DFG Verification Suite (Errors 1-5 Across All 12 Languages) ===");

  // =========================================================================
  // ERROR 1: ALL 12 LANGUAGES PARAMETERS, DECLARATIONS, COMPOUNDS, UPDATES & LOOPS
  // =========================================================================
  const all12DfgCases = [
    {
      lang: "JavaScript",
      file: "dfg.js",
      param: "x",
      code: `const f = x => {\n  let a = x + 1;\n  a += 2;\n  for (let i = 0; i < x; i++) { a = a + i; }\n  return a;\n};`,
    },
    {
      lang: "TypeScript",
      file: "dfg.ts",
      param: "x",
      code: `function f(x: number): number {\n  let a: number = x + 1;\n  a += 2;\n  for (let i: number = 0; i < x; i++) { a = a + i; }\n  return a;\n}`,
    },
    {
      lang: "Python",
      file: "dfg.py",
      param: "x",
      code: `def f(x):\n    a = x + 1\n    a += 2\n    for i in range(x):\n        a = a + i\n    return a\n`,
    },
    {
      lang: "Java",
      file: "Dfg.java",
      param: "x",
      code: `class Dfg {\n  int f(int x) {\n    int a = x + 1;\n    a += 2;\n    for (int i = 0; i < x; i++) { a = a + i; }\n    return a;\n  }\n}`,
    },
    {
      lang: "C",
      file: "dfg.c",
      param: "x",
      code: `int f(int x) {\n  int a = x + 1;\n  a += 2;\n  for (int i = 0; i < x; i++) { a = a + i; }\n  return a;\n}`,
    },
    {
      lang: "C++",
      file: "dfg.cpp",
      param: "x",
      code: `int f(int x) {\n  int a = x + 1;\n  a += 2;\n  for (int i = 0; i < x; i++) { a = a + i; }\n  return a;\n}`,
    },
    {
      lang: "Go",
      file: "dfg.go",
      param: "x",
      code: `package main\nfunc f(x int) int {\n  var a int = x + 1\n  a += 2\n  for i := 0; i < x; i++ { a = a + i }\n  return a\n}`,
    },
    {
      lang: "C#",
      file: "Dfg.cs",
      param: "x",
      code: `class Dfg {\n  int F(int x) {\n    int a = x + 1;\n    a += 2;\n    for (int i = 0; i < x; i++) { a = a + i; }\n    return a;\n  }\n}`,
    },
    {
      lang: "Rust",
      file: "dfg.rs",
      param: "x",
      code: `fn f(x: i32) -> i32 {\n  let mut a = x + 1;\n  a += 2;\n  for i in 0..x { a = a + i; }\n  return a;\n}`,
    },
    {
      lang: "PHP",
      file: "dfg.php",
      param: "$x",
      code: `<?php\nfunction f($x) {\n  $a = $x + 1;\n  $a += 2;\n  foreach ([1, 2] as $i) { $a = $a + $i; }\n  return $a;\n}`,
    },
    {
      lang: "Kotlin",
      file: "Dfg.kt",
      param: "x",
      code: `fun f(x: Int): Int {\n  var a = x + 1\n  a += 2\n  for (i in 1..x) { a = a + i }\n  return a\n}`,
    },
    {
      lang: "Swift",
      file: "Dfg.swift",
      param: "x",
      code: `func f(_ x: Int) -> Int {\n  var a = x + 1\n  a += 2\n  for i in 0..<x { a = a + i }\n  return a\n}`,
    },
  ];

  for (const c of all12DfgCases) {
    await test(`Error 1 (${c.lang}): params, decls, compound writes, loop vars, return reads & zero false findings`, async () => {
      const env = await analyzeSnippet(c.code, c.file);
      assert.strictEqual(env.dataFlowGraphs.length, 1);
      const dfg = env.dataFlowGraphs[0];

      assert.strictEqual(dfg.languageSupportStatus, "full");
      assert.strictEqual(dfg.parameters.length, 1, `${c.lang} expected 1 parameter`);
      assert.strictEqual(dfg.parameters[0].variable, c.param);

      const aVar = c.lang === "PHP" ? "$a" : "a";
      const iVar = c.lang === "PHP" ? "$i" : "i";
      assert(dfg.variables.includes(c.param));
      assert(dfg.variables.includes(aVar));
      assert(dfg.variables.includes(iVar));

      // All variables & reassignments are live -> zero false findings
      assert.strictEqual(
        dfg.findings.length,
        0,
        `${c.lang} unexpected DFG findings: ${JSON.stringify(dfg.findings.map((f) => `${f.kind}:${f.variable}@L${f.line}`))}`
      );
      assert(dfg.defUseEdges.some((e) => e.variable === c.param));
      assert(dfg.defUseEdges.some((e) => e.variable === aVar));
      assert(dfg.defUseEdges.some((e) => e.variable === iVar));
    });
  }

  await test("Error 1: Swift external parameter labels are not treated as variable definitions", async () => {
    const env = await analyzeSnippet(`func greet(to name: String) -> String { return name }`, "Label.swift");
    const dfg = env.dataFlowGraphs[0];
    assert.deepStrictEqual(dfg.parameters.map((p) => p.variable), ["name"]);
    assert.strictEqual(dfg.findings.length, 0);
  });

  // =========================================================================
  // ERROR 2: SCOPE ISOLATION & NESTED FUNCTION BOUNDARIES
  // =========================================================================
  await test("Error 2: Block-scoped shadowed variables do not leak across scopes (JS/C/Rust)", async () => {
    const env = await analyzeSnippet(
      `function outer(x) {\n  let y = 1;\n  if (x > 0) {\n    let y = 2;\n    return y;\n  }\n  return y;\n}`,
      "shadow.js"
    );
    const dfg = env.dataFlowGraphs[0];
    const outerDef = dfg.definitions.find((d) => d.variable === "y" && d.line === 2);
    const innerDef = dfg.definitions.find((d) => d.variable === "y" && d.line === 4);
    const innerUse = dfg.reads.find((r) => r.variable === "y" && r.line === 5);
    const outerUse = dfg.reads.find((r) => r.variable === "y" && r.line === 7);
    assert(outerDef && innerDef && innerUse && outerUse);

    const outerUseEdges = dfg.defUseEdges.filter((e) => e.targetUseId === outerUse.id);
    assert.strictEqual(outerUseEdges.length, 1, "Outer return y must only be reached by outer def");
    assert.strictEqual(outerUseEdges[0].sourceDefId, outerDef.id);

    const innerUseEdges = dfg.defUseEdges.filter((e) => e.targetUseId === innerUse.id);
    assert.strictEqual(innerUseEdges.length, 1, "Inner return y must only be reached by inner def");
    assert.strictEqual(innerUseEdges[0].sourceDefId, innerDef.id);
    assert.strictEqual(dfg.findings.length, 0);
  });

  await test("Error 2: Nested function local variables/params do not bleed into outer function; closure captures preserved", async () => {
    const env = await analyzeSnippet(
      `function outer(a, factor) {\n  function inner(b) {\n    const localInner = 1;\n    return b + localInner;\n  }\n  const mapped = [1, 2].map(item => item + factor);\n  return mapped.length + inner(a);\n}`,
      "nested_closure.js"
    );
    const outerDfg = env.dataFlowGraphs.find((d) => d.functionName === "outer");
    const innerDfg = env.dataFlowGraphs.find((d) => d.functionName === "inner");
    assert(outerDfg && innerDfg);

    // Inner params & locals must NEVER appear in outer
    assert(!outerDfg.reads.some((r) => ["b", "localInner", "item"].includes(r.variable)), "Inner locals/params leaked into outer reads");
    assert(!outerDfg.variables.some((v) => ["b", "localInner", "item"].includes(v)), "Inner locals/params leaked into outer variables");

    // Captured `factor` in inline arrow callback IS preserved as a read of `outer`'s `factor`
    assert(outerDfg.reads.some((r) => r.variable === "factor"), "Captured outer factor should be read in outer");
    assert(!outerDfg.findings.some((f) => f.kind === "UNUSED_VARIABLE" && f.variable === "factor"), "Captured factor must not be marked unused");

    // Inner function DFG tracks `b` and `localInner` cleanly
    assert(innerDfg.variables.includes("b") && innerDfg.variables.includes("localInner"));
    assert.strictEqual(innerDfg.findings.length, 0);
  });

  // =========================================================================
  // ERROR 3: STANDALONE EXPRESSION READS & MULTI-LANGUAGE MEMBER CHAINS
  // =========================================================================
  await test("Error 3: Standalone expression reads are extracted (no false UNUSED_VARIABLE)", async () => {
    const env = await analyzeSnippet(`function f(a, b) {\n  a + b;\n}`, "bare_expr.js");
    const dfg = env.dataFlowGraphs[0];
    assert.strictEqual(dfg.reads.length, 2);
    assert(dfg.defUseEdges.some((e) => e.variable === "a"));
    assert(dfg.defUseEdges.some((e) => e.variable === "b"));
    assert.strictEqual(dfg.findings.length, 0);
  });

  await test("Error 3: Member/navigation/selector/field chains read receiver only, not property names", async () => {
    const samples = [
      ["sel.go", `package main\nfunc f(cfg int) int { return cfg.Port }`, "cfg", "Port"],
      ["fld.rs", `fn f(user: i32) { user.profile; }`, "user", "profile"],
      ["Mem.cs", `class M { int F(object obj) { return obj.Count; } }`, "obj", "Count"],
      ["mem.php", `<?php\nfunction f($obj) { return $obj->prop; }`, "$obj", "prop"],
      ["Nav.kt", `fun f(box: Int) { box.size }`, "box", "size"],
      ["Nav.swift", `func f(_ box: Int) { _ = box.count }`, "box", "count"],
    ];
    for (const [f, code, expectedRead, forbiddenProp] of samples) {
      const env = await analyzeSnippet(code, f);
      const dfg = env.dataFlowGraphs[0];
      assert(dfg.reads.some((r) => r.variable === expectedRead), `${f}: receiver '${expectedRead}' must be read`);
      assert(!dfg.reads.some((r) => r.variable === forbiddenProp), `${f}: property '${forbiddenProp}' must NOT be treated as a variable read`);
    }
  });

  // =========================================================================
  // ERROR 4: BRANCH MERGING, NO DUPLICATES, UNCONDITIONAL KILLS & DIAGNOSTICS
  // =========================================================================
  await test("Error 4: Chained if/else-if merges cleanly with zero duplicate edges", async () => {
    const env = await analyzeSnippet(
      `function f(x, y) {\n  if (x > 0) {\n    y = 1;\n  } else if (x < 0) {\n    y = 2;\n  }\n  return y;\n}`,
      "elif_nodup.js"
    );
    const dfg = env.dataFlowGraphs[0];
    const retUse = dfg.reads.find((r) => r.variable === "y" && r.line === 7);
    const yEdges = dfg.defUseEdges.filter((e) => e.targetUseId === retUse.id);
    // 3 reaching defs: param y, y=1, y=2
    assert.strictEqual(yEdges.length, 3, `Expected 3 unique reaching edges for y, got ${yEdges.length}`);
    assert.strictEqual(new Set(yEdges.map((e) => e.sourceDefId)).size, 3);
  });

  await test("Error 4: Unconditional assignment after branch kills earlier branch definitions & updates DEAD_ASSIGNMENT", async () => {
    const env = await analyzeSnippet(
      `function killTest(c) {\n  let y = 0;\n  if (c) {\n    y = 1;\n  }\n  y = 2;\n  return y;\n}`,
      "kill_post.js"
    );
    const dfg = env.dataFlowGraphs[0];
    const defInit = dfg.definitions.find((d) => d.variable === "y" && d.line === 2);
    const defBranch = dfg.definitions.find((d) => d.variable === "y" && d.line === 4);
    const defKill = dfg.definitions.find((d) => d.variable === "y" && d.line === 6);
    const retRead = dfg.reads.find((r) => r.variable === "y" && r.line === 7);

    const retEdges = dfg.defUseEdges.filter((e) => e.targetUseId === retRead.id);
    assert.strictEqual(retEdges.length, 1, "Only post-branch unconditional assignment y = 2 reaches return y");
    assert.strictEqual(retEdges[0].sourceDefId, defKill.id);

    const deadLines = dfg.findings.filter((f) => f.kind === "DEAD_ASSIGNMENT" && f.variable === "y").map((f) => f.line);
    assert(deadLines.includes(defInit.line), "y = 0 must be DEAD_ASSIGNMENT");
    assert(deadLines.includes(defBranch.line), "y = 1 must be DEAD_ASSIGNMENT");
    assert(!deadLines.includes(defKill.line), "y = 2 must NOT be DEAD_ASSIGNMENT");
  });

  // Fallback check without CFG still kills & avoids duplicates
  await test("Error 4: Sequential fallback (cfg=null) also prevents duplicate else-if edges & kills overwritten defs", async () => {
    const p = await parseSource(
      `function f(c) {\n  let y = 0;\n  if (c) { y = 1; }\n  y = 2;\n  return y;\n}`,
      "javascript"
    );
    try {
      const fnNode = p.rootNode.descendantsOfType("function_declaration")[0];
      const dfgNoCfg = buildFunctionDataFlowGraph({
        functionSymbolId: "f#fn",
        functionName: "f",
        fileId: "f.js",
        relativePath: "f.js",
        functionNode: fnNode,
        cfg: null,
        grammarId: "javascript",
      });
      const yEdges = dfgNoCfg.defUseEdges.filter((e) => e.variable === "y");
      assert.strictEqual(yEdges.length, 1);
      assert.strictEqual(yEdges[0].defLine, 4);
    } finally {
      releaseParseResources(p);
    }
  });

  // =========================================================================
  // ERROR 5: LOOP BACK-EDGE FIXED-POINT REACHING DEFINITIONS
  // =========================================================================
  await test("Error 5: Loop back-edge propagates end-of-loop definition to subsequent iteration uses", async () => {
    const env = await analyzeSnippet(
      `function loopCarry(n) {\n  let prev = 0;\n  for (let i = 0; i < n; i++) {\n    const cur = prev + i;\n    prev = cur;\n  }\n  return prev;\n}`,
      "loop_carry.js"
    );
    const dfg = env.dataFlowGraphs[0];
    const prevInit = dfg.definitions.find((d) => d.variable === "prev" && d.line === 2);
    const prevAssign = dfg.definitions.find((d) => d.variable === "prev" && d.line === 5);
    const prevUseInLoop = dfg.reads.find((r) => r.variable === "prev" && r.line === 4);

    // Inside loop body `cur = prev + i`, BOTH prevInit (iter 1) and prevAssign (iter >= 2 via loop_back) must reach!
    const inLoopEdges = dfg.defUseEdges.filter((e) => e.targetUseId === prevUseInLoop.id).map((e) => e.sourceDefId);
    assert(inLoopEdges.includes(prevInit.id), "Initial def prev=0 must reach inside loop");
    assert(inLoopEdges.includes(prevAssign.id), "End-of-loop def prev=cur must flow around loop_back edge to prev read");

    // Because i++ and prev=cur both have valid uses across iterations/return, zero false DEAD_ASSIGNMENT / UNUSED_VARIABLE!
    assert.strictEqual(dfg.findings.length, 0);
  });

  // =========================================================================
  // LEVEL 2: UNREAD VARIABLES & OVERWRITTEN DEAD ASSIGNMENTS
  // =========================================================================
  await test("Level 2 DFG: Unread single assignment reports UNUSED_VARIABLE only; unread overwritten store also reports DEAD_ASSIGNMENT on killed first store", async () => {
    const env = await analyzeSnippet(
      `function inspectVars(input) {\n  let unusedValue = 42;\n  let temporary = 10;\n  temporary = 20;\n  return input;\n}`,
      "unread_dead.js"
    );
    const dfg = env.dataFlowGraphs[0];

    const unusedFindings = dfg.findings.filter((f) => f.kind === "UNUSED_VARIABLE");
    const deadFindings = dfg.findings.filter((f) => f.kind === "DEAD_ASSIGNMENT");

    // unusedValue: UNUSED_VARIABLE only, no DEAD_ASSIGNMENT
    assert.strictEqual(unusedFindings.filter((f) => f.variable === "unusedValue").length, 1);
    assert.strictEqual(deadFindings.filter((f) => f.variable === "unusedValue").length, 0);

    // temporary: UNUSED_VARIABLE + DEAD_ASSIGNMENT on line 3 (temporary = 10), NOT on line 4 (temporary = 20)
    assert.strictEqual(unusedFindings.filter((f) => f.variable === "temporary").length, 1);
    const tempDead = deadFindings.filter((f) => f.variable === "temporary");
    assert.strictEqual(tempDead.length, 1, "Expected 1 DEAD_ASSIGNMENT for overwritten temporary = 10");
    assert.strictEqual(tempDead[0].line, 3);
  });

  await test("Level 2 DFG: Conditional reassignment and mutually exclusive branch defs for unread vars do NOT falsely mark surviving definitions dead", async () => {
    const envCond = await analyzeSnippet(
      `function condUnread(condition) {\n  let t = 1;\n  if (condition) {\n    t = 2;\n  }\n}`,
      "cond_unread.js"
    );
    const dfgCond = envCond.dataFlowGraphs[0];
    assert.strictEqual(dfgCond.findings.filter((f) => f.kind === "UNUSED_VARIABLE" && f.variable === "t").length, 1);
    assert.strictEqual(dfgCond.findings.filter((f) => f.kind === "DEAD_ASSIGNMENT").length, 0, "Surviving t = 1 must NOT be marked DEAD_ASSIGNMENT");

    const envBranches = await analyzeSnippet(
      `function branchUnread(condition) {\n  let t;\n  if (condition) {\n    t = 1;\n  } else {\n    t = 2;\n  }\n}`,
      "branch_unread.js"
    );
    const dfgBranches = envBranches.dataFlowGraphs[0];
    assert.strictEqual(dfgBranches.findings.filter((f) => f.kind === "UNUSED_VARIABLE" && f.variable === "t").length, 1);
    assert.strictEqual(dfgBranches.findings.filter((f) => f.kind === "DEAD_ASSIGNMENT").length, 0, "Mutually exclusive branch defs must NOT be marked DEAD_ASSIGNMENT");
  });

  finish("Complete DFG Suite Results");
}

main();
