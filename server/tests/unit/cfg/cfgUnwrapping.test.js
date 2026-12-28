const assert = require("assert");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { parseSource, releaseParseResources } = require("../../../src/parsers/treeSitterEngine");
const { unwrapStatement, unwrapStatements } = require("../../../src/services/controlFlowService");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeSnippet } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("CFG Error #1 Results", { includeStack: true });

async function main() {
  console.log("=== Phase 2 CFG Error #1: Function/Block Unwrapping Tests ===");

  const multiStmtSamples = [
    {
      lang: "JavaScript",
      file: "multi.js",
      code: `function work(x) {\n  const a = x + 1;\n  const b = a * 2;\n  return b;\n}`,
    },
    {
      lang: "TypeScript",
      file: "multi.ts",
      code: `function work(x: number): number {\n  const a = x + 1;\n  const b = a * 2;\n  return b;\n}`,
    },
    {
      lang: "Python",
      file: "multi.py",
      code: `def work(x):\n    a = x + 1\n    b = a * 2\n    return b\n`,
    },
    {
      lang: "Java",
      file: "Multi.java",
      code: `class Multi {\n  int work(int x) {\n    int a = x + 1;\n    int b = a * 2;\n    return b;\n  }\n}`,
    },
    {
      lang: "C",
      file: "multi.c",
      code: `int work(int x) {\n  int a = x + 1;\n  if (a > 0) {\n    return a;\n  }\n  return 0;\n}`,
    },
    {
      lang: "C++",
      file: "multi.cpp",
      code: `int work(int x) {\n  int a = x + 1;\n  if (a > 0) {\n    return a;\n  }\n  return 0;\n}`,
    },
    {
      lang: "Go",
      file: "multi.go",
      code: `package main\nfunc work(x int) int {\n  a := x + 1\n  b := a * 2\n  return b\n}`,
    },
    {
      lang: "C#",
      file: "Multi.cs",
      code: `class Multi {\n  int Work(int x) {\n    int a = x + 1;\n    int b = a * 2;\n    return b;\n  }\n}`,
    },
    {
      lang: "Rust",
      file: "multi.rs",
      code: `fn work(x: i32) -> i32 {\n  let a = x + 1;\n  if a > 0 {\n    return a;\n  }\n  return 0;\n}`,
    },
    {
      lang: "PHP",
      file: "multi.php",
      code: `<?php\nfunction work($x) {\n  $a = $x + 1;\n  if ($a > 0) {\n    return $a;\n  }\n  return 0;\n}`,
    },
    {
      lang: "Kotlin",
      file: "Multi.kt",
      code: `fun work(x: Int): Int {\n  val a = x + 1\n  val b = a * 2\n  return b\n}`,
    },
    {
      lang: "Swift",
      file: "Multi.swift",
      code: `func work(_ x: Int) -> Int {\n  let a = x + 1\n  let b = a * 2\n  return b\n}`,
    },
  ];

  for (const s of multiStmtSamples) {
    await test(`${s.lang}: unwraps multi-statement body without collapsing into 1 basic block`, async () => {
      const env = await analyzeSnippet(s.code, s.file);
      assert.strictEqual(env.controlFlowGraphs.length, 1);
      const cfg = env.controlFlowGraphs[0];
      assert(cfg.nodes.length >= 5, `${s.lang} expected >= 5 CFG nodes (entry + 3 stmts + exit), got ${cfg.nodes.length}`);

      // Specifically check C, C++, PHP branch unwrapping inside compound_statement
      if (["C", "C++", "PHP"].includes(s.lang)) {
        assert(cfg.metrics.branchCount >= 1, `${s.lang} should unwrap if_statement inside compound_statement`);
        assert(cfg.nodes.some((n) => n.type === "return"), `${s.lang} should emit return node`);
      }
    });
  }

  await test("Kotlin & Swift control_structure_body / statements wrappers unwrap cleanly in unwrapStatements()", async () => {
    const ktParse = await parseSource(
      `fun demo(x: Int) {\n  if (x > 0) {\n    val y = 1\n    val z = 2\n  }\n}`,
      "kotlin"
    );
    try {
      const fnBody = ktParse.rootNode.descendantsOfType("function_body")[0];
      const top = unwrapStatements(fnBody);
      assert.strictEqual(top.length, 1);
      assert.strictEqual(top[0].type, "if_expression");

      const ctrlBody = ktParse.rootNode.descendantsOfType("control_structure_body")[0];
      const nested = unwrapStatements(ctrlBody);
      assert.strictEqual(nested.length, 2, "control_structure_body wrapping statements must unwrap to 2 statements");
    } finally {
      releaseParseResources(ktParse);
    }
  });

  await test("Rust control-flow expressions and PHP throw_expression unwrap from expression_statement", async () => {
    const rsParse = await parseSource(
      `fn rust_flow(x: i32) -> i32 {
  if x > 0 { return 1; }
  loop { break; }
  for i in 0..2 { continue; }
  while x < 0 { break; }
  match x { 1 => 2, _ => 3 }
  return 0;
}`,
      "rust"
    );
    try {
      const block = rsParse.rootNode.descendantsOfType("block")[0];
      const unwrapped = unwrapStatements(block).map((n) => n.type);
      assert.deepStrictEqual(unwrapped, [
        "if_expression",
        "loop_expression",
        "for_expression",
        "while_expression",
        "match_expression",
        "return_expression",
      ]);

      const exprStmts = rsParse.rootNode.descendantsOfType("expression_statement");
      const breakInner = exprStmts.map((s) => unwrapStatement(s).type);
      assert(breakInner.includes("break_expression"), "break_expression must be unwrapped");
      assert(breakInner.includes("continue_expression"), "continue_expression must be unwrapped");
    } finally {
      releaseParseResources(rsParse);
    }

    const phpParse = await parseSource(`<?php\nfunction fail() { throw new Exception("bad"); }`, "php");
    try {
      const exprStmt = phpParse.rootNode.descendantsOfType("expression_statement")[0];
      assert.strictEqual(unwrapStatement(exprStmt).type, "throw_expression");
    } finally {
      releaseParseResources(phpParse);
    }
  });

  const emptySamples = [
    { lang: "JavaScript", file: "empty.js", code: `function empty() {}` },
    { lang: "TypeScript", file: "empty.ts", code: `function empty(): void {}` },
    { lang: "Python", file: "empty.py", code: `def empty():\n    pass\n` },
    { lang: "Java", file: "Empty.java", code: `class Empty { void empty() {} }` },
    { lang: "C", file: "empty.c", code: `void empty() {}` },
    { lang: "C++", file: "empty.cpp", code: `void empty() {}` },
    { lang: "Go", file: "empty.go", code: `package main\nfunc empty() {}` },
    { lang: "C#", file: "Empty.cs", code: `class Empty { void EmptyMethod() {} }` },
    { lang: "Rust", file: "empty.rs", code: `fn empty() {}` },
    { lang: "PHP", file: "empty.php", code: `<?php\nfunction emptyFn() {}` },
    { lang: "Kotlin", file: "Empty.kt", code: `fun emptyFn() {}` },
    { lang: "Swift", file: "Empty.swift", code: `func emptyFn() {}` },
  ];

  for (const s of emptySamples) {
    await test(`${s.lang}: minimal/empty function produces linear CFG with 0 branches and 0 loops`, async () => {
      const env = await analyzeSnippet(s.code, s.file);
      assert.strictEqual(env.controlFlowGraphs.length, 1);
      const cfg = env.controlFlowGraphs[0];
      assert.strictEqual(cfg.metrics.branchCount, 0);
      assert.strictEqual(cfg.metrics.loopCount, 0);
      if (s.lang === "Python") {
        // `pass` is an explicit pass_statement in Python CST
        assert.strictEqual(cfg.metrics.totalNodes, 3);
        assert.strictEqual(cfg.metrics.totalEdges, 2);
      } else {
        assert.strictEqual(cfg.metrics.totalNodes, 2, `${s.lang} empty body should have 2 nodes`);
        assert.strictEqual(cfg.metrics.totalEdges, 1, `${s.lang} empty body should have 1 edge`);
        assert.strictEqual(cfg.edges[0].source, "entry");
        assert.strictEqual(cfg.edges[0].target, "exit");
        assert.strictEqual(cfg.edges[0].type, "sequential");
      }
    });
  }

  finish("CFG Error #1 Results");
}

main();
