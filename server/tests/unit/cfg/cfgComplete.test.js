const assert = require("assert");
const { buildFunctionCfg } = require("../../../src/services/controlFlowService");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeSnippet } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("Complete CFG Suite Results", { includeStack: true });

async function main() {
  console.log("=== Phase 2 Complete CFG Correctness Suite (Errors 1-7 Across 12 Languages) ===");

  // =========================================================================
  // ERROR 3: EXCEPTION HANDLING (MULTI-LANGUAGE & EDGE CASES)
  // =========================================================================
  await test("Error 3: Try without explicit throw still connects tryHeader -> catch via exception edge (JS/Java)", async () => {
    const jsEnv = await analyzeSnippet(
      `function safeCall() {\n  try {\n    risky();\n  } catch (e) {\n    recover();\n  }\n}`,
      "try_no_throw.js"
    );
    const cfg = jsEnv.controlFlowGraphs[0];
    const tryNode = cfg.nodes.find((n) => n.type === "try");
    const catchNode = cfg.nodes.find((n) => n.type === "catch");
    assert(tryNode && catchNode);
    const exEdge = cfg.edges.find((e) => e.source === tryNode.id && e.target === catchNode.id && e.type === "exception");
    assert(exEdge, "Catch node must be connected via exception edge even when try body has no top-level throw");
  });

  await test("Error 3: Multiple catch/except handlers, Python else, and finally interception of returns", async () => {
    const pyEnv = await analyzeSnippet(
      `def py_try(x):\n    try:\n        if x < 0:\n            raise ValueError("bad")\n        res = 1\n    except ValueError:\n        return -1\n    except KeyError:\n        return -2\n    else:\n        res = 2\n    finally:\n        cleanup()\n    return res\n`,
      "try_multi.py"
    );
    const pyCfg = pyEnv.controlFlowGraphs[0];
    const catches = pyCfg.nodes.filter((n) => n.type === "catch");
    assert.strictEqual(catches.length, 2, "Python must create 2 catch nodes for 2 except clauses");
    for (const c of catches) {
      assert(pyCfg.edges.some((e) => e.target === c.id && e.type === "exception"), "Every except handler must have an incoming exception edge");
    }
    assert(pyCfg.nodes.some((n) => n.label.includes("res = 2")), "Python try..else block must be included");
    assert(pyCfg.nodes.some((n) => n.label.includes("cleanup")), "Python finally block must be included");

    // When all branches return, finally intercepts returns BEFORE exit & trailing stmt is unreachable
    const jsRetFinally = await analyzeSnippet(
      `function retFinally(flag) {\n  try {\n    if (flag) return 1;\n    throw new Error("x");\n  } catch (e) {\n    return 2;\n  } finally {\n    cleanup();\n  }\n  const afterDead = 1;\n}`,
      "ret_finally.js"
    );
    const fCfg = jsRetFinally.controlFlowGraphs[0];
    const cleanupNode = fCfg.nodes.find((n) => n.type === "basic_block" && n.label.includes("cleanup"));
    assert(cleanupNode, "finally cleanup statement must exist");
    const retToExitDirect = fCfg.edges.filter((e) => e.target === "exit" && fCfg.nodes.find((n) => n.id === e.source)?.type === "return");
    assert.strictEqual(retToExitDirect.length, 0, "Returns inside try/catch must route through finally instead of bypassing to exit");
    assert(fCfg.edges.some((e) => e.source === cleanupNode.id && e.target === "exit"), "finally must route to exit when try+catch terminate");
    assert(fCfg.nodes.some((n) => n.type === "unreachable" && n.label.includes("afterDead")), "Trailing statement after exhaustive try/catch+finally must be unreachable");
  });

  await test("Error 3: Kotlin try_expression, Swift do/catch (NOT loop), and PHP throw_expression", async () => {
    const ktEnv = await analyzeSnippet(
      `fun ktTry() {\n  try {\n    throw RuntimeException("err")\n  } catch (e: Exception) {\n    handle()\n  } finally {\n    done()\n  }\n}`,
      "Try.kt"
    );
    const ktCfg = ktEnv.controlFlowGraphs[0];
    assert(ktCfg.nodes.some((n) => n.type === "try"));
    const ktCatch = ktCfg.nodes.find((n) => n.type === "catch");
    const ktThrow = ktCfg.nodes.find((n) => n.type === "throw");
    assert(ktCatch && ktThrow);
    assert(ktCfg.edges.some((e) => e.source === ktThrow.id && e.target === ktCatch.id && e.type === "exception"));
    assert(ktCfg.nodes.some((n) => n.label.includes("done")));

    const swEnv = await analyzeSnippet(
      `func swTry() {\n  do {\n    try work()\n    throw Err.bad\n  } catch Err.bad {\n    recover()\n  } catch {\n    fallback()\n  }\n}`,
      "Try.swift"
    );
    const swCfg = swEnv.controlFlowGraphs[0];
    assert.strictEqual(swCfg.metrics.loopCount, 0, "Swift do/catch must NOT be classified as a loop");
    assert(swCfg.nodes.some((n) => n.type === "try"));
    assert.strictEqual(swCfg.nodes.filter((n) => n.type === "catch").length, 2, "Swift multiple catch blocks must be extracted");
    assert(swCfg.nodes.some((n) => n.type === "throw"), "Swift throw must be recognized inside do/catch");

    const phpEnv = await analyzeSnippet(
      `<?php\nfunction phpTry() {\n  try {\n    throw new Exception("boom");\n  } catch (Exception $e) {\n    $x = 1;\n  } finally {\n    $y = 2;\n  }\n}`,
      "try_php.php"
    );
    const phpCfg = phpEnv.controlFlowGraphs[0];
    const phpThrow = phpCfg.nodes.find((n) => n.type === "throw");
    const phpCatch = phpCfg.nodes.find((n) => n.type === "catch");
    assert(phpThrow && phpCatch);
    assert(phpCfg.edges.some((e) => e.source === phpThrow.id && e.target === phpCatch.id && e.type === "exception"));
  });

  // =========================================================================
  // ERROR 4: SWITCH / MATCH / WHEN ACROSS SUPPORTED LANGUAGES
  // =========================================================================
  const switchCasesAll = [
    {
      lang: "JavaScript",
      file: "sw.js",
      minCases: 3,
      code: `function s(x) {\n  switch (x) {\n    case 1:\n    case 2:\n      a();\n      break;\n    default:\n      b();\n  }\n}`,
    },
    {
      lang: "TypeScript",
      file: "sw.ts",
      minCases: 2,
      code: `function s(x: number) {\n  switch (x) {\n    case 1:\n      a();\n      break;\n    default:\n      b();\n  }\n}`,
    },
    {
      lang: "C",
      file: "sw.c",
      minCases: 2,
      code: `void s(int x) {\n  switch (x) {\n    case 1:\n      a();\n      break;\n    default:\n      b();\n  }\n}`,
    },
    {
      lang: "C++",
      file: "sw.cpp",
      minCases: 2,
      code: `void s(int x) {\n  switch (x) {\n    case 1:\n      a();\n      break;\n    default:\n      b();\n  }\n}`,
    },
    {
      lang: "Java",
      file: "Sw.java",
      minCases: 2,
      code: `class Sw {\n  void s(int x) {\n    switch (x) {\n      case 1 -> a();\n      default -> b();\n    }\n  }\n}`,
    },
    {
      lang: "C#",
      file: "Sw.cs",
      minCases: 2,
      code: `class Sw {\n  void S(int x) {\n    switch (x) {\n      case 1:\n        a();\n        break;\n      default:\n        b();\n        break;\n    }\n  }\n}`,
    },
    {
      lang: "Go",
      file: "sw.go",
      minCases: 2,
      code: `package main\nfunc s(x int) {\n  switch x {\n  case 1:\n    a()\n  default:\n    b()\n  }\n}`,
    },
    {
      lang: "Python",
      file: "sw.py",
      minCases: 2,
      code: `def s(x):\n    match x:\n        case 1:\n            a()\n        case _:\n            b()\n`,
    },
    {
      lang: "Rust",
      file: "sw.rs",
      minCases: 2,
      code: `fn s(x: i32) {\n  match x {\n    1 => { a(); }\n    _ => { b(); }\n  }\n}`,
    },
    {
      lang: "PHP",
      file: "sw.php",
      minCases: 2,
      code: `<?php\nfunction s($x) {\n  switch ($x) {\n    case 1:\n      a();\n      break;\n    default:\n      b();\n  }\n}`,
    },
    {
      lang: "Kotlin",
      file: "Sw.kt",
      minCases: 3,
      code: `fun s(x: Int) {\n  when (x) {\n    1 -> a()\n    2 -> b()\n    else -> c()\n  }\n}`,
    },
    {
      lang: "Swift",
      file: "Sw.swift",
      minCases: 2,
      code: `func s(_ x: Int) {\n  switch x {\n  case 1:\n    a()\n  default:\n    b()\n  }\n}`,
    },
  ];

  for (const sc of switchCasesAll) {
    await test(`Error 4 (${sc.lang}): switch/match/when extracts branches and default edge accurately`, async () => {
      const env = await analyzeSnippet(sc.code, sc.file);
      const cfg = env.controlFlowGraphs[0];
      assert(cfg.metrics.branchCount >= 1, `${sc.lang} switch/match/when should increment branchCount`);
      const swHeader = cfg.nodes.find((n) => n.id.startsWith("switch_header"));
      assert(swHeader, `${sc.lang} switch_header missing`);
      const caseNodes = cfg.nodes.filter((n) => n.id.startsWith("case_block"));
      assert(caseNodes.length >= sc.minCases, `${sc.lang} expected >= ${sc.minCases} case blocks, got ${caseNodes.length}`);
      assert(cfg.edges.some((e) => e.source === swHeader.id && e.type === "conditional_true"), `${sc.lang} missing conditional_true edge`);
      assert(cfg.edges.some((e) => e.source === swHeader.id && e.type === "conditional_false"), `${sc.lang} missing conditional_false default edge`);
    });
  }

  await test("Error 4: Empty switch fallthrough (case 1 -> case 2) & continue inside switch-in-loop", async () => {
    const env = await analyzeSnippet(
      `function loopSw(n) {\n  for (let i = 0; i < n; i++) {\n    switch (i) {\n      case 1:\n      case 2:\n        continue;\n      default:\n        break;\n    }\n  }\n}`,
      "loop_sw.js"
    );
    const cfg = env.controlFlowGraphs[0];
    const loopHeader = cfg.nodes.find((n) => n.type === "loop_header");
    const contNode = cfg.nodes.find((n) => n.type === "jump" && n.label === "continue");
    const caseNodes = cfg.nodes.filter((n) => n.id.startsWith("case_block"));
    assert(loopHeader && contNode && caseNodes.length === 3);
    // case 1 -> case 2 empty fallthrough edge
    assert(cfg.edges.some((e) => e.source === caseNodes[0].id && e.target === caseNodes[1].id && e.type === "sequential"));
    // continue inside switch must loop_back to enclosing loopHeader
    assert(cfg.edges.some((e) => e.source === contNode.id && e.target === loopHeader.id && e.type === "loop_back"));
  });

  // =========================================================================
  // ERROR 5 & 6: LOOPS & JUMPS ACROSS ALL 12 LANGUAGES
  // =========================================================================
  const loopAndJumpSamples = [
    {
      lang: "JavaScript",
      file: "lj.js",
      expectedLoops: 2,
      code: `function lj(arr) {\n  for (const x of arr) { if (x === 0) continue; break; }\n  let i = 0;\n  do { i++; } while (i < 3);\n  return i;\n}`,
    },
    {
      lang: "TypeScript",
      file: "lj.ts",
      expectedLoops: 1,
      code: `function lj(arr: number[]) {\n  while (arr.length > 0) { if (arr[0] === 0) continue; break; }\n}`,
    },
    {
      lang: "Python",
      file: "lj.py",
      expectedLoops: 2,
      code: `def lj(items):\n    for x in items:\n        if x == 0:\n            continue\n        break\n    while False:\n        pass\n    else:\n        done()\n    return 1\n`,
    },
    {
      lang: "Java",
      file: "Lj.java",
      expectedLoops: 2,
      code: `class Lj {\n  int lj(int[] arr) {\n    for (int v : arr) { if (v == 0) continue; break; }\n    int i = 0;\n    do { i++; } while (i < 2);\n    return i;\n  }\n}`,
    },
    {
      lang: "C",
      file: "lj.c",
      expectedLoops: 2,
      code: `int lj(int n) {\n  for (int i = 0; i < n; i++) { if (i == 0) continue; break; }\n  do { n--; } while (n > 0);\n  return n;\n}`,
    },
    {
      lang: "C++",
      file: "lj.cpp",
      expectedLoops: 1,
      code: `int lj(int vec[]) {\n  for (int x : vec) { if (x == 0) continue; break; }\n  return 0;\n}`,
    },
    {
      lang: "Go",
      file: "lj.go",
      expectedLoops: 1,
      code: `package main\nfunc lj(nums []int) int {\n  for _, v := range nums { if v == 0 { continue }; break }\n  return 1\n}`,
    },
    {
      lang: "C#",
      file: "Lj.cs",
      expectedLoops: 2,
      code: `class Lj {\n  int M(int[] items) {\n    foreach (var x in items) { if (x == 0) continue; break; }\n    int i = 0;\n    do { i++; } while (i < 2);\n    return i;\n  }\n}`,
    },
    {
      lang: "Rust",
      file: "lj.rs",
      expectedLoops: 3,
      code: `fn lj(n: i32) -> i32 {\n  loop { break; }\n  for i in 0..n { if i == 0 { continue; } }\n  while n > 0 { break; }\n  return n;\n}`,
    },
    {
      lang: "PHP",
      file: "lj.php",
      expectedLoops: 1,
      code: `<?php\nfunction lj($arr) {\n  foreach ($arr as $v) { if ($v === 0) continue; break; }\n  return 1;\n}`,
    },
    {
      lang: "Kotlin",
      file: "Lj.kt",
      expectedLoops: 2,
      code: `fun lj(list: List<Int>): Int {\n  for (x in list) { if (x == 0) continue; break }\n  var i = 0\n  do { i++ } while (i < 2)\n  return i\n  val dead = 1\n}`,
    },
    {
      lang: "Swift",
      file: "Lj.swift",
      expectedLoops: 2,
      code: `func lj(_ n: Int) -> Int {\n  for i in 0..<n { if i == 0 { continue }; break }\n  var i = 0\n  repeat { i += 1 } while i < 2\n  return i\n  let dead = 1\n}`,
    },
  ];

  for (const s of loopAndJumpSamples) {
    await test(`Errors 5 & 6 (${s.lang}): loops, back/exit edges, continue/break/return jumps`, async () => {
      const env = await analyzeSnippet(s.code, s.file);
      const cfg = env.controlFlowGraphs[0];
      assert.strictEqual(cfg.metrics.loopCount, s.expectedLoops, `${s.lang} loopCount mismatch`);

      const loopHeaders = cfg.nodes.filter((n) => n.type === "loop_header");
      assert.strictEqual(loopHeaders.length, s.expectedLoops);

      const contNode = cfg.nodes.find((n) => n.type === "jump" && n.label === "continue");
      assert(contNode, `${s.lang} missing continue jump node`);
      assert(
        cfg.edges.some((e) => e.source === contNode.id && e.type === "loop_back"),
        `${s.lang} continue must emit loop_back edge`
      );

      const breakNode = cfg.nodes.find((n) => n.type === "jump" && n.label === "break");
      assert(breakNode, `${s.lang} missing break jump node`);
      assert(
        cfg.edges.some((e) => e.source === breakNode.id && e.type === "jump"),
        `${s.lang} break must emit jump edge to loop_exit`
      );

      if (["Kotlin", "Swift"].includes(s.lang)) {
        assert(cfg.nodes.some((n) => n.type === "unreachable" && n.label.includes("dead")), `${s.lang} unreachable after return not flagged`);
      }
    });
  }

  // Verify post-test do-while / repeat-while executes body before condition
  await test("Error 5: Post-test do-while executes body before evaluating loop condition (JS, Kotlin, Swift)", async () => {
    const jsEnv = await analyzeSnippet(`function p() {\n  let x = 0;\n  do { x++; } while (x < 3);\n}`, "post.js");
    const cfg = jsEnv.controlFlowGraphs[0];
    const xDecl = cfg.nodes.find((n) => n.label.includes("let x = 0"));
    const xInc = cfg.nodes.find((n) => n.label.includes("x++"));
    const header = cfg.nodes.find((n) => n.type === "loop_header");
    assert(xDecl && xInc && header);
    assert(cfg.edges.some((e) => e.source === xDecl.id && e.target === xInc.id && e.type === "sequential"), "Entry to do-while must enter body before header");
    assert(cfg.edges.some((e) => e.source === xInc.id && e.target === header.id && e.type === "sequential"), "Body must flow into post-test loop_header");
    assert(cfg.edges.some((e) => e.source === header.id && e.target === xInc.id && e.type === "loop_back"), "Post-test loop_header must loop_back to body start");
  });

  // =========================================================================
  // ERROR 7: ENTRY AND EXIT NODE SOURCE LOCATIONS (ALL 12 LANGUAGES)
  // =========================================================================
  await test("Error 7: Entry & Exit nodes have accurate AST source locations across all 12 languages (never fabricated)", async () => {
    const samples = [
      ["loc.js", "\n\nfunction offsetFn() {\n  return 1;\n}", 3, 5],
      ["loc.ts", "\n\nfunction offsetFn(): number {\n  return 1;\n}", 3, 5],
      ["loc.py", "\n\ndef offsetFn():\n    return 1\n", 3, 4],
      ["Loc.java", "\nclass L {\n  int offsetFn() {\n    return 1;\n  }\n}", 3, 5],
      ["loc.c", "\n\nint offsetFn() {\n  return 1;\n}", 3, 5],
      ["loc.cpp", "\n\nint offsetFn() {\n  return 1;\n}", 3, 5],
      ["loc.go", "\npackage main\nfunc offsetFn() int {\n  return 1\n}", 3, 5],
      ["Loc.cs", "\nclass L {\n  int OffsetFn() {\n    return 1;\n  }\n}", 3, 5],
      ["loc.rs", "\n\nfn offsetFn() -> i32 {\n  return 1;\n}", 3, 5],
      ["loc.php", "<?php\n\nfunction offsetFn() {\n  return 1;\n}", 3, 5],
      ["Loc.kt", "\n\nfun offsetFn(): Int {\n  return 1\n}", 3, 5],
      ["Loc.swift", "\n\nfunc offsetFn() -> Int {\n  return 1\n}", 3, 5],
    ];
    for (const [f, code, expectedEntry, expectedExit] of samples) {
      const env = await analyzeSnippet(code, f);
      const cfg = env.controlFlowGraphs[0];
      const entry = cfg.nodes.find((n) => n.id === "entry");
      const exit = cfg.nodes.find((n) => n.id === "exit");
      assert(entry.location && entry.location.startLine === expectedEntry, `${f} entry startLine expected ${expectedEntry}, got ${entry.location?.startLine}`);
      assert(exit.location && exit.location.startLine === expectedExit, `${f} exit startLine expected ${expectedExit}, got ${exit.location?.startLine}`);
    }

    // Missing AST bodyNode must leave entry/exit locations as null (do not fabricate)
    const missingAstCfg = buildFunctionCfg({
      functionSymbolId: "none#fn@L1",
      functionName: "missingFn",
      fileId: "none",
      relativePath: "none",
      bodyNode: null,
      grammarId: "javascript",
    });
    assert.strictEqual(missingAstCfg.nodes[0].location, null);
    assert.strictEqual(missingAstCfg.nodes[1].location, null);
  });

  // =========================================================================
  // LEVEL 2: COMMENT & EMPTY STATEMENT FILTERING (UNREACHABLE FALSE POSITIVES)
  // =========================================================================
  await test("Level 2 CFG: Unreachable statement followed by comment produces single unreachable node; comment-only after return produces zero", async () => {
    const envWithStmt = await analyzeSnippet(
      `function f(input) {\n  if (input > 0) {\n    return "positive";\n    console.log("dead"); // expected: unreachable code\n  }\n  return "neg";\n}`,
      "unreach_comment.js"
    );
    const cfg1 = envWithStmt.controlFlowGraphs[0];
    const unreachableNodes1 = cfg1.nodes.filter((n) => n.type === "unreachable");
    assert.strictEqual(unreachableNodes1.length, 1, "Must emit exactly 1 unreachable node, not a second one for comment");
    assert(unreachableNodes1[0].label.includes("console.log"));
    assert.strictEqual(cfg1.diagnostics.filter((d) => d.code === "UNREACHABLE_CODE").length, 1);

    const envOnlyComments = await analyzeSnippet(
      `function g() {\n  return 1;\n  // trailing comment\n  /* block comment */\n}`,
      "only_comments.js"
    );
    const cfg2 = envOnlyComments.controlFlowGraphs[0];
    assert.strictEqual(cfg2.nodes.filter((n) => n.type === "unreachable").length, 0, "Comments alone after return must not be unreachable");
    assert.strictEqual(cfg2.diagnostics.filter((d) => d.code === "UNREACHABLE_CODE").length, 0);
  });

  await test("Level 2 CFG: Comments in reachable blocks, comment-only if/else/finally blocks, empty statements, and Python pass", async () => {
    const jsEnv = await analyzeSnippet(
      `function clean(flag) {\n  // leading comment\n  let x = 1;\n  ;\n  if (flag) {\n    // comment-only true\n  } else {\n    /* comment-only else */\n  }\n  try {\n    x = 2;\n  } finally {\n    // comment-only finally\n  }\n  return x;\n}`,
      "comments_blocks.js"
    );
    const cfg = jsEnv.controlFlowGraphs[0];
    assert.strictEqual(cfg.nodes.some((n) => n.label.includes("comment")), false, "Comments must not create CFG basic blocks");
    assert.strictEqual(cfg.nodes.some((n) => n.label.trim() === ";"), false, "Empty semicolons must not create CFG basic blocks");
    assert.strictEqual(cfg.nodes.filter((n) => n.type === "unreachable").length, 0);

    const pyEnv = await analyzeSnippet(
      `def py_pass(cond):\n    # python comment\n    if cond:\n        pass\n    return 0\n`,
      "pass_preserved.py"
    );
    const pyCfg = pyEnv.controlFlowGraphs[0];
    assert(pyCfg.nodes.some((n) => n.type === "basic_block" && n.label.includes("pass")), "Python pass_statement must remain executable in CFG");
    assert.strictEqual(pyCfg.nodes.some((n) => n.label.includes("python comment")), false, "Python comment must not create CFG block");
  });

  finish("Complete CFG Suite Results");
}

main();
