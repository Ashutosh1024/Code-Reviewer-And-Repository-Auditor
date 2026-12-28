const assert = require("assert");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeSnippet } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("CFG Error #2 Results", { includeStack: true });

function assertEveryConditionHasTrueAndFalse(cfg, label) {
  const condNodes = cfg.nodes.filter((n) => n.type === "condition");
  assert(condNodes.length >= 1, `${label}: expected condition nodes`);
  for (const cond of condNodes) {
    const outTrue = cfg.edges.filter((e) => e.source === cond.id && e.type === "conditional_true");
    const outFalse = cfg.edges.filter((e) => e.source === cond.id && e.type === "conditional_false");
    assert.strictEqual(outTrue.length, 1, `${label} condition '${cond.label}' expected 1 conditional_true edge, got ${outTrue.length}`);
    assert.strictEqual(outFalse.length, 1, `${label} condition '${cond.label}' expected 1 conditional_false edge, got ${outFalse.length}`);
  }
}

async function main() {
  console.log("=== Phase 2 CFG Error #2: Conditional Branch Extraction & Edge Tagging Tests ===");

  const chainSamples = [
    {
      lang: "JavaScript",
      file: "branch.js",
      expectedBranches: 2,
      code: `function classify(x) {\n  if (x > 0) {\n    return 1;\n  } else if (x < 0) {\n    return -1;\n  } else {\n    return 0;\n  }\n}`,
    },
    {
      lang: "TypeScript",
      file: "branch.ts",
      expectedBranches: 2,
      code: `function classify(x: number): number {\n  if (x > 0) {\n    return 1;\n  } else if (x < 0) {\n    return -1;\n  } else {\n    return 0;\n  }\n}`,
    },
    {
      lang: "Python",
      file: "branch.py",
      expectedBranches: 3,
      code: `def classify(x):\n    if x > 10:\n        y = 2\n    elif x > 0:\n        y = 1\n    elif x < 0:\n        y = -1\n    else:\n        y = 0\n    return y\n`,
    },
    {
      lang: "PHP",
      file: "branch.php",
      expectedBranches: 3,
      code: `<?php\nfunction classify($x) {\n  if ($x > 10) {\n    $y = 2;\n  } elseif ($x > 0) {\n    $y = 1;\n  } elseif ($x < 0) {\n    $y = -1;\n  } else {\n    $y = 0;\n  }\n  return $y;\n}`,
    },
    {
      lang: "Rust",
      file: "branch.rs",
      expectedBranches: 2,
      code: `fn classify(x: i32) -> i32 {\n  if x > 0 {\n    let y = 1;\n  } else if x < 0 {\n    let y = -1;\n  } else {\n    let y = 0;\n  }\n  return 0;\n}`,
    },
    {
      lang: "Kotlin",
      file: "Branch.kt",
      expectedBranches: 2,
      code: `fun classify(x: Int): Int {\n  if (x > 0) {\n    val y = 1\n  } else if (x < 0) {\n    val y = -1\n  } else {\n    val y = 0\n  }\n  return 0\n}`,
    },
    {
      lang: "Swift",
      file: "Branch.swift",
      expectedBranches: 2,
      code: `func classify(_ x: Int) -> Int {\n  if x > 0 {\n    let y = 1\n  } else if x < 0 {\n    let y = -1\n  } else {\n    let y = 0\n  }\n  return 0\n}`,
    },
    {
      lang: "Java",
      file: "Branch.java",
      expectedBranches: 2,
      code: `class Branch {\n  int classify(int x) {\n    if (x > 0) {\n      return 1;\n    } else if (x < 0) {\n      return -1;\n    } else {\n      return 0;\n    }\n  }\n}`,
    },
    {
      lang: "C",
      file: "branch.c",
      expectedBranches: 2,
      code: `int classify(int x) {\n  if (x > 0) {\n    return 1;\n  } else if (x < 0) {\n    return -1;\n  } else {\n    return 0;\n  }\n}`,
    },
    {
      lang: "C++",
      file: "branch.cpp",
      expectedBranches: 2,
      code: `int classify(int x) {\n  if (x > 0) {\n    return 1;\n  } else if (x < 0) {\n    return -1;\n  } else {\n    return 0;\n  }\n}`,
    },
    {
      lang: "Go",
      file: "branch.go",
      expectedBranches: 2,
      code: `package main\nfunc classify(x int) int {\n  if x > 0 {\n    return 1\n  } else if x < 0 {\n    return -1\n  } else {\n    return 0\n  }\n}`,
    },
    {
      lang: "C#",
      file: "Branch.cs",
      expectedBranches: 2,
      code: `class Branch {\n  int Classify(int x) {\n    if (x > 0) {\n      return 1;\n    } else if (x < 0) {\n      return -1;\n    } else {\n      return 0;\n    }\n  }\n}`,
    },
  ];

  for (const s of chainSamples) {
    await test(`${s.lang}: preserves nested if / else-if / else conditions and true/false edges`, async () => {
      const env = await analyzeSnippet(s.code, s.file);
      assert.strictEqual(env.controlFlowGraphs.length, 1);
      const cfg = env.controlFlowGraphs[0];

      assert.strictEqual(cfg.metrics.branchCount, s.expectedBranches, `${s.lang} branchCount mismatch`);
      const condNodes = cfg.nodes.filter((n) => n.type === "condition");
      assert.strictEqual(condNodes.length, s.expectedBranches, `${s.lang} condition node count mismatch`);
      assertEveryConditionHasTrueAndFalse(cfg, s.lang);

      // Verify outer condition's conditional_false edge flows directly into second condition
      const falseToNextCond = cfg.edges.find(
        (e) => e.source === condNodes[0].id && e.target === condNodes[1].id && e.type === "conditional_false"
      );
      assert(falseToNextCond, `${s.lang}: outer condition false edge should target next else-if condition`);
    });
  }

  await test("Empty true branch, empty false branch, and both empty produce conditional_true & conditional_false edges (JS)", async () => {
    const code = `
function emptyBranches(a, b, c) {
  if (a) {} else { x = 1; }
  if (b) { y = 2; } else {}
  if (c) {} else {}
}
`;
    const env = await analyzeSnippet(code, "empty_branches.js");
    const cfg = env.controlFlowGraphs[0];
    assert.strictEqual(cfg.metrics.branchCount, 3);
    assertEveryConditionHasTrueAndFalse(cfg, "empty_branches.js");
  });

  await test("Swift empty consequence before else-if/else preserves both branches accurately", async () => {
    const code = `
func swiftEmpty(_ x: Int) {
  if x > 0 {
  } else if x < 0 {
    let a = 1
  } else {
    let b = 2
  }
}
`;
    const env = await analyzeSnippet(code, "swift_empty.swift");
    const cfg = env.controlFlowGraphs[0];
    assert.strictEqual(cfg.metrics.branchCount, 2);
    assertEveryConditionHasTrueAndFalse(cfg, "swift_empty.swift");
  });

  finish("CFG Error #2 Results");
}

main();
