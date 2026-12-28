/**
 * @file test_phase2_static_analysis_complete.js
 * Comprehensive verification suite for all 8 Static Analysis correctness fixes
 * across all 12 officially supported programming languages.
 */

const assert = require("assert");
const { createNormalizedEnvelope } = require("../../../src/parsers/normalizedEnvelope");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const { parseSource, releaseParseResources } = require("../../../src/parsers/treeSitterEngine");
const {
  analyzeFunctionStatic,
  filterFindings,
  groupFindingsBySeverity,
  groupFindingsByLanguage,
  buildRepositoryStaticAnalysis,
} = require("../../../src/services/staticAnalysisService");
const { createTestRunner } = require("../../helpers/testRunner");
const { processSnippet: analyze, analyzeRepoFile } = require("../../helpers/fixtures");

const { runAsyncTest, finish } = createTestRunner("Phase 2 Static Analysis Complete Suite");

async function main() {
  console.log("=== Phase 2 Static Analysis Complete Verification Suite ===");

  // =========================================================================
  // 1. BUG-SELF-ASSIGNMENT: Plain `=` vs Compound (`+=`, `*=`), plus Go
  // =========================================================================
  const selfAssignCases = [
    { name: "JavaScript", ext: ".js", code: `function f() { let x = 1; x = x; x += x; x *= x; return x; }` },
    { name: "TypeScript", ext: ".ts", code: `function f(): number { let x = 1; x = x; x += x; return x; }` },
    { name: "Python", ext: ".py", code: `def f():\n    x = 1\n    x = x\n    x += x\n    return x\n` },
    { name: "Java", ext: ".java", code: `class T { int f() { int x = 1; x = x; x += x; x *= x; return x; } }` },
    { name: "C", ext: ".c", code: `int f(void) { int x = 1; x = x; x += x; x *= x; return x; }` },
    { name: "C++", ext: ".cpp", code: `int f() { int x = 1; x = x; x += x; return x; }` },
    { name: "Go", ext: ".go", code: `package p\nfunc f() int { x := 1; x = x; x += x; a, b := 1, 2; a, b = b, a; _ = a + b; return x }` },
    { name: "C#", ext: ".cs", code: `class T { int F() { int x = 1; x = x; x += x; return x; } }` },
    { name: "Rust", ext: ".rs", code: `fn f() -> i32 { let mut x = 1; x = x; x += x; x }` },
    { name: "PHP", ext: ".php", code: `<?php\nfunction f() { $x = 1; $x = $x; $x += $x; return $x; }` },
    { name: "Kotlin", ext: ".kt", code: `fun f(): Int { var x = 1; x = x; x += x; return x }` },
    { name: "Swift", ext: ".swift", code: `func f() -> Int { var x = 1; x = x; x += x; return x }` },
  ];

  for (const tc of selfAssignCases) {
    await runAsyncTest(`Issue 1 [${tc.name}]: plain '=' self-assign flagged, '+='/'*=' ignored`, async () => {
      const res = await analyze(tc.code, tc.ext, `self${tc.ext}`);
      const selfFindings = res.staticAnalysis[0].findings.filter((f) => f.ruleId === "BUG-SELF-ASSIGNMENT");
      assert.strictEqual(
        selfFindings.length,
        1,
        `${tc.name} expected exactly 1 BUG-SELF-ASSIGNMENT, got ${JSON.stringify(selfFindings.map((f) => f.evidence))}`
      );
      assert.strictEqual(selfFindings[0].severity, "warning");
      assert.strictEqual(selfFindings[0].confidence, "confirmed");
    });
  }

  await runAsyncTest("Issue 1 [Go]: detects partial self-assignment in multi-target expression_list", async () => {
    const res = await analyze(`package p\nfunc f() { a, b := 1, 2; a, b = a, b + 1; _ = b }`, ".go", "go_multi.go");
    const selfFindings = res.staticAnalysis[0].findings.filter((f) => f.ruleId === "BUG-SELF-ASSIGNMENT");
    assert.strictEqual(selfFindings.length, 1);
    assert.strictEqual(selfFindings[0].metadata.variable, "a");
  });

  // =========================================================================
  // 2. BUG-IDENTICAL-BRANCHES: Rust, Kotlin, Swift, short branches, else-if / elif
  // =========================================================================
  const identicalCases = [
    { name: "Rust if_expression", ext: ".rs", code: `fn f(a: bool) { if a { g(); } else { g(); } }` },
    { name: "Kotlin if_expression", ext: ".kt", code: `fun f(a: Boolean) { if (a) { g() } else { g() } }` },
    { name: "Swift if_statement", ext: ".swift", code: `func f(a: Bool) { if a { g() } else { g() } }` },
    { name: "JavaScript short body & else-if", ext: ".js", code: `function f(a, b) { if (a) { g(); } else if (b) { h(); } else { g(); } }` },
    { name: "Python elif & else", ext: ".py", code: `def f(a, b):\n    if a:\n        g()\n    elif b:\n        g()\n    else:\n        h()\n` },
    { name: "PHP elseif", ext: ".php", code: `<?php\nfunction f($a, $b) { if ($a) { g(); } elseif ($b) { g(); } }` },
  ];

  for (const tc of identicalCases) {
    await runAsyncTest(`Issue 2 [${tc.name}]: detects identical conditional branches`, async () => {
      const res = await analyze(tc.code, tc.ext, `branch${tc.ext}`);
      const branchFindings = res.staticAnalysis[0].findings.filter((f) => f.ruleId === "BUG-IDENTICAL-BRANCHES");
      assert.strictEqual(branchFindings.length, 1, `${tc.name} expected 1 BUG-IDENTICAL-BRANCHES`);
    });
  }

  await runAsyncTest("Issue 2: empty '{}' branches are NOT flagged as identical branches", async () => {
    const res = await analyze(`function f(a) { if (a) {} else {} }`, ".js", "empty_if.js");
    const branchFindings = res.staticAnalysis[0].findings.filter((f) => f.ruleId === "BUG-IDENTICAL-BRANCHES");
    assert.strictEqual(branchFindings.length, 0);
  });

  // =========================================================================
  // 3. QUAL-EMPTY-BLOCK: C++, PHP, Kotlin, Swift & comment preservation
  // =========================================================================
  const catchCases = [
    {
      name: "C++",
      ext: ".cpp",
      emptyCode: `void f() { try { g(); } catch (...) {} }`,
      commentCode: `void f() { try { g(); } catch (...) { /* intentionally ignored */ } }`,
    },
    {
      name: "PHP",
      ext: ".php",
      emptyCode: `<?php\nfunction f() { try { g(); } catch (Exception $e) {} }`,
      commentCode: `<?php\nfunction f() { try { g(); } catch (Exception $e) { /* ignored */ } }`,
    },
    {
      name: "Kotlin",
      ext: ".kt",
      emptyCode: `fun f() { try { g() } catch (e: Exception) {} }`,
      commentCode: `fun f() { try { g() } catch (e: Exception) { /* ignored */ } }`,
    },
    {
      name: "Swift",
      ext: ".swift",
      emptyCode: `func f() { do { try g() } catch {} }`,
      commentCode: `func f() { do { try g() } catch { /* ignored */ } }`,
    },
  ];

  for (const tc of catchCases) {
    await runAsyncTest(`Issue 3 [${tc.name}]: flags empty catch and spares commented catch`, async () => {
      const emptyRes = await analyze(tc.emptyCode, tc.ext, `catch_empty${tc.ext}`);
      const emptyFindings = emptyRes.staticAnalysis[0].findings.filter((f) => f.ruleId === "QUAL-EMPTY-BLOCK");
      assert.strictEqual(emptyFindings.length, 1, `${tc.name} must detect empty catch`);

      const commentRes = await analyze(tc.commentCode, tc.ext, `catch_comment${tc.ext}`);
      const commentFindings = commentRes.staticAnalysis[0].findings.filter((f) => f.ruleId === "QUAL-EMPTY-BLOCK");
      assert.strictEqual(commentFindings.length, 0, `${tc.name} must spare catch containing comment`);
    });
  }

  // =========================================================================
  // 4. QUAL-EXCESSIVE-PARAMETERS across C, C++, Go, Kotlin, Swift, Python, Rust
  // =========================================================================
  const paramCases = [
    { name: "C pointer return (6 params)", ext: ".c", code: `int* f(int a, int b, int c, int d, int e, int g) { return 0; }`, expectedCount: 6, expectFinding: true },
    { name: "C void marker (0 params)", ext: ".c", code: `void f(void) {}`, expectedCount: null, expectFinding: false },
    { name: "C++ (6 params)", ext: ".cpp", code: `void f(int a, int b, int c, int d, int e, int g) {}`, expectedCount: 6, expectFinding: true },
    { name: "Go grouped params (6 params)", ext: ".go", code: `package p\nfunc f(a, b, c, d, e, g int) {}`, expectedCount: 6, expectFinding: true },
    { name: "Go method receiver excluded (5 params)", ext: ".go", code: `package p\ntype R struct{}\nfunc (r *R) m(a, b, c, d, e int) {}`, expectedCount: null, expectFinding: false },
    { name: "Kotlin (6 params)", ext: ".kt", code: `fun f(a: Int, b: Int, c: Int, d: Int, e: Int, g: Int) {}`, expectedCount: 6, expectFinding: true },
    { name: "Swift (6 params)", ext: ".swift", code: `func f(a: Int, b: Int, c: Int, d: Int, e: Int, g: Int) {}`, expectedCount: 6, expectFinding: true },
    { name: "Python separators & self excluded (5 real params)", ext: ".py", code: `class C:\n    def m(self, a, /, b, c, *, d, e=1):\n        return a\n`, expectedCount: null, expectFinding: false },
    { name: "Python cls excluded + 6 real params", ext: ".py", code: `class C:\n    def m(cls, a, /, b, c, d, *, e, g):\n        return a\n`, expectedCount: 6, expectFinding: true },
    { name: "Rust &self excluded (5 real params)", ext: ".rs", code: `fn f(&self, a: i32, b: i32, c: i32, d: i32, e: i32) {}`, expectedCount: null, expectFinding: false },
  ];

  for (const tc of paramCases) {
    await runAsyncTest(`Issue 4 [${tc.name}]`, async () => {
      const res = await analyze(tc.code, tc.ext, `params${tc.ext}`);
      const paramFindings = res.staticAnalysis.flatMap((s) =>
        s.findings.filter((f) => f.ruleId === "QUAL-EXCESSIVE-PARAMETERS")
      );
      if (tc.expectFinding) {
        assert.strictEqual(paramFindings.length, 1, `${tc.name} expected QUAL-EXCESSIVE-PARAMETERS`);
        assert.strictEqual(paramFindings[0].metadata.parameterCount, tc.expectedCount);
      } else {
        assert.strictEqual(
          paramFindings.length,
          0,
          `${tc.name} expected 0 QUAL-EXCESSIVE-PARAMETERS, got ${JSON.stringify(paramFindings.map((f) => f.metadata))}`
        );
      }
    });
  }

  // =========================================================================
  // 5. Nested Function Isolation & Repository Attribution
  // =========================================================================
  await runAsyncTest("Issue 5: nested function findings belong exclusively to inner callable", async () => {
    const code = `
function outer() {
  const secret = "ok";
  function inner() {
    let v = 1;
    v = v;
    try { risky(); } catch (e) {}
    return secret + v;
  }
  return inner();
}`;
    const res = await analyze(code, ".js", "nested_iso.js");
    const outerSa = res.staticAnalysis.find((s) => s.functionName === "outer");
    const innerSa = res.staticAnalysis.find((s) => s.functionName === "inner");
    assert.ok(outerSa && innerSa, "Both outer and inner must be analyzed");

    assert.strictEqual(
      outerSa.findings.filter((f) => f.ruleId === "BUG-SELF-ASSIGNMENT" || f.ruleId === "QUAL-EMPTY-BLOCK").length,
      0,
      "outer must NOT report inner function's self-assignment or empty catch"
    );
    assert.strictEqual(innerSa.findings.filter((f) => f.ruleId === "BUG-SELF-ASSIGNMENT").length, 1);
    assert.strictEqual(innerSa.findings.filter((f) => f.ruleId === "QUAL-EMPTY-BLOCK").length, 1);

    const env = createNormalizedEnvelope({
      fileData: { filename: "nested_iso.js", extension: ".js", relativePath: "src/nested_iso.js", size: code.length, bytesRead: code.length },
      processResult: res,
      metrics: { totalLines: 11, blankLines: 0, commentLines: 0, codeLines: 11 },
    });
    const repo = buildRepositoryIndex({ repositoryId: "r-nested", files: [env] });
    const repoSelf = repo.staticAnalysis.findings.find((f) => f.ruleId === "BUG-SELF-ASSIGNMENT");
    assert.strictEqual(repoSelf.functionName, "inner", "Repository index must attribute inner bug to inner, not outer");
  });

  // =========================================================================
  // 6. Sanitized Taint Integration + Null Safety
  // =========================================================================
  await runAsyncTest("Issue 6: distinguishes confirmed, potential, and sanitized taint cleanly with null guards", async () => {
    const code = `
function taintCases() {
  const raw = req.query.q;
  db.query("SELECT * FROM a WHERE x = " + raw);
  db.query("SELECT * FROM b WHERE x = " + parseInt(raw));
  db.query("SELECT * FROM c WHERE x = " + unknownClean(raw));
}`;
    const res = await analyze(code, ".js", "taint_mix.js");
    const sa = res.staticAnalysis[0];

    const confirmed = sa.findings.filter((f) => f.ruleId === "SEC-SQL-INJECTION" && f.confidence === "confirmed");
    const potential = sa.findings.filter((f) => f.ruleId === "SEC-SQL-INJECTION" && f.confidence === "potential");
    const sanitized = sa.findings.filter((f) => f.confidence === "sanitized");

    assert.strictEqual(confirmed.length, 1, "Unsanitized flow must be confirmed SEC-SQL-INJECTION");
    assert.strictEqual(potential.length, 1, "Unrecognized wrapper flow must be potential SEC-SQL-INJECTION");
    assert.strictEqual(sanitized.length, 1, "Sanitized flow must preserve confidence: 'sanitized'");
    assert.notStrictEqual(sanitized[0].ruleId, "SEC-SQL-INJECTION", "Sanitized flow must not masquerade as confirmed SEC-SQL-INJECTION");
    assert.strictEqual(sa.stats.byConfidence.confirmed, 1, "Confirmed count must exclude sanitized flow");
    assert.strictEqual(sa.stats.byConfidence.potential, 1);
    assert.strictEqual(sa.stats.byConfidence.sanitized, 1);

    // Direct null-safe taint object check
    const direct = analyzeFunctionStatic({
      functionSymbolId: "f#nullsafe",
      functionName: "nullsafe",
      fileId: "ns.js",
      relativePath: "ns.js",
      taintResult: {
        findings: [{ sinkCategory: "xss", status: "confirmed", severity: "medium", message: "test", source: null, sink: null }],
      },
    });
    assert.strictEqual(direct.findings.length, 1);
    assert.ok(direct.findings[0].evidence.includes("unknown_source"));
  });

  // =========================================================================
  // 7. Fallback Complexity, Evidence, Function Locations & Unique IDs
  // =========================================================================
  await runAsyncTest("Issue 7: CFG-less fallback counts multi-language decisions, keeps real location & unique IDs", async () => {
    const rustCode = `
fn first_match(x: i32) {
  match x { 1 => 1, 2 => 2, 3 => 3, 4 => 4, 5 => 5, 6 => 6, 7 => 7, 8 => 8, 9 => 9, 10 => 10, _ => 0 }
}
fn second_match(x: i32) {
  while x > 0 { break; }
  match x { 1 => 1, 2 => 2, 3 => 3, 4 => 4, 5 => 5, 6 => 6, 7 => 7, 8 => 8, 9 => 9, 10 => 10, _ => 0 }
}`;
    const parsed = await parseSource(rustCode, "rust");
    const fn1 = parsed.rootNode.namedChild(0);
    const fn2 = parsed.rootNode.namedChild(1);

    const sa1 = analyzeFunctionStatic({
      functionSymbolId: "rs#first_match",
      functionName: "first_match",
      fileId: "same.rs",
      relativePath: "same.rs",
      functionNode: fn1,
      cfg: null,
      grammarId: "rust",
    });
    const sa2 = analyzeFunctionStatic({
      functionSymbolId: "rs#second_match",
      functionName: "second_match",
      fileId: "same.rs",
      relativePath: "same.rs",
      functionNode: fn2,
      cfg: null,
      grammarId: "rust",
    });
    releaseParseResources(parsed);

    assert.ok(sa1.stats.cyclomaticComplexity >= 12, `Expected complexity >= 12, got ${sa1.stats.cyclomaticComplexity}`);
    const f1 = sa1.findings.find((f) => f.ruleId === "QUAL-HIGH-COMPLEXITY");
    const f2 = sa2.findings.find((f) => f.ruleId === "QUAL-HIGH-COMPLEXITY");
    assert.ok(f1 && f2, "Both functions should flag QUAL-HIGH-COMPLEXITY");
    assert.strictEqual(f1.location.startLine, 2, "Must use actual functionNode startLine");
    assert.strictEqual(f2.location.startLine, 5, "Must use actual second functionNode startLine");
    assert.ok(f1.metadata.branchCount >= 11 && f2.metadata.loopCount === 1);
    assert.ok(f2.evidence.includes("loops: 1"), `Evidence must report real loops: ${f2.evidence}`);
    assert.notStrictEqual(f1.id, f2.id, "Finding IDs must stay unique across functions");
  });

  // =========================================================================
  // 8. Warning Severity Stats & Language Metadata / Filtering / Grouping
  // =========================================================================
  await runAsyncTest("Issue 8: preserves warning in bySeverity and supports language metadata/filtering/grouping", async () => {
    const pyRes = await analyze(`def p():\n    x = 1\n    x = x\n    return x\n`, ".py", "a.py");
    const jsRes = await analyze(`function j() { let y = 1; y = y; return y; }`, ".js", "b.js");

    assert.ok(Object.prototype.hasOwnProperty.call(pyRes.staticAnalysis[0].stats.bySeverity, "warning"));
    assert.strictEqual(pyRes.staticAnalysis[0].language, "Python");
    assert.strictEqual(pyRes.staticAnalysis[0].grammarId, "python");
    assert.strictEqual(pyRes.staticAnalysis[0].findings[0].language, "Python");

    const envPy = createNormalizedEnvelope({
      fileData: { filename: "a.py", extension: ".py", relativePath: "a.py", size: 30, bytesRead: 30 },
      processResult: pyRes,
      metrics: { totalLines: 4, blankLines: 0, commentLines: 0, codeLines: 4 },
    });
    const envJs = createNormalizedEnvelope({
      fileData: { filename: "b.js", extension: ".js", relativePath: "b.js", size: 42, bytesRead: 42 },
      processResult: jsRes,
      metrics: { totalLines: 1, blankLines: 0, commentLines: 0, codeLines: 1 },
    });

    const repoStatic = buildRepositoryStaticAnalysis({ files: [envPy, envJs] });
    assert.strictEqual(repoStatic.stats.bySeverity.warning, 2);
    assert.strictEqual(repoStatic.bySeverityGroups.warning.length, 2);
    assert.ok(repoStatic.byLanguageGroups.Python && repoStatic.byLanguageGroups.Python.length >= 1);
    assert.ok(repoStatic.byLanguageGroups.JavaScript && repoStatic.byLanguageGroups.JavaScript.length >= 1);

    const onlyPy = filterFindings(repoStatic.findings, { language: "python" });
    assert.strictEqual(onlyPy.length, 1);
    assert.strictEqual(onlyPy[0].language, "Python");

    const grouped = groupFindingsByLanguage(repoStatic.findings);
    assert.strictEqual(grouped.Python.length, 1);
    assert.strictEqual(grouped.JavaScript.length, 1);
    assert.strictEqual(groupFindingsBySeverity(repoStatic.findings).warning.length, 2);
  });

  // =========================================================================
  // 9. Level 2 Regressions: Unreachable Comment Fix, Unread Dead Assign, Consistent Complexity
  // =========================================================================
  await runAsyncTest("Level 2: intentional-bugs pattern yields single unreachable finding and distinguishes unused vs overwritten dead store", async () => {
    const code = `
export function inspectValue(input) {
  let unusedValue = 42; // expected: unused variable
  let temporary = 10;
  temporary = 20; // expected: dead assignment to the earlier value

  if (input > 0) {
    return "positive";
    console.log("This line cannot execute"); // expected: unreachable code
  }

  return "zero or negative";
}
`.trim();
    const res = await analyze(code, ".js", "intentional.js");
    const sa = res.staticAnalysis[0];

    const unreachable = sa.findings.filter((f) => f.ruleId === "BUG-UNREACHABLE-CODE");
    assert.strictEqual(unreachable.length, 1, "Trailing comment on unreachable line must not produce duplicate BUG-UNREACHABLE-CODE");
    assert.ok(unreachable[0].evidence.includes("console.log"));

    const deadAssigns = sa.findings.filter((f) => f.ruleId === "BUG-DEAD-ASSIGNMENT");
    assert.strictEqual(deadAssigns.length, 1, "Earlier overwritten assignment temporary = 10 must emit BUG-DEAD-ASSIGNMENT");
    assert.strictEqual(deadAssigns[0].metadata.variable, "temporary");
    assert.strictEqual(deadAssigns[0].location.startLine, 3);
    assert.strictEqual(sa.findings.some((f) => f.ruleId === "BUG-DEAD-ASSIGNMENT" && f.metadata.variable === "unusedValue"), false);
  });

  await runAsyncTest("Level 2: ternary & conditional expressions counted with CFG, matching fallback without nested double-counting", async () => {
    const classifyCode = `
export function classifyRecord(record) {
  if (!record) return "missing";
  if (record.active) {
    if (record.score > 90) {
      if (record.region === "north") return "priority-north";
      if (record.region === "south") return "priority-south";
      return "priority-other";
    } else if (record.score > 50) {
      if (record.verified) return "standard-verified";
      return "standard-unverified";
    } else {
      return record.verified ? "low-verified" : "low-unverified";
    }
  } else {
    if (record.archived) return "archived";
    return "inactive";
  }
}
`.trim();
    const res = await analyze(classifyCode, ".js", "complexity.js");
    const saWithCfg = res.staticAnalysis[0];
    assert.strictEqual(saWithCfg.stats.cyclomaticComplexity, 10, "8 ifs + 1 ternary + 1 = 10 with CFG");
    assert.strictEqual(saWithCfg.findings.some((f) => f.ruleId === "QUAL-HIGH-COMPLEXITY"), false, "Complexity exactly 10 must NOT trigger (> 10 required)");

    const parsedJs = await parseSource(classifyCode, "javascript");
    try {
      const fnNode = parsedJs.rootNode.descendantsOfType("function_declaration")[0];
      const saFallback = analyzeFunctionStatic({
        functionSymbolId: "complexity.js#function:classifyRecord@L1",
        functionName: "classifyRecord",
        fileId: "complexity.js",
        relativePath: "complexity.js",
        functionNode: fnNode,
        cfg: null,
        grammarId: "javascript",
        language: "JavaScript",
      });
      assert.strictEqual(saFallback.stats.cyclomaticComplexity, saWithCfg.stats.cyclomaticComplexity, "CFG-present and CFG-less complexity must match");
    } finally {
      releaseParseResources(parsedJs);
    }

    // Adding 1 more ternary pushes complexity to 11 (> 10), triggering QUAL-HIGH-COMPLEXITY
    const complex11Code = classifyCode.replace(
      'return "inactive";',
      'return record.flag ? "inactive-flag" : "inactive";'
    );
    const res11 = await analyze(complex11Code, ".js", "complexity11.js");
    assert.strictEqual(res11.staticAnalysis[0].stats.cyclomaticComplexity, 11);
    assert.ok(res11.staticAnalysis[0].findings.some((f) => f.ruleId === "QUAL-HIGH-COMPLEXITY"), "Complexity 11 (> 10) must trigger QUAL-HIGH-COMPLEXITY");

    // Python conditional_expression counted with CFG
    const pyRes = await analyze(
      `def py_tern(a, b):\n    x = 1 if a else 2\n    if b:\n        return x\n    return 0\n`,
      ".py",
      "tern.py"
    );
    assert.strictEqual(pyRes.staticAnalysis[0].stats.cyclomaticComplexity, 3, "Python 1 if + 1 conditional_expression + 1 = 3 with CFG");

    // Nested function ternaries must NOT inflate enclosing function complexity
    const nestedCode = `
function outer(a) {
  const inner = (x) => x ? 1 : (x > 2 ? 3 : 4);
  return a ? inner(a) : 0;
}
`.trim();
    const nestedRes = await analyze(nestedCode, ".js", "nested_tern.js");
    const outerSa = nestedRes.staticAnalysis.find((s) => s.functionName === "outer");
    assert.strictEqual(outerSa.stats.cyclomaticComplexity, 2, "Outer has only its own 1 ternary (1 + 1 = 2); nested arrow ternaries must not bleed");
  });

  // =========================================================================
  // 10. Task 1.7: Language attribution for M3 / top-level synchronized security findings
  // =========================================================================
  await runAsyncTest("M3 inter-procedural and top-level synchronized security findings preserve file language in byLanguageGroups", async () => {
    // A. Cross-file JS M3 finding (`helper.js` sink reached from `route.js` source) + top-level JS sink
    const helperJs = `
function runDb(db, sqlText) {
  return db.query(sqlText);
}
module.exports = { runDb };
`.trim();
    const routeJs = `
const { runDb } = require("./helper");
function handleReq(req, res, db) {
  const q = req.query.id;
  return runDb(db, "SELECT * FROM t WHERE id = " + q);
}
`.trim();
    const topJs = `
const q = req.query.html;
document.body.innerHTML = q;
`.trim();

    const [envHelper, envRoute, envTop] = await Promise.all([
      analyzeRepoFile(helperJs, "src/helper.js"),
      analyzeRepoFile(routeJs, "src/route.js"),
      analyzeRepoFile(topJs, "src/top.js"),
    ]);

    const repoIndex = buildRepositoryIndex({ files: [envHelper, envRoute, envTop] });
    const sa = repoIndex.staticAnalysis;
    const secFindings = sa.findings.filter((f) => f.category === "security");
    assert(secFindings.length >= 2, "Expected both M3 interprocedural and top-level security findings");

    const interFinding = secFindings.find((f) => f.scope === "interprocedural" && f.relativePath === "src/helper.js");
    assert(interFinding, "Expected M3 interprocedural finding on src/helper.js");
    assert.strictEqual(interFinding.language, "JavaScript");

    const topFinding = secFindings.find((f) => f.relativePath === "src/top.js");
    assert(topFinding, "Expected top-level finding on src/top.js");
    assert.strictEqual(topFinding.language, "JavaScript");

    assert.strictEqual(sa.byLanguageGroups.unknown, undefined, "Known-language synchronized findings must not group under unknown");
    assert(Array.isArray(sa.byLanguageGroups.JavaScript) && sa.byLanguageGroups.JavaScript.length >= 2);

    // B. Finding whose language genuinely cannot be determined still falls back cleanly to "unknown"
    const orphanStatic = buildRepositoryStaticAnalysis({
      files: [],
      taintAnalysisReport: {
        findings: [
          {
            id: "taint_orphan_1",
            fileId: "missing.xyz",
            relativePath: "missing.xyz",
            functionSymbolId: "missing.xyz#fn@L1",
            functionName: "fn",
            sinkCategory: "sql_injection",
            status: "confirmed",
            severity: "high",
            message: "Orphan finding",
            source: { expression: "input", line: 1 },
            sink: { callee: "query", line: 2 },
          },
        ],
        suppressedFindings: [],
      },
    });
    assert.strictEqual(orphanStatic.findings[0].language, null);
    assert(Array.isArray(orphanStatic.byLanguageGroups.unknown) && orphanStatic.byLanguageGroups.unknown.length === 1);
  });

  finish("Phase 2 Static Analysis Complete Suite Finished");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
