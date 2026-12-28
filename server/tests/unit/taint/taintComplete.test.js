/**
 * @file test_phase2_taint_complete.js
 * Comprehensive verification suite for all 6 confirmed Taint Analysis fixes
 * across all 12 officially supported languages.
 */

const assert = require("assert");
const { createTestRunner } = require("../../helpers/testRunner");
const { processSnippet: analyzeCode } = require("../../helpers/fixtures");

const { runAsyncTest, finish } = createTestRunner("Phase 2 Taint Complete Tests");

async function main() {
  console.log("=== Phase 2 Taint Analysis Complete Verification Tests ===");

  // =========================================================================
  // ERROR 1: All 12 Supported Languages (Source -> Propagation -> Sink + Sanitizer)
  // =========================================================================
  const languageCases = [
    {
      name: "JavaScript",
      ext: ".js",
      file: "handler.js",
      unsafeCode: `
function handleJs() {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id);
}`,
      safeCode: `
function handleJsSafe() {
  const id = parseInt(req.query.id);
  db.query("SELECT * FROM users WHERE id = " + id);
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "TypeScript",
      ext: ".ts",
      file: "handler.ts",
      unsafeCode: `
function handleTs(req: any, db: any) {
  const id: string = req.query.id as string;
  db.query("SELECT * FROM users WHERE id = " + id);
}`,
      safeCode: `
function handleTsSafe(req: any, db: any) {
  const id: number = parseInt(req.query.id);
  db.query("SELECT * FROM users WHERE id = " + id);
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "Python",
      ext: ".py",
      file: "views.py",
      unsafeCode: `
def handle_py(request, cursor):
    q = request.args.get("q")
    cursor.execute("SELECT * FROM users WHERE name = " + q)
`,
      safeCode: `
def handle_py_safe(request, cursor):
    q = int(request.args.get("q"))
    cursor.execute("SELECT * FROM users WHERE id = " + str(q))
`,
      expectedCat: "sql_injection",
    },
    {
      name: "Java",
      ext: ".java",
      file: "Handler.java",
      unsafeCode: `
public class Handler {
  public void handleJava(HttpServletRequest request, Statement stmt) {
    String id = request.getParameter("id");
    String sql = "SELECT * FROM users WHERE id = " + id;
    stmt.executeQuery(sql);
  }
}`,
      safeCode: `
public class Handler {
  public void handleJavaSafe(HttpServletRequest request, Statement stmt) {
    int id = Integer.parseInt(request.getParameter("id"));
    stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
  }
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "C",
      ext: ".c",
      file: "handler.c",
      unsafeCode: `
void handleC() {
  char *cmd = getenv("USER_CMD");
  system(cmd);
}`,
      safeCode: `
void handleCSafe() {
  int val = atoi(getenv("USER_NUM"));
  system(val);
}`,
      expectedCat: "command_injection",
    },
    {
      name: "C++",
      ext: ".cpp",
      file: "handler.cpp",
      unsafeCode: `
void handleCpp() {
  const char* cmd = std::getenv("USER_CMD");
  system(cmd);
}`,
      safeCode: `
void handleCppSafe() {
  int val = std::stoi(std::getenv("USER_NUM"));
  system(val);
}`,
      expectedCat: "command_injection",
    },
    {
      name: "Go",
      ext: ".go",
      file: "handler.go",
      unsafeCode: `
package main
func handleGo(r *http.Request, db *sql.DB) {
  id := r.URL.Query().Get("id")
  sql := "SELECT * FROM users WHERE id = " + id
  db.Query(sql)
}`,
      safeCode: `
package main
func handleGoSafe(r *http.Request, db *sql.DB) {
  id, _ := strconv.Atoi(r.URL.Query().Get("id"))
  db.Query("SELECT * FROM users WHERE id = " + id)
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "C#",
      ext: ".cs",
      file: "Handler.cs",
      unsafeCode: `
public class Handler {
  public void HandleCs(HttpRequest req, DbCommand cmd) {
    var id = req.Query["id"];
    var sql = "SELECT * FROM users WHERE id = " + id;
    cmd.ExecuteReader(sql);
  }
}`,
      safeCode: `
public class Handler {
  public void HandleCsSafe(HttpRequest req, DbCommand cmd) {
    int id = int.Parse(req.Query["id"]);
    cmd.ExecuteReader("SELECT * FROM users WHERE id = " + id);
  }
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "Rust",
      ext: ".rs",
      file: "handler.rs",
      unsafeCode: `
fn handle_rust() {
  let path = std::env::args().nth(1).unwrap();
  let _data = std::fs::read_to_string(path);
}`,
      safeCode: `
fn handle_rust_safe() {
  let clean = cleanPath(std::env::args().nth(1).unwrap());
  let _data = std::fs::read_to_string(clean);
}`,
      expectedCat: "path_traversal",
    },
    {
      name: "PHP",
      ext: ".php",
      file: "handler.php",
      unsafeCode: `
<?php
function handlePhp($pdo) {
  $id = $_GET['id'];
  $sql = "SELECT * FROM users WHERE id = " . $id;
  $pdo->query($sql);
}`,
      safeCode: `
<?php
function handlePhpSafe($pdo) {
  $id = intval($_GET['id']);
  $pdo->query("SELECT * FROM users WHERE id = " . $id);
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "Kotlin",
      ext: ".kt",
      file: "Handler.kt",
      unsafeCode: `
fun handleKotlin(request: HttpServletRequest, stmt: Statement) {
  val id = request.getParameter("id")
  val sql = "SELECT * FROM users WHERE id = " + id
  stmt.executeQuery(sql)
}`,
      safeCode: `
fun handleKotlinSafe(request: HttpServletRequest, stmt: Statement) {
  val id = request.getParameter("id").toInt()
  stmt.executeQuery("SELECT * FROM users WHERE id = " + id)
}`,
      expectedCat: "sql_injection",
    },
    {
      name: "Swift",
      ext: ".swift",
      file: "Handler.swift",
      unsafeCode: `
func handleSwift(req: Request, db: Database) {
  let id = req.query["id"]
  let sql = "SELECT * FROM users WHERE id = " + id
  db.execute(sql)
}`,
      safeCode: `
func handleSwiftSafe(req: Request, db: Database) {
  let id = Int(req.query["id"])
  db.execute("SELECT * FROM users WHERE id = " + id)
}`,
      expectedCat: "sql_injection",
    },
  ];

  for (const tc of languageCases) {
    await runAsyncTest(`Error 1 [${tc.name}]: confirms unsafe taint & recognizes sanitizer`, async () => {
      const unsafeRes = await analyzeCode(tc.unsafeCode, tc.ext, tc.file);
      assert.ok(unsafeRes.taintAnalysis && unsafeRes.taintAnalysis.length >= 1, `${tc.name} missing taintAnalysis`);
      const unsafeFindings = unsafeRes.taintAnalysis.flatMap((t) => t.findings);
      const confirmed = unsafeFindings.find((f) => f.sinkCategory === tc.expectedCat && f.status === "confirmed");
      assert.ok(confirmed, `${tc.name}: expected confirmed ${tc.expectedCat} finding, got ${JSON.stringify(unsafeFindings.map(f => ({ cat: f.sinkCategory, status: f.status })))}`);

      const safeRes = await analyzeCode(tc.safeCode, tc.ext, tc.file);
      const safeFindings = safeRes.taintAnalysis.flatMap((t) => t.findings);
      const sanitized = safeFindings.find((f) => f.sinkCategory === tc.expectedCat && f.status === "sanitized");
      assert.ok(sanitized, `${tc.name}: expected sanitized ${tc.expectedCat} finding, got ${JSON.stringify(safeFindings.map(f => ({ cat: f.sinkCategory, status: f.status })))}`);
    });
  }

  // =========================================================================
  // ERROR 2: False-Positive Source Elimination
  // =========================================================================
  await runAsyncTest("Error 2: string literals and unrelated identifiers containing source keywords are NOT flagged", async () => {
    const pyCode = `
def describe_ui(cursor):
    label = "input field description"
    my_input_var = "safe static"
    cursor.execute("SELECT * FROM labels WHERE text = " + label)
`;
    const pyRes = await analyzeCode(pyCode, ".py", "false_pos.py");
    assert.strictEqual(pyRes.taintAnalysis[0].stats.sourcesCount, 0, "String literal 'input...' must not be detected as Python source");
    assert.strictEqual(pyRes.taintAnalysis[0].stats.findingsCount, 0, "Safe Python string must produce 0 findings");

    const jsCode = `
function docs(db) {
  const hint = "Pass req.query.id here";
  const reqQueryHint = "constant";
  db.query("SELECT '" + hint + "'");
  db.query("SELECT '" + reqQueryHint + "'");
}`;
    const jsRes = await analyzeCode(jsCode, ".js", "false_pos.js");
    assert.strictEqual(jsRes.taintAnalysis[0].stats.sourcesCount, 0, "JS string literal containing req.query must not be flagged as source");
    assert.strictEqual(jsRes.taintAnalysis[0].stats.findingsCount, 0, "Safe JS strings must produce 0 findings");
  });

  await runAsyncTest("Error 2: Python genuine input() call IS detected as source", async () => {
    const pyCode = `
def ask_user():
    cmd = input("cmd: ")
    os.system(cmd)
`;
    const pyRes = await analyzeCode(pyCode, ".py", "real_input.py");
    assert.strictEqual(pyRes.taintAnalysis[0].stats.sourcesCount, 1);
    assert.strictEqual(pyRes.taintAnalysis[0].findings[0].status, "confirmed");
    assert.strictEqual(pyRes.taintAnalysis[0].findings[0].sinkCategory, "command_injection");
  });

  // =========================================================================
  // ERROR 3: Inline Source Inside Sanitizer / Unrecognized Wrapper Ordering
  // =========================================================================
  await runAsyncTest("Error 3: inline source inside sanitizer produces 'sanitized', inline unknown wrapper produces 'potential'", async () => {
    const code = `
function inlineCases() {
  db.query(parseInt(req.query.id));
  db.query(unknownClean(req.query.id));
}`;
    const res = await analyzeCode(code, ".js", "inline.js");
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 2, "Expected 2 inline findings");
    assert.strictEqual(findings[0].status, "sanitized", "Inline parseInt(req.query.id) must be 'sanitized', never 'confirmed'");
    assert.strictEqual(findings[0].isSanitized, true);
    assert.strictEqual(findings[1].status, "potential", "Inline unknownClean(req.query.id) must be 'potential'");
    assert.strictEqual(findings[1].isSanitized, false);
  });

  // =========================================================================
  // ERROR 4: Compound Expression Multi-Operand Evaluation
  // =========================================================================
  await runAsyncTest("Error 4: compound expression combining sanitized and unsanitized operands stays 'confirmed'", async () => {
    const code = `
function renderMixed() {
  const a = req.query.a;
  res.send(escapeHtml(a) + req.query.y);
  res.send(\`<div>\${escapeHtml(a)}</div><div>\${escapeHtml(req.query.y)}</div>\`);
}`;
    const res = await analyzeCode(code, ".js", "compound.js");
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 2);
    assert.strictEqual(findings[0].status, "confirmed", "Mixed sanitized + unsanitized operands must be confirmed");
    assert.strictEqual(findings[0].isSanitized, false);
    assert.strictEqual(findings[1].status, "sanitized", "All-sanitized operands stay sanitized");
    assert.strictEqual(findings[1].isSanitized, true);
  });

  // =========================================================================
  // ERROR 5: Destructured & Tuple-Unpacked Assignments
  // =========================================================================
  await runAsyncTest("Error 5: JS object/array destructuring and Python tuple unpacking bind real targets accurately", async () => {
    const jsCode = `
function destructure() {
  const { id, name: user } = req.query;
  db.query("SELECT * FROM u WHERE id = " + id);
  db.query("SELECT * FROM u WHERE user = " + user);
  db.query("SELECT * FROM u WHERE keyOnly = " + name);
  const [taintedEl, safeEl] = [req.query.extra, "constant"];
  db.query(taintedEl);
  db.query(safeEl);
}`;
    const jsRes = await analyzeCode(jsCode, ".js", "destruct.js");
    const jsFindings = jsRes.taintAnalysis[0].findings;
    // id, user, and taintedEl should flag (3 findings); `name` (renamed key) and `safeEl` must NOT flag
    assert.strictEqual(jsFindings.length, 3, `Expected 3 findings for id, user, taintedEl; got ${jsFindings.length}`);

    const pyCode = `
def py_unpack(request, cursor):
    tainted_v, safe_v = request.args.get("v"), "safe"
    cursor.execute(tainted_v)
    cursor.execute(safe_v)
`;
    const pyRes = await analyzeCode(pyCode, ".py", "unpack.py");
    assert.strictEqual(pyRes.taintAnalysis[0].findings.length, 1, "Only tainted_v from tuple unpacking should flag");
  });

  // =========================================================================
  // ERROR 6: Scope Isolation, Nested Function Isolation, Loop Back-Edges
  // =========================================================================
  await runAsyncTest("Error 6a: lexical block shadowing does not leak inner taint to enclosing scope", async () => {
    const code = `
function shadowTest(flag) {
  const q = "safe_default";
  if (flag) {
    const q = req.query.id;
  }
  db.query(q);
}`;
    const res = await analyzeCode(code, ".js", "shadow.js");
    assert.strictEqual(res.taintAnalysis[0].findings.length, 0, "Block-scoped const q inside if must not taint outer q");
  });

  await runAsyncTest("Error 6b: branch reassignment to enclosing variable DOES merge taint", async () => {
    const code = `
function branchReassign(flag) {
  let q = "safe_default";
  if (flag) {
    q = req.query.id;
  }
  db.query(q);
}`;
    const res = await analyzeCode(code, ".js", "branch_reassign.js");
    assert.strictEqual(res.taintAnalysis[0].findings.length, 1);
    assert.strictEqual(res.taintAnalysis[0].findings[0].status, "confirmed");
  });

  await runAsyncTest("Error 6c: nested function/closure taint does not pollute outer function", async () => {
    const code = `
function outerFn() {
  const q = "safe";
  function innerFn() {
    const q = req.query.id;
    return q;
  }
  db.query(q);
}`;
    const res = await analyzeCode(code, ".js", "nested.js");
    const outerRes = res.taintAnalysis.find((t) => t.functionName === "outerFn");
    assert.ok(outerRes, "outerFn analysis missing");
    assert.strictEqual(outerRes.findings.length, 0, "Nested innerFn taint must not leak into outerFn");
  });

  await runAsyncTest("Error 6d: loop back-edge propagates taint across multi-iteration assignments", async () => {
    const code = `
function loopCarrier(n) {
  let x = "safe";
  let y = "safe";
  for (let i = 0; i < n; i++) {
    y = x;
    x = req.query.val;
  }
  db.query(y);
}`;
    const res = await analyzeCode(code, ".js", "loop.js");
    const findings = res.taintAnalysis[0].findings;
    assert.strictEqual(findings.length, 1, "Loop back-edge must propagate x -> y across iterations");
    assert.strictEqual(findings[0].status, "confirmed");
  });

  finish("Phase 2 Taint Complete Tests Finished");
}

main().catch((err) => {
  console.error("Fatal error running Phase 2 taint tests:", err);
  process.exitCode = 1;
});
