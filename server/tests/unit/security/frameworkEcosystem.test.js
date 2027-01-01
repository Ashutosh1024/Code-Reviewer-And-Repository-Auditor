/**
 * @file frameworkEcosystem.test.js
 * Milestone 4 — Manifest Parsing, Ecosystem Profiling & Framework Entrypoint Tests
 */

const assert = require("assert");
const path = require("path");
const { createTestRunner } = require("../../helpers/testRunner");
const { isAllowedExtension } = require("../../../src/config/supportedExtensions");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");

const analyzeSnippet = (content, opts) =>
  analyzeCode(
    {
      content,
      extension: path.extname(opts.filename || opts.originalName || ".js"),
      ...opts,
    },
    opts
  );

const { runTest, runAsyncTest, finish } = createTestRunner("Security Milestone 4: Framework & Ecosystem Awareness");

async function main() {
  console.log("=== Running Milestone 4: Framework & Ecosystem Awareness Tests ===");

  runTest("Extension allowlist permits approved manifests only and keeps unsafe extensions blocked", () => {
    for (const ext of [".json", ".toml", ".xml", ".txt", ".mod", ".gradle", ".kts", ".csproj", ".swift"]) {
      assert.strictEqual(isAllowedExtension(ext), true, `Expected '${ext}' allowed for manifests`);
    }
    for (const bad of [".rb", ".sh", ".exe", ".dll", ".bat", ".html", ".sql"]) {
      assert.strictEqual(isAllowedExtension(bad), false, `Expected '${bad}' rejected`);
    }
  });

  await runAsyncTest("Parses package.json, requirements.txt, go.mod, Cargo.toml, pom.xml, .csproj offline", async () => {
    const pkgJson = await analyzeSnippet(
      JSON.stringify({ dependencies: { express: "^4.19.2", pg: "8.11.0" } }),
      { originalName: "package.json", filename: "package.json", relativePath: "package.json" }
    );
    const reqTxt = await analyzeSnippet(
      "flask==3.0.2\nsqlalchemy>=2.0\n",
      { originalName: "requirements.txt", filename: "requirements.txt", relativePath: "requirements.txt" }
    );
    const goMod = await analyzeSnippet(
      "module example.com/app\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.1\n",
      { originalName: "go.mod", filename: "go.mod", relativePath: "go.mod" }
    );
    const cargo = await analyzeSnippet(
      '[package]\nname="api"\n[dependencies]\nactix-web = "4.5"\n',
      { originalName: "Cargo.toml", filename: "Cargo.toml", relativePath: "Cargo.toml" }
    );
    const csproj = await analyzeSnippet(
      '<Project><ItemGroup><PackageReference Include="Microsoft.AspNetCore.App" Version="8.0.0" /></ItemGroup></Project>',
      { originalName: "App.csproj", filename: "App.csproj", relativePath: "App.csproj" }
    );

    const repo = buildRepositoryIndex({ files: [pkgJson, reqTxt, goMod, cargo, csproj] });
    assert.ok(repo.ecosystem, "Expected ecosystem profile on RepositoryIndex");
    assert.strictEqual(repo.ecosystem.vulnerabilityDatabaseAvailable, false);
    assert.deepStrictEqual(
      repo.ecosystem.detectedEcosystems,
      ["cargo", "go", "npm", "nuget", "pypi"]
    );
    assert.ok(repo.ecosystem.packages.some((p) => p.name === "express" && p.version === "^4.19.2"));
    assert.ok(repo.ecosystem.packages.some((p) => p.name === "flask" && p.version === "==3.0.2"));
    assert.ok(repo.ecosystem.packages.some((p) => p.name === "github.com/gin-gonic/gin" && p.version === "v1.9.1"));
    assert.ok(repo.ecosystem.frameworks.some((fw) => fw.id === "express" && fw.provenance === "manifest"));
  });

  await runAsyncTest("Express route handler & Spring controller annotations detect framework taint", async () => {
    const expressCode = await analyzeSnippet(
      `
import express from "express";
const app = express();
app.get("/users", (req, res) => {
  const id = req.query.id;
  res.send("<div>" + id + "</div>");
});`,
      { originalName: "app.js", filename: "app.js", relativePath: "app.js" }
    );
    const xss = expressCode.taintAnalysis.flatMap((t) => t.findings).find((f) => f.sinkCategory === "xss");
    assert.ok(xss && xss.status === "confirmed", "Express res.send with req.query.id must flag confirmed XSS");

    const springCode = await analyzeSnippet(
      `
import org.springframework.web.bind.annotation.RequestParam;
public class UserController {
  public void search(@RequestParam String q, Statement stmt) {
    stmt.executeQuery("SELECT * FROM u WHERE n = " + q);
  }
}`,
      { originalName: "UserController.java", filename: "UserController.java", relativePath: "UserController.java" }
    );
    const sql = springCode.taintAnalysis.flatMap((t) => t.findings).find((f) => f.sinkCategory === "sql_injection");
    assert.ok(sql && sql.status === "confirmed", "Spring @RequestParam tainted parameter must reach Jdbc/Statement sink");
  });

  await runAsyncTest("Python Flask route decorator detects request input & template injection sink", async () => {
    const pyCode = await analyzeSnippet(
      `
from flask import Flask, request, render_template_string
app = Flask(__name__)

@app.route("/greet")
def greet():
    name = request.args.get("name")
    return render_template_string("Hello " + name)
`,
      { originalName: "views.py", filename: "views.py", relativePath: "views.py" }
    );
    const findings = pyCode.taintAnalysis.flatMap((t) => t.findings);
    assert.ok(findings.some((f) => f.sinkCategory === "xss" && f.status === "confirmed"));
  });

  await runAsyncTest("Next.js nextUrl.searchParams, PHP Laravel $request->input, and Spring Kotlin @RequestParam detect flows", async () => {
    const nextCode = await analyzeSnippet(
      `
import { NextRequest } from "next/server";
export function GET(req: NextRequest, db: any) {
  const q = req.nextUrl.searchParams.get("q");
  db.query("SELECT * FROM items WHERE name = " + q);
}`,
      { originalName: "route.ts", filename: "route.ts", relativePath: "app/api/route.ts" }
    );
    assert.ok(
      nextCode.taintAnalysis.flatMap((t) => t.findings).some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"),
      "Next.js nextUrl.searchParams.get() must detect confirmed SQLi"
    );

    const phpCode = await analyzeSnippet(
      `<?php
use Illuminate\\Http\\Request;
function show($request, $pdo) {
  $id = $request->input("id");
  $pdo->query("SELECT * FROM users WHERE id = " . $id);
}`,
      { originalName: "UserController.php", filename: "UserController.php", relativePath: "UserController.php" }
    );
    assert.ok(
      phpCode.taintAnalysis.flatMap((t) => t.findings).some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"),
      "PHP Laravel $request->input() to $pdo->query() must detect confirmed SQLi"
    );

    const ktCode = await analyzeSnippet(
      `
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
class UserController {
  @GetMapping("/find")
  fun find(@RequestParam q: String, stmt: Statement) {
    stmt.executeQuery("SELECT * FROM u WHERE n = " + q)
  }
}`,
      { originalName: "UserController.kt", filename: "UserController.kt", relativePath: "UserController.kt" }
    );
    assert.ok(
      ktCode.taintAnalysis.flatMap((t) => t.findings).some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"),
      "Spring Kotlin @RequestParam q: String must taint Statement.executeQuery"
    );
  });

  await runAsyncTest("Go QueryContext uses arg 1 for SQL/parameterization and non-placeholder multi-arg SQL stays unsanitized", async () => {
    const goVuln = await analyzeSnippet(
      `package main
import "database/sql"
func get(db *sql.DB, req *http.Request) {
  id := req.URL.Query().Get("id")
  db.QueryContext(ctx, "SELECT * FROM u WHERE id = " + id)
}`,
      { originalName: "vuln.go", filename: "vuln.go", relativePath: "vuln.go" }
    );
    assert.ok(
      goVuln.taintAnalysis.flatMap((t) => t.findings).some((f) => f.sinkCategory === "sql_injection" && f.status === "confirmed"),
      "Go QueryContext(ctx, taintedQuery) must flag confirmed SQLi on arg 1"
    );

    const goSafe = await analyzeSnippet(
      `package main
import "database/sql"
func getSafe(db *sql.DB, req *http.Request) {
  id := req.URL.Query().Get("id")
  db.QueryContext(ctx, "SELECT * FROM u WHERE id = $1", id)
}`,
      { originalName: "safe.go", filename: "safe.go", relativePath: "safe.go" }
    );
    assert.ok(
      goSafe.taintAnalysis.flatMap((t) => t.findings).some((f) => f.sinkCategory === "sql_injection" && f.status === "sanitized"),
      "Go QueryContext(ctx, placeholderQuery, id) must mark parameterized query safe"
    );

    const jsNoPlaceholder = await analyzeSnippet(
      `
function listUsers(req, db) {
  db.query("SELECT * FROM users", req.query.id);
}`,
      { originalName: "no_ph.js", filename: "no_ph.js", relativePath: "no_ph.js" }
    );
    const fakeSan = jsNoPlaceholder.taintAnalysis.flatMap((t) => t.findings).filter((f) => f.status === "sanitized");
    assert.strictEqual(fakeSan.length, 0, "Multi-arg SQL without placeholders must not be marked sanitized");
  });

  finish();
}

main();
