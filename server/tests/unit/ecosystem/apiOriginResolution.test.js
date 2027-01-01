const assert = require("assert");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const {
  normalizeLanguageKey,
  isStdlibModule,
  isLanguageBuiltinCallee,
  isLanguageBuiltinReceiver,
} = require("../../../src/services/ecosystemCatalogs");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeRepoFile } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("E1 & E3 API Origin & Language Scoping", {
  includeStack: true,
});

async function main() {
  console.log("=== Running E1 & E3 API Origin & Resolution Tests ===");

  await test("Ecosystem catalogs strictly scope built-ins & stdlib per language without cross-language leakage", async () => {
    assert.strictEqual(normalizeLanguageKey("tsx"), "typescript");
    assert.strictEqual(isStdlibModule("go", "encoding/json"), true);
    assert.strictEqual(isStdlibModule("javascript", "encoding/json"), false);
    assert.strictEqual(isStdlibModule("python", "os.path"), true);
    assert.strictEqual(isStdlibModule("rust", "std::fs"), true);
    assert.strictEqual(isStdlibModule("c", "stdio.h"), true);
    assert.strictEqual(isStdlibModule("cpp", "vector"), true);
    assert.strictEqual(isStdlibModule("java", "java.nio.file.Files"), true);
    assert.strictEqual(isStdlibModule("c_sharp", "System.IO"), true);
    assert.strictEqual(isStdlibModule("swift", "Foundation"), true);

    assert.strictEqual(isLanguageBuiltinReceiver("javascript", "console"), true);
    assert.strictEqual(isLanguageBuiltinReceiver("python", "console"), false);
    assert.strictEqual(isLanguageBuiltinCallee("php", "htmlspecialchars"), true);
    assert.strictEqual(isLanguageBuiltinCallee("kotlin", "listOf"), true);

    // JS calling fmt.Println without Go import must stay unresolved (not treated as Go external stdlib!)
    // Python calling console.log must stay unresolved (not treated as JS external builtin!)
    const jsEnv = await analyzeRepoFile(`function f() { fmt.Println("hi"); String("ok").trim(); }`, "src/app.js");
    const pyEnv = await analyzeRepoFile(`def f():\n    console.log("hi")\n    len([1, 2])\n`, "src/app.py");

    const index = buildRepositoryIndex({ files: [jsEnv, pyEnv] });
    const jsFmtCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.js" && e.receiver === "fmt" && e.calleeName === "Println"
    );
    assert(jsFmtCall && jsFmtCall.status === "unresolved" && jsFmtCall.apiOrigin === "unresolved");

    const jsStrTrim = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.js" && e.calleeName === "trim"
    );
    assert(jsStrTrim && jsStrTrim.status === "external" && jsStrTrim.apiOrigin === "builtin");

    const pyConsoleCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.py" && e.receiver === "console" && e.calleeName === "log"
    );
    assert(pyConsoleCall && pyConsoleCall.status === "unresolved" && pyConsoleCall.apiOrigin === "unresolved");

    const pyLenCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.py" && e.calleeName === "len"
    );
    assert(pyLenCall && pyLenCall.status === "external" && pyLenCall.apiOrigin === "builtin");
  });

  await test("Classifies stdlib, framework, declared third_party, undeclared unknown, unused declared & CJS re-exports", async () => {
    const pkgJson = JSON.stringify({
      name: "api-svc",
      dependencies: {
        express: "^4.18.2",
        axios: "^1.6.5",
        lodash: "^4.17.21",
      },
    });
    const coreEnv = await analyzeRepoFile(
      `function greet() { return "hello"; }\nmodule.exports = { greet };\n`,
      "src/core.js"
    );
    const reexportEnv = await analyzeRepoFile(
      `module.exports = require("./core");\n`,
      "src/barrel.js"
    );
    const appEnv = await analyzeRepoFile(
      `const fs = require("node:fs");\nconst express = require("express");\nconst axios = require("axios");\nconst rogue = require("rogue-unlisted-pkg");\nconst { greet } = require("./barrel");\n\nfunction handle(req) {\n  fs.readFileSync("a.txt");\n  axios.get("https://example.com");\n  rogue.run();\n  return greet();\n}\n`,
      "src/app.js"
    );

    const pkgEnv = await analyzeRepoFile(pkgJson, "package.json");
    const index = buildRepositoryIndex({
      files: [pkgEnv, coreEnv, reexportEnv, appEnv],
    });

    const edges = index.dependencies.resolvedGraph.edges;
    const fsEdge = edges.find((e) => e.targetModule === "node:fs");
    const expressEdge = edges.find((e) => e.targetModule === "express");
    const axiosEdge = edges.find((e) => e.targetModule === "axios");
    const rogueEdge = edges.find((e) => e.targetModule === "rogue-unlisted-pkg");
    const localEdge = edges.find((e) => e.sourceRelativePath === "src/app.js" && e.targetRelativePath === "src/barrel.js");

    assert(fsEdge && fsEdge.apiOrigin === "stdlib");
    assert(expressEdge && expressEdge.apiOrigin === "framework" && expressEdge.packageRef?.name === "express");
    assert(axiosEdge && axiosEdge.apiOrigin === "third_party" && axiosEdge.packageRef?.declaredVersion === "^1.6.5");
    assert(rogueEdge && rogueEdge.apiOrigin === "unknown" && rogueEdge.manifestStatus === "undeclared");
    assert(localEdge && localEdge.apiOrigin === "project" && localEdge.resolved);

    // CommonJS wildcard re-export call resolved transitively to src/core.js!
    const greetCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.js" && e.calleeName === "greet"
    );
    assert(greetCall && greetCall.status === "resolved" && greetCall.apiOrigin === "project");
    assert.strictEqual(greetCall.targetRelativePath, "src/core.js");

    // External call inherits packageRef & apiOrigin
    const axiosCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/app.js" && e.calleeName === "get" && e.receiver === "axios"
    );
    assert(axiosCall && axiosCall.status === "external" && axiosCall.apiOrigin === "third_party");
    assert.strictEqual(axiosCall.packageRef?.name, "axios");

    // Undeclared import & unused declared dependency diagnostics emitted on ecosystem
    assert(index.ecosystem.diagnostics.some((d) => d.code === "UNDECLARED_EXTERNAL_IMPORT" && d.packageName === "rogue-unlisted-pkg"));
    assert(index.ecosystem.diagnostics.some((d) => d.code === "UNUSED_DECLARED_DEPENDENCY" && d.packageName === "lodash"));

    const axiosMeta = index.ecosystem.packages.find((p) => p.name === "axios");
    assert(axiosMeta && axiosMeta.usedInFiles.includes("src/app.js"));
  });

  await test("Go module prefix & PHP Composer PSR-4 resolve internal cross-file imports locally as apiOrigin=project", async () => {
    const goMod = `module github.com/acme/shop\n\ngo 1.22\n`;
    const goAuth = await analyzeRepoFile(
      `package auth\n\nfunc Verify() bool {\n\treturn true\n}\n`,
      "internal/auth/verify.go"
    );
    const goMain = await analyzeRepoFile(
      `package main\n\nimport (\n\t"fmt"\n\t"github.com/acme/shop/internal/auth"\n)\n\nfunc main() {\n\tfmt.Println(auth.Verify())\n}\n`,
      "cmd/server/main.go"
    );

    const composerJson = JSON.stringify({
      name: "acme/shop",
      autoload: { "psr-4": { "App\\\\": "src/" } },
    });
    const phpHelper = await analyzeRepoFile(
      `<?php\nnamespace App\\Service;\nclass Gate {\n  public static function check() { return true; }\n}\n`,
      "src/Service/Gate.php"
    );
    const phpEntry = await analyzeRepoFile(
      `<?php\nuse App\\Service\\Gate;\nfunction run() {\n  return Gate::check();\n}\n`,
      "index.php"
    );

    const goModEnv = await analyzeRepoFile(goMod, "go.mod");
    const composerEnv = await analyzeRepoFile(composerJson, "composer.json");
    const index = buildRepositoryIndex({
      files: [
        goModEnv,
        goAuth,
        goMain,
        composerEnv,
        phpHelper,
        phpEntry,
      ],
    });

    const goInternalDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "cmd/server/main.go" && e.targetModule === "github.com/acme/shop/internal/auth"
    );
    assert(goInternalDep && goInternalDep.resolved && !goInternalDep.isExternal, "Go module internal import must resolve locally");
    assert.strictEqual(goInternalDep.targetRelativePath, "internal/auth/verify.go");
    assert.strictEqual(goInternalDep.apiOrigin, "project");

    const goFmtDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "cmd/server/main.go" && e.targetModule === "fmt"
    );
    assert(goFmtDep && goFmtDep.apiOrigin === "stdlib");

    const phpDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "index.php" && e.targetRelativePath === "src/Service/Gate.php"
    );
    assert(phpDep && phpDep.resolved && phpDep.apiOrigin === "project");
  });

  await test("Separates build scripts (Package.swift, build.gradle.kts) from application CallGraph and correlates Cargo hyphens", async () => {
    const pkgSwift = `// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(\n  name: "EdgeApp",\n  dependencies: [\n    .package(url: "https://github.com/apple/swift-nio.git", from: "2.60.0")\n  ]\n)\n`;
    const gradleKts = `plugins {\n  kotlin("jvm") version "1.9.22"\n}\nrepositories { mavenCentral() }\ndependencies {\n  implementation("org.springframework.boot:spring-boot-starter-web:3.2.5")\n}\n`;
    const cargoToml = `[package]\nname = "web_api"\nversion = "0.1.0"\n\n[dependencies]\nactix-web = "4.5.1"\n`;
    const rustMain = `use actix_web::web;\nfn handler() {\n  println!("ok");\n}\n`;
    const swiftSrc = `import Foundation\nfunc run() {\n  print("hi")\n}\n`;

    const files = await Promise.all([
      analyzeRepoFile(pkgSwift, "Package.swift"),
      analyzeRepoFile(gradleKts, "build.gradle.kts"),
      analyzeRepoFile(cargoToml, "Cargo.toml"),
      analyzeRepoFile(rustMain, "src/main.rs"),
      analyzeRepoFile(swiftSrc, "Sources/EdgeApp/App.swift"),
    ]);

    const pkgSwiftEnv = files[0];
    const gradleKtsEnv = files[1];
    assert.strictEqual(pkgSwiftEnv.classification.fileCategory, "config");
    assert.strictEqual(pkgSwiftEnv.classification.supportStatus, "manifest");
    assert.strictEqual(gradleKtsEnv.classification.fileCategory, "config");
    assert.strictEqual(gradleKtsEnv.classification.supportStatus, "manifest");

    const index = buildRepositoryIndex({ files });

    // No PackageDescription false UNDECLARED_EXTERNAL_IMPORT or build DSL call-graph pollution
    assert.strictEqual(
      index.ecosystem.diagnostics.some((d) => d.code === "UNDECLARED_EXTERNAL_IMPORT" && d.packageName === "PackageDescription"),
      false,
      "Package.swift must not trigger UNDECLARED_EXTERNAL_IMPORT for PackageDescription"
    );
    assert.strictEqual(
      index.callGraph.edges.some((e) => e.sourceRelativePath === "Package.swift" || e.sourceRelativePath === "build.gradle.kts"),
      false,
      "Build scripts must not pollute application callGraph edges"
    );

    // Rust `actix_web` correlates with Cargo.toml `actix-web`
    const actixEdge = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/main.rs" && e.targetModule === "actix_web::web"
    );
    assert(actixEdge && actixEdge.apiOrigin === "framework" && actixEdge.packageRef?.name === "actix-web");
    const actixPkg = index.ecosystem.packages.find((p) => p.name === "actix-web");
    assert(actixPkg && actixPkg.usedInFiles.includes("src/main.rs"));
  });

  await test("External package matching enforces strict Java/C# boundaries and C/C++ header matching", async () => {
    const pomXml = `<project><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency></dependencies></project>`;
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Dapper" Version="2.1.35" /></ItemGroup></Project>`;
    const vcpkg = JSON.stringify({ name: "native-svc", dependencies: ["openssl", "zlib"] });

    const javaFile = await analyzeRepoFile(
      `import org.apache.commons.lang3.StringUtils;\nimport org.apache.logging.log4j.Logger;\nclass App {}\n`,
      "src/App.java"
    );
    const csFile = await analyzeRepoFile(
      `using Dapper;\nusing DapperExtensions;\nclass Repo {}\n`,
      "src/Repo.cs"
    );
    const cppFile = await analyzeRepoFile(
      `#include <openssl/ssl.h>\n#include <zlib.h>\n#include <zlib2.h>\nint main() { return 0; }\n`,
      "src/main.cpp"
    );

    const files = await Promise.all([
      analyzeRepoFile(pomXml, "pom.xml"),
      analyzeRepoFile(csproj, "App.csproj"),
      analyzeRepoFile(vcpkg, "vcpkg.json"),
    ]);

    const index = buildRepositoryIndex({ files: [...files, javaFile, csFile, cppFile] });
    const edges = index.dependencies.resolvedGraph.edges;

    // Java: org.apache.commons matches exact group; org.apache.logging must stay undeclared (no org.apache.* bleed)
    const commonsEdge = edges.find((e) => e.targetModule === "org.apache.commons.lang3.StringUtils");
    const log4jEdge = edges.find((e) => e.targetModule === "org.apache.logging.log4j.Logger");
    assert(commonsEdge && commonsEdge.manifestStatus === "declared" && commonsEdge.packageRef?.name === "org.apache.commons:commons-lang3");
    assert(log4jEdge && log4jEdge.manifestStatus === "undeclared");

    // C#: Dapper matches; DapperExtensions does not falsely match Dapper prefix
    const dapperEdge = edges.find((e) => e.targetModule === "Dapper");
    const dapperExtEdge = edges.find((e) => e.targetModule === "DapperExtensions");
    assert(dapperEdge && dapperEdge.manifestStatus === "declared" && dapperEdge.packageRef?.name === "Dapper");
    assert(dapperExtEdge && dapperExtEdge.manifestStatus === "undeclared");

    // C/C++: openssl/ssl.h & zlib.h match declared vcpkg packages; zlib2.h stays undeclared
    const sslEdge = edges.find((e) => e.targetModule === "openssl/ssl.h");
    const zlibEdge = edges.find((e) => e.targetModule === "zlib.h");
    const zlib2Edge = edges.find((e) => e.targetModule === "zlib2.h");
    assert(sslEdge && sslEdge.manifestStatus === "declared" && sslEdge.packageRef?.name === "openssl");
    assert(zlibEdge && zlibEdge.manifestStatus === "declared" && zlibEdge.packageRef?.name === "zlib");
    assert(zlib2Edge && zlib2Edge.manifestStatus === "undeclared");
  });

  await finish();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
