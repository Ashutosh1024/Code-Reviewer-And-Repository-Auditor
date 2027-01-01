const assert = require("assert");
const { analyzeCode } = require("../../../src/services/codeAnalyzer");
const { buildRepositoryIndex } = require("../../../src/services/repositoryIndexer");
const { createTestRunner } = require("../../helpers/testRunner");
const { analyzeRepoFile } = require("../../helpers/fixtures");

const { runAsyncTest: test, finish } = createTestRunner("Point 2 Results", { includeStack: true });

function assertAllCallAndDepIdsInInventory(index) {
  const symIds = new Set(index.symbols.items.map((s) => s.id));
  for (const depEdge of index.dependencies.resolvedGraph.edges) {
    for (const rs of depEdge.resolvedSymbols || []) {
      if (rs.resolvedSymbolId) {
        assert(symIds.has(rs.resolvedSymbolId), `resolvedSymbolId '${rs.resolvedSymbolId}' missing from symbolInventory`);
      }
    }
  }
  for (const callEdge of index.callGraph.edges) {
    if (callEdge.callerSymbolId) {
      assert(symIds.has(callEdge.callerSymbolId), `callerSymbolId '${callEdge.callerSymbolId}' missing from symbolInventory`);
    }
    if (callEdge.calleeSymbolId) {
      assert(symIds.has(callEdge.calleeSymbolId), `calleeSymbolId '${callEdge.calleeSymbolId}' missing from symbolInventory`);
    }
  }
}

async function main() {
  console.log("=== Phase 2 Point 2: Dependency Resolution & Call Graph Correctness Tests ===");

  // 1. JS/TS Default, Named Alias, Namespace, Re-exports & Duplicate Edge Prevention
  await test("JS/TS default, alias, namespace, transitive re-exports, local binding & edge deduplication", async () => {
    const coreEnv = await analyzeRepoFile(
      `
export function rawHelper(x) { return x + 1; }
export default function mainEntry() { return 42; }
export class Worker {
  work() { return rawHelper(1); }
}
`,
      "src/core.ts"
    );
    const barrelEnv = await analyzeRepoFile(
      `
export { rawHelper as helper } from "./core";
export * from "./core";
`,
      "src/barrel.ts"
    );
    const consumerEnv = await analyzeRepoFile(
      `
import mainFn from "./core";
import { Worker } from "./core";
import { helper as h } from "./barrel";
import * as coreNs from "./core";

export function runAll() {
  const a = mainFn();
  const b = h(a);
  const w = new Worker();
  w.work();
  return coreNs.rawHelper(b);
}
`,
      "src/consumer.ts"
    );

    const index = buildRepositoryIndex({ files: [coreEnv, barrelEnv, consumerEnv] });
    assertAllCallAndDepIdsInInventory(index);

    // Duplicate edge prevention: consumer.ts has two separate import statements from ./core -> merged into 1 edge
    const coreEdges = index.dependencies.resolvedGraph.edges.filter(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.targetRelativePath === "src/core.ts"
    );
    assert.strictEqual(coreEdges.length, 1, "Multiple imports from ./core must merge into a single deduplicated dependency edge");

    // Barrel re-export resolution: helper resolves transitively to rawHelper in src/core.ts
    const barrelEdge = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.targetRelativePath === "src/barrel.ts"
    );
    assert(barrelEdge && barrelEdge.resolved, "Barrel edge should resolve");
    const helperRes = barrelEdge.resolvedSymbols.find((s) => s.importedName === "helper");
    assert(helperRes && helperRes.status === "resolved");
    assert.strictEqual(helperRes.localName, "h");
    assert.strictEqual(helperRes.resolvedTargetRelativePath, "src/core.ts");

    // Cross-file default call (mainFn -> mainEntry)
    const defaultCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.calleeName === "mainFn"
    );
    assert(defaultCall && defaultCall.status === "resolved");
    assert.strictEqual(defaultCall.targetRelativePath, "src/core.ts");
    assert(defaultCall.calleeSymbolId.includes("mainEntry"));

    // Aliased re-export call (h -> rawHelper in src/core.ts)
    const aliasCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.calleeName === "h"
    );
    assert(aliasCall && aliasCall.status === "resolved");
    assert.strictEqual(aliasCall.targetRelativePath, "src/core.ts");
    assert(aliasCall.calleeSymbolId.includes("rawHelper"));

    // Namespace member call (coreNs.rawHelper -> rawHelper in src/core.ts)
    const nsCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.receiver === "coreNs" && e.calleeName === "rawHelper"
    );
    assert(nsCall && nsCall.status === "resolved");
    assert.strictEqual(nsCall.resolutionMethod, "cross_file_namespace_call");

    // Constructor & local instance method call (w = new Worker(); w.work())
    const ctorCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.isConstructorCall && e.calleeName === "Worker"
    );
    assert(ctorCall && ctorCall.status === "resolved");
    const workCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/consumer.ts" && e.receiver === "w" && e.calleeName === "work"
    );
    assert(workCall && workCall.status === "resolved");
    assert.strictEqual(workCall.resolutionMethod, "local_instance_method");
    assert(workCall.calleeSymbolId.includes("Worker.work"));
  });

  // 2. CommonJS module.exports & destructured alias require()
  await test("CommonJS exports & destructured aliased require bindings resolve cross-file calls", async () => {
    const cjsMod = await analyzeRepoFile(
      `
function internalCompute(v) { return v * 2; }
function ping() { return 1; }
module.exports = { ping, doubled: internalCompute };
`,
      "lib/math.cjs"
    );
    const callerCjs = await analyzeRepoFile(
      `
const { ping, doubled: calcDouble } = require("./math");
function run() {
  return ping() + calcDouble(5);
}
`,
      "lib/app.cjs"
    );

    const index = buildRepositoryIndex({ files: [cjsMod, callerCjs] });
    assertAllCallAndDepIdsInInventory(index);

    const dep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "lib/app.cjs" && e.targetRelativePath === "lib/math.cjs"
    );
    assert(dep && dep.resolved);
    const doubledSym = dep.resolvedSymbols.find((s) => s.importedName === "doubled");
    assert(doubledSym && doubledSym.status === "resolved" && doubledSym.localName === "calcDouble");
    assert(doubledSym.resolvedSymbolId.includes("internalCompute"));

    const aliasedCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "lib/app.cjs" && e.calleeName === "calcDouble"
    );
    assert(aliasedCall && aliasedCall.status === "resolved");
    assert(aliasedCall.calleeSymbolId.includes("internalCompute"));
  });

  // 3. Python Relative & Absolute Imports + Aliases
  await test("Python relative, absolute, and external imports resolve cleanly", async () => {
    const helpersPy = await analyzeRepoFile(
      `
def calc(x):
    return x + 10
`,
      "pkg/utils/helpers.py"
    );
    const absPy = await analyzeRepoFile(
      `
def scale(x):
    return x * 3
`,
      "pkg/math_ops.py"
    );
    const appPy = await analyzeRepoFile(
      `
import os
import pkg.math_ops as m
from ..utils.helpers import calc as c

def execute(v):
    print(os.getcwd())
    return c(v) + m.scale(v)
`,
      "pkg/sub/app.py"
    );

    const index = buildRepositoryIndex({ files: [helpersPy, absPy, appPy] });
    assertAllCallAndDepIdsInInventory(index);

    const relDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "pkg/sub/app.py" && e.targetRelativePath === "pkg/utils/helpers.py"
    );
    assert(relDep && relDep.resolved);
    const calcSym = relDep.resolvedSymbols.find((s) => s.importedName === "calc");
    assert(calcSym && calcSym.status === "resolved" && calcSym.localName === "c");

    const absDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "pkg/sub/app.py" && e.targetRelativePath === "pkg/math_ops.py"
    );
    assert(absDep && absDep.resolved);

    const osDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "pkg/sub/app.py" && e.targetModule === "os"
    );
    assert(osDep && osDep.isExternal === true);

    const cCall = index.callGraph.edges.find((e) => e.sourceRelativePath === "pkg/sub/app.py" && e.calleeName === "c");
    assert(cCall && cCall.status === "resolved" && cCall.targetRelativePath === "pkg/utils/helpers.py");

    const mCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "pkg/sub/app.py" && e.receiver === "m" && e.calleeName === "scale"
    );
    assert(mCall && mCall.status === "resolved" && mCall.targetRelativePath === "pkg/math_ops.py");
  });

  // 4. C/C++ Local Includes vs System Headers & Scoped Calls
  await test("C/C++ quoted local includes, missing headers, system headers, and C++ scoped calls", async () => {
    const hdrC = await analyzeRepoFile(`int addInts(int a, int b) { return a + b; }`, "csrc/local/math.h");
    const mainCpp = await analyzeRepoFile(
      `
#include <vector>
#include "local/math.h"
#include "missing/absent.h"

class Engine {
public:
  int step(int x) { return addInts(x, 1); }
};

int run() {
  return Engine::step(2);
}
`,
      "csrc/main.cpp"
    );

    const index = buildRepositoryIndex({ files: [hdrC, mainCpp] });
    assertAllCallAndDepIdsInInventory(index);

    const stdVec = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "vector");
    assert(stdVec && stdVec.isExternal === true);

    const localHdr = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "local/math.h");
    assert(localHdr && localHdr.resolved && !localHdr.isExternal && localHdr.targetRelativePath === "csrc/local/math.h");

    const missingHdr = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "missing/absent.h");
    assert(missingHdr && !missingHdr.resolved && !missingHdr.isExternal && missingHdr.resolutionError === "MODULE_NOT_FOUND");

    const addCall = index.callGraph.edges.find((e) => e.calleeName === "addInts");
    assert(addCall && addCall.status === "resolved" && addCall.targetRelativePath === "csrc/local/math.h");

    const scopedCall = index.callGraph.edges.find((e) => e.receiver === "Engine" && e.calleeName === "step");
    assert(scopedCall && scopedCall.status === "resolved" && scopedCall.calleeSymbolId.includes("Engine.step"));
  });

  // 5. Rust mod, crate::, super::, std:: & scoped calls
  await test("Rust mod declarations, crate/super imports, and scoped struct calls", async () => {
    const libRs = await analyzeRepoFile(`mod utils;\nmod models;\npub fn boot() {}`, "src/lib.rs");
    const modelsRs = await analyzeRepoFile(
      `
pub struct User {}
impl User {
  pub fn create() {}
}
`,
      "src/models/mod.rs"
    );
    const utilsRs = await analyzeRepoFile(
      `
use std::collections::HashMap;
use super::models::User;
use crate::lib::boot;

pub fn init_user() {
  User::create();
  boot();
}
`,
      "src/utils.rs"
    );

    const index = buildRepositoryIndex({ files: [libRs, modelsRs, utilsRs] });
    assertAllCallAndDepIdsInInventory(index);

    const modUtils = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/lib.rs" && e.targetRelativePath === "src/utils.rs"
    );
    assert(modUtils && modUtils.resolved);

    const modModels = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/lib.rs" && e.targetRelativePath === "src/models/mod.rs"
    );
    assert(modModels && modModels.resolved);

    const superUse = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils.rs" && e.targetRelativePath === "src/models/mod.rs"
    );
    assert(superUse && superUse.resolved);

    const stdUse = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils.rs" && e.targetModule === "std::collections::HashMap"
    );
    assert(stdUse && stdUse.isExternal === true);

    const userCreateCall = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils.rs" && e.receiver === "User" && e.calleeName === "create"
    );
    assert(userCreateCall && userCreateCall.status === "resolved" && userCreateCall.targetRelativePath === "src/models/mod.rs");
  });

  // 6. Java & Kotlin Package Imports + Constructors & Method Calls
  await test("Java and Kotlin package imports, aliases, constructors, and methods resolve cleanly", async () => {
    const helperJava = await analyzeRepoFile(
      `
package com.app.utils;
public class Helper {
  public void help() {}
}
`,
      "src/main/java/com/app/utils/Helper.java"
    );
    const serviceKt = await analyzeRepoFile(
      `
package com.app.core
import com.app.utils.Helper as H
import kotlin.collections.List

class CoreService {
  fun start() {
    val h = H()
    h.help()
  }
}
`,
      "src/main/kotlin/com/app/core/CoreService.kt"
    );

    const index = buildRepositoryIndex({ files: [helperJava, serviceKt] });
    assertAllCallAndDepIdsInInventory(index);

    const pkgDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath.endsWith("CoreService.kt") && e.targetRelativePath.endsWith("Helper.java")
    );
    assert(pkgDep && pkgDep.resolved, "Kotlin import of Java class by package should resolve");
    assert(pkgDep.resolvedSymbols.some((s) => s.localName === "H" && s.status === "resolved"));

    const hCall = index.callGraph.edges.find((e) => e.calleeName === "H");
    assert(hCall && hCall.status === "resolved");

    const helpCall = index.callGraph.edges.find((e) => e.receiver === "h" && e.calleeName === "help");
    assert(helpCall && helpCall.status === "resolved" && helpCall.calleeSymbolId.includes("Helper.help"));
  });

  // 7. Go Package Imports + Alias vs Stdlib
  await test("Go local package directory imports resolve while stdlib stays external", async () => {
    const authGo = await analyzeRepoFile(
      `
package auth
func Verify() bool { return true }
`,
      "internal/auth/auth.go"
    );
    const mainGo = await analyzeRepoFile(
      `
package main
import (
  "fmt"
  a "myrepo/internal/auth"
)
func main() {
  fmt.Println("ok")
  a.Verify()
}
`,
      "cmd/main.go"
    );

    const index = buildRepositoryIndex({ files: [authGo, mainGo] });
    assertAllCallAndDepIdsInInventory(index);

    const fmtDep = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "fmt");
    assert(fmtDep && fmtDep.isExternal === true);

    const authDep = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "myrepo/internal/auth");
    assert(authDep && authDep.resolved && !authDep.isExternal && authDep.targetRelativePath === "internal/auth/auth.go");

    const verifyCall = index.callGraph.edges.find((e) => e.receiver === "a" && e.calleeName === "Verify");
    assert(verifyCall && verifyCall.status === "resolved" && verifyCall.targetRelativePath === "internal/auth/auth.go");

    const fmtCall = index.callGraph.edges.find((e) => e.receiver === "fmt" && e.calleeName === "Println");
    assert(fmtCall && fmtCall.status === "external");
  });

  // 8. PHP Namespace, Use Alias, __DIR__ Require, Constructor & Scoped Calls
  await test("PHP namespace use aliases, __DIR__ require_once, constructors, and static calls", async () => {
    const helperPhp = await analyzeRepoFile(
      `<?php
namespace App\\Utils;
class Helper {
  public static function boot() {}
  public function run() {}
}
`,
      "app/Utils/Helper.php"
    );
    const incPhp = await analyzeRepoFile(
      `<?php
function incInit() {}
`,
      "app/inc.php"
    );
    const ctrlPhp = await analyzeRepoFile(
      `<?php
namespace App\\Http;
use App\\Utils\\Helper as H;
require_once __DIR__ . '/inc.php';

class Controller {
  public function index() {
    incInit();
    H::boot();
    $h = new H();
    $h->run();
  }
}
`,
      "app/Controller.php"
    );

    const index = buildRepositoryIndex({ files: [helperPhp, incPhp, ctrlPhp] });
    assertAllCallAndDepIdsInInventory(index);

    const useDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "app/Controller.php" && e.targetRelativePath === "app/Utils/Helper.php"
    );
    assert(useDep && useDep.resolved);

    const reqDep = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "app/Controller.php" && e.targetRelativePath === "app/inc.php"
    );
    assert(reqDep && reqDep.resolved);

    const bootCall = index.callGraph.edges.find((e) => e.receiver === "H" && e.calleeName === "boot");
    assert(bootCall && bootCall.status === "resolved" && bootCall.calleeSymbolId.includes("Helper.boot"));

    const ctorCall = index.callGraph.edges.find((e) => e.isConstructorCall && e.calleeName === "H");
    assert(ctorCall && ctorCall.status === "resolved");

    const runCall = index.callGraph.edges.find((e) => e.receiver === "$h" && e.calleeName === "run");
    assert(runCall && runCall.status === "resolved" && runCall.calleeSymbolId.includes("Helper.run"));
  });

  // 9. C# & Swift Package / Module Imports
  await test("C# using directives & Swift module imports resolve local types while stdlib remains external", async () => {
    const csUtil = await analyzeRepoFile(
      `
namespace App.Utils {
  public class Validator {
    public void Check() {}
  }
}
`,
      "dotnet/Utils/Validator.cs"
    );
    const csApp = await analyzeRepoFile(
      `
using System;
using V = App.Utils.Validator;
namespace App.Core {
  public class AppRunner {
    public void Run() {
      var v = new V();
    }
  }
}
`,
      "dotnet/Core/AppRunner.cs"
    );
    const swiftMod = await analyzeRepoFile(
      `
class TokenStore {
  func read() {}
}
`,
      "CoreKit/TokenStore.swift"
    );
    const swiftMain = await analyzeRepoFile(
      `
import Foundation
import CoreKit
func startApp() {
  let s = TokenStore()
  s.read()
}
`,
      "App/Main.swift"
    );

    const index = buildRepositoryIndex({ files: [csUtil, csApp, swiftMod, swiftMain] });
    assertAllCallAndDepIdsInInventory(index);

    const sysUsing = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "System");
    assert(sysUsing && sysUsing.isExternal === true);

    const valUsing = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "dotnet/Core/AppRunner.cs" && e.targetRelativePath === "dotnet/Utils/Validator.cs"
    );
    assert(valUsing && valUsing.resolved);

    const foundImp = index.dependencies.resolvedGraph.edges.find((e) => e.targetModule === "Foundation");
    assert(foundImp && foundImp.isExternal === true);

    const coreSwiftImp = index.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "App/Main.swift" && e.targetRelativePath === "CoreKit/TokenStore.swift"
    );
    assert(coreSwiftImp && coreSwiftImp.resolved);

    const swiftRead = index.callGraph.edges.find(
      (e) => e.sourceRelativePath === "App/Main.swift" && e.receiver === "s" && e.calleeName === "read"
    );
    assert(swiftRead && swiftRead.status === "resolved" && swiftRead.calleeSymbolId.includes("TokenStore.read"));
  });

  // 10. Direct & Mutual Recursion, Edge Deduplication, Unresolved & Ambiguous Safety
  await test("Direct recursion, mutual recursion, cycle deduplication, ambiguous & unresolved safety", async () => {
    const recCode = await analyzeRepoFile(
      `
export function fact(n) {
  if (n <= 1) return 1;
  return n * fact(n - 1);
}
export function even(n) {
  if (n === 0) return true;
  return odd(n - 1);
}
export function odd(n) {
  if (n === 0) return false;
  return even(n - 1);
}
export function caller(dynObj) {
  dynObj.compute();
  return dupTarget();
}
`,
      "src/rec.js"
    );
    const dupA = await analyzeRepoFile(`export function dupTarget() { return 1; }`, "src/dupA.js");
    const dupB = await analyzeRepoFile(`export function dupTarget() { return 2; }`, "src/dupB.js");

    const index = buildRepositoryIndex({ files: [recCode, dupA, dupB] });
    assertAllCallAndDepIdsInInventory(index);

    // Direct recursion [fact, fact]
    const directCycle = index.callGraph.recursiveCycles.find(
      (c) => c.length === 2 && c[0].includes("fact") && c[1] === c[0]
    );
    assert(directCycle, "Direct self-recursion cycle missing");

    // Mutual recursion [even, odd, even] (no rotated duplicate!)
    const mutualCycles = index.callGraph.recursiveCycles.filter(
      (c) => c.some((id) => id.includes("even")) && c.some((id) => id.includes("odd"))
    );
    assert.strictEqual(mutualCycles.length, 1, "Mutual recursion cycle should appear exactly once without rotated duplicates");

    // Dynamic member call stays unresolved
    const dynCall = index.callGraph.edges.find((e) => e.receiver === "dynObj" && e.calleeName === "compute");
    assert(dynCall && dynCall.status === "unresolved" && dynCall.calleeSymbolId === null);

    // Unimported global call matching multiple candidates is ambiguous
    const ambigCall = index.callGraph.edges.find((e) => e.calleeName === "dupTarget");
    assert(ambigCall && ambigCall.status === "ambiguous" && ambigCall.calleeSymbolId === null);

    // Call graph edge deduplication: injecting duplicate call entry at same line produces 1 edge
    const { buildRepositoryCallGraph } = require("../../../src/services/callGraphService");
    const recFile = index.inventory.files.find((f) => f.identity.relativePath === "src/rec.js");
    const dupEnvelope = { ...recFile.envelope, calls: [...recFile.envelope.calls, { ...recFile.envelope.calls[0] }] };
    const dedupGraph = buildRepositoryCallGraph({
      files: [{ ...recFile, envelope: dupEnvelope }],
      symbolInventory: index.symbols.items,
      resolvedGraph: index.dependencies.resolvedGraph,
    });
    const recOnlyCount = buildRepositoryCallGraph({
      files: [recFile],
      symbolInventory: index.symbols.items,
      resolvedGraph: index.dependencies.resolvedGraph,
    }).edges.length;
    assert.strictEqual(dedupGraph.edges.length, recOnlyCount, "Duplicate call site entries on the same line must be deduplicated");
  });

  // 11. Phase 2 Task 2.1 Cross-Language Resolution Regressions
  await test("Go external package does not collide with local suffix; Python/Rust/PHP edge fixes hold", async () => {
    const goMod = await analyzeRepoFile(`module github.com/acme/shop\n\ngo 1.22\n`, "go.mod");
    const localErrGo = await analyzeRepoFile(`package errors\nfunc LocalWrap() {}\n`, "internal/errors/err.go");
    const mainGo = await analyzeRepoFile(
      `package main\nimport "github.com/pkg/errors"\nfunc main() { errors.Wrap() }\n`,
      "cmd/main.go"
    );

    const pyInit = await analyzeRepoFile(``, "pkg/__init__.py");
    const pySubmod = await analyzeRepoFile(`def sub_helper():\n    return 1\n`, "pkg/submod.py");
    const pyApp = await analyzeRepoFile(`from . import submod\n`, "pkg/app.py");

    const rsFoo = await analyzeRepoFile(`use self::sub::Item;\n`, "src/foo.rs");
    const rsSub = await analyzeRepoFile(`pub struct Item {}\n`, "src/foo/sub.rs");

    const otherPhp = await analyzeRepoFile(`<?php\nnamespace Other;\nclass User {}\n`, "src/MyApp/User.php");
    const callerPhp = await analyzeRepoFile(
      `<?php\nuse App\\User;\nrequire 'sub/../../../outside/secret.php';\n`,
      "src/app.php"
    );

    const index = buildRepositoryIndex({
      files: [goMod, localErrGo, mainGo, pyInit, pySubmod, pyApp, rsFoo, rsSub, otherPhp, callerPhp],
    });
    assertAllCallAndDepIdsInInventory(index);
    const edges = index.dependencies.resolvedGraph.edges;

    // 1) Go external "github.com/pkg/errors" must stay external despite internal/errors/err.go
    const goPkgErr = edges.find((e) => e.sourceRelativePath === "cmd/main.go" && e.targetModule === "github.com/pkg/errors");
    assert(goPkgErr && goPkgErr.isExternal === true && goPkgErr.targetRelativePath === null);

    // 2) Python `from . import submod` must resolve pkg/submod.py cleanly without UNRESOLVED_SYMBOL noise
    const pyRel = edges.find((e) => e.sourceRelativePath === "pkg/app.py" && e.targetModule === ".");
    assert(pyRel && pyRel.resolved && pyRel.targetRelativePath === "pkg/submod.py");
    assert.strictEqual(
      pyRel.resolvedSymbols.some((s) => s.status === "unresolved"),
      false,
      "from . import submod must not emit unresolved symbol warnings for '.' or 'submod'"
    );
    assert(pyRel.resolvedSymbols.some((s) => s.importedName === "submod" && s.status === "namespace"));

    // 3) Rust `use self::sub::Item` in non-mod.rs file src/foo.rs resolves src/foo/sub.rs
    const rsSelf = edges.find((e) => e.sourceRelativePath === "src/foo.rs" && e.targetModule === "self::sub::Item");
    assert(rsSelf && rsSelf.resolved && rsSelf.targetRelativePath === "src/foo/sub.rs");
    assert(rsSelf.resolvedSymbols.some((s) => s.importedName === "Item" && s.status === "resolved"));

    // 4) PHP `use App\User` must not falsely match `src/MyApp/User.php` across missing '/' boundary
    const phpUse = edges.find((e) => e.sourceRelativePath === "src/app.php" && e.targetModule === "App\\User");
    assert(phpUse && phpUse.isExternal === true && phpUse.targetRelativePath === null);

    // 5) PHP bare `require 'sub/../../../outside/secret.php'` must reject repo-root traversal
    const phpTrav = edges.find(
      (e) => e.sourceRelativePath === "src/app.php" && e.targetModule === "sub/../../../outside/secret.php"
    );
    assert(phpTrav && !phpTrav.resolved && phpTrav.resolutionError === "PATH_TRAVERSAL_OUTSIDE_REPOSITORY");

    // 6) Ambiguous multi-candidate Java suffix match reports AMBIGUOUS_MODULE rather than picking first match silently
    const javaModA = await analyzeRepoFile(`public class Dup {}\n`, "modA/sub/Dup.java");
    const javaModB = await analyzeRepoFile(`public class Dup {}\n`, "modB/sub/Dup.java");
    const javaCaller = await analyzeRepoFile(`import sub.Dup;\npublic class Main {}\n`, "Main.java");
    const ambigIndex = buildRepositoryIndex({ files: [javaModA, javaModB, javaCaller] });
    const ambigDep = ambigIndex.dependencies.resolvedGraph.edges.find(
      (e) => e.sourceRelativePath === "Main.java" && e.targetModule === "sub.Dup"
    );
    assert(ambigDep && !ambigDep.resolved && ambigDep.resolutionError === "AMBIGUOUS_MODULE");
  });

  // 12. Phase 2 Task 2.2 Overload Resolution & Cross-Language Method Collision Regressions
  await test("Overloaded Java/C++/C# methods resolve by arity/types while genuine ties stay ambiguous", async () => {
    const overloadJava = await analyzeRepoFile(
      `
public class OverloadJava {
  public void log(int a) {}
  public void log(String s) {}
  public void log(int a, int b) {}
  public void run(Object unknownVal) {
    this.log("hi");
    this.log(1, 2);
    this.log(unknownVal);
  }
}
`,
      "src/OverloadJava.java"
    );
    const overloadCs = await analyzeRepoFile(
      `
namespace App {
  public class OverloadCs {
    public void Send(string s) {}
    public void Send(int code, string msg) {}
    public void Exec() {
      this.Send("ok");
      this.Send(200, "ok");
    }
  }
}
`,
      "src/OverloadCs.cs"
    );
    const overloadCpp = await analyzeRepoFile(
      `
class OverloadCpp {
public:
  void emit(int x) {}
  void emit(int x, int y) {}
  void run() {
    this->emit(1);
    this->emit(1, 2);
  }
};
`,
      "src/OverloadCpp.cpp"
    );

    const index = buildRepositoryIndex({ files: [overloadJava, overloadCs, overloadCpp] });
    assertAllCallAndDepIdsInInventory(index);

    const javaEdges = index.callGraph.edges.filter((e) => e.sourceRelativePath === "src/OverloadJava.java");
    const jStr = javaEdges.find((e) => e.line === 7);
    const jTwo = javaEdges.find((e) => e.line === 8);
    const jAmb = javaEdges.find((e) => e.line === 9);
    assert(jStr && jStr.status === "resolved" && jStr.calleeSymbolId.endsWith("@L4"));
    assert(jTwo && jTwo.status === "resolved" && jTwo.calleeSymbolId.endsWith("@L5"));
    assert(jAmb && jAmb.status === "ambiguous" && jAmb.resolutionMethod === "ambiguous_overload");

    const csEdges = index.callGraph.edges.filter((e) => e.sourceRelativePath === "src/OverloadCs.cs");
    const cs1 = csEdges.find((e) => e.line === 7);
    const cs2 = csEdges.find((e) => e.line === 8);
    assert(cs1 && cs1.status === "resolved" && cs1.calleeSymbolId.endsWith("@L4"));
    assert(cs2 && cs2.status === "resolved" && cs2.calleeSymbolId.endsWith("@L5"));

    const cppEdges = index.callGraph.edges.filter((e) => e.sourceRelativePath === "src/OverloadCpp.cpp");
    const cpp1 = cppEdges.find((e) => e.line === 7);
    const cpp2 = cppEdges.find((e) => e.line === 8);
    assert(cpp1 && cpp1.status === "resolved" && cpp1.calleeSymbolId.endsWith("@L4"));
    assert(cpp2 && cpp2.status === "resolved" && cpp2.calleeSymbolId.endsWith("@L5"));
  });

  // 13. Phase 2 Task 2.3 Cross-Language Inheritance, Receiver Bindings & Stale Reassignment Regressions
  await test("Inheritance hierarchy, non-JS stale reassignment, C#/Rust/Go/C++ receivers & header/source split", async () => {
    const pyCode = await analyzeRepoFile(
      `
class BasePy:
  def greet(self): return 1
class SubPy(BasePy):
  def run(self):
    self.greet()
    super().greet()
def stale_check():
  u = BasePy()
  u.greet()
  u = fetch_unknown()
  u.greet()
`,
      "src/py_oo.py"
    );
    const javaCode = await analyzeRepoFile(
      `
class BaseJ { void ok() {} }
class SubJ extends BaseJ { void run() { super.ok(); } }
`,
      "src/SubJ.java"
    );
    const csCode = await analyzeRepoFile(
      `
class BaseCs { public void Check() {} }
class SubCs : BaseCs {
  public void Run() {
    base.Check();
    var v = new BaseCs();
    v.Check();
  }
}
`,
      "src/SubCs.cs"
    );
    const ktCode = await analyzeRepoFile(
      `open class BaseKt { fun ping() {} }\nclass SubKt : BaseKt() { fun go() { super.ping() } }\n`,
      "src/SubKt.kt"
    );
    const phpCode = await analyzeRepoFile(
      `<?php\nclass BasePhp { public function ping() {} }\nclass SubPhp extends BasePhp { public function go() { parent::ping(); } }\n`,
      "src/SubPhp.php"
    );
    const swiftCode = await analyzeRepoFile(
      `class BaseSw { func ping() {} }\nclass SubSw: BaseSw { func go() { super.ping() } }\n`,
      "src/SubSw.swift"
    );
    const goCode = await analyzeRepoFile(
      `
package main
type Account struct {}
func (a *Account) Validate() {}
func (a *Account) Save() { a.Validate() }
func main() {
  acc := Account{}
  acc.Save()
}
`,
      "src/account.go"
    );
    const rsCode = await analyzeRepoFile(
      `
pub struct Session {}
impl Session {
  pub fn create() -> Self { Session {} }
  pub fn save(&self) {}
}
fn run_rs() {
  let s = Session::create();
  s.save();
  let mut s2 = Session {};
  s2 = unknown_call();
  s2.save();
}
`,
      "src/session.rs"
    );
    const cppHdr = await analyzeRepoFile(
      `class BaseCpp { public: void boot() {} };\nclass Engine : public BaseCpp { public: void helper() {} void step(); };\n`,
      "src/engine.hpp"
    );
    const cppSrc = await analyzeRepoFile(
      `
#include "engine.hpp"
void Engine::step() {
  this->helper();
  this->boot();
}
void run_cpp() {
  Engine* e = new Engine();
  e->step();
  Engine e2;
  e2.helper();
}
`,
      "src/engine.cpp"
    );

    const index = buildRepositoryIndex({
      files: [pyCode, javaCode, csCode, ktCode, phpCode, swiftCode, goCode, rsCode, cppHdr, cppSrc],
    });
    assertAllCallAndDepIdsInInventory(index);

    // Go & Rust remain free of classical extends
    const goAccSym = index.symbols.items.find((s) => s.relativePath === "src/account.go" && s.name === "Account");
    const rsSessSym = index.symbols.items.find((s) => s.relativePath === "src/session.rs" && s.name === "Session");
    assert(goAccSym && !goAccSym.extends && rsSessSym && !rsSessSym.extends);

    // Python inherited + super + non-JS stale reassignment invalidation
    const pySelf = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/py_oo.py" && e.line === 6);
    const pySuper = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/py_oo.py" && e.line === 7);
    const pyValid = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/py_oo.py" && e.line === 10);
    const pyStale = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/py_oo.py" && e.line === 12);
    assert(pySelf && pySelf.status === "resolved" && pySelf.calleeSymbolId.includes("BasePy.greet"));
    assert(pySuper && pySuper.status === "resolved" && pySuper.calleeSymbolId.includes("BasePy.greet"));
    assert(pyValid && pyValid.status === "resolved" && pyValid.calleeSymbolId.includes("BasePy.greet"));
    assert(pyStale && pyStale.status === "unresolved", "Non-JS reassigned variable must not keep stale class binding");

    // Java, C# (incl. equals_value_clause var v = new BaseCs()), Kotlin, PHP, Swift super/base/parent
    assert(index.callGraph.edges.some((e) => e.sourceRelativePath === "src/SubJ.java" && e.receiver === "super" && e.status === "resolved"));
    const csVarCall = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/SubCs.cs" && e.receiver === "v" && e.calleeName === "Check");
    const csBaseCall = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/SubCs.cs" && e.receiver === "base" && e.calleeName === "Check");
    assert(csVarCall && csVarCall.status === "resolved" && csBaseCall && csBaseCall.status === "resolved");
    assert(index.callGraph.edges.some((e) => e.sourceRelativePath === "src/SubKt.kt" && e.receiver === "super" && e.status === "resolved"));
    assert(index.callGraph.edges.some((e) => e.sourceRelativePath === "src/SubPhp.php" && e.receiver === "parent" && e.status === "resolved"));
    assert(index.callGraph.edges.some((e) => e.sourceRelativePath === "src/SubSw.swift" && e.receiver === "super" && e.status === "resolved"));

    // Go method receiver & struct literal
    const goVal = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/account.go" && e.callerName === "Account.Save" && e.calleeName === "Validate");
    const goSave = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/account.go" && e.callerName === "main" && e.calleeName === "Save");
    assert(goVal && goVal.status === "resolved" && goSave && goSave.status === "resolved");

    // Rust let_declaration factory & struct literal invalidation
    const rsValid = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/session.rs" && e.receiver === "s" && e.calleeName === "save");
    const rsStale = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/session.rs" && e.receiver === "s2" && e.calleeName === "save");
    assert(rsValid && rsValid.status === "resolved" && rsStale && rsStale.status === "unresolved");

    // C++ out-of-line method, header inheritance, init_declarator new Engine(), and stack declaration Engine e2
    const cppThisHelper = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/engine.cpp" && e.receiver === "this" && e.calleeName === "helper");
    const cppThisBoot = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/engine.cpp" && e.receiver === "this" && e.calleeName === "boot");
    const cppPtrStep = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/engine.cpp" && e.receiver === "e" && e.calleeName === "step");
    const cppStackHelper = index.callGraph.edges.find((e) => e.sourceRelativePath === "src/engine.cpp" && e.receiver === "e2" && e.calleeName === "helper");
    assert(cppThisHelper && cppThisHelper.status === "resolved");
    assert(cppThisBoot && cppThisBoot.status === "resolved");
    assert(cppPtrStep && cppPtrStep.status === "resolved");
    assert(cppStackHelper && cppStackHelper.status === "resolved");
  });

  finish("Point 2 Results");
}

main();
