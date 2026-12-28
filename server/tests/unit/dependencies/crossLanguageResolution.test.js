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

  finish("Point 2 Results");
}

main();
