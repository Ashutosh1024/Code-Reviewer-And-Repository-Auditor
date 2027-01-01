/**
 * @file test_step8_call_graph.js
 * Comprehensive automated test suite for Step 8: Function Call Graph & Call Relationships.
 * 
 * Verifies:
 * 1. Same-file function calls (caller -> callee in same file)
 * 2. Cross-file imported function calls (caller -> imported function -> target file symbol ID)
 * 3. Method calls (same-instance `this.method()` or receiver target)
 * 4. Nested calls (function A calls function B which calls function C)
 * 5. Recursive functions (function calls itself)
 * 6. Circular call chains (cycle detection in function call graph)
 * 7. External library calls (e.g. `jwt.sign()`, `console.log()`)
 * 8. Unresolved calls (callee not found or receiver dynamically untyped)
 * 9. Ambiguous calls (multiple functions with identical name across repo)
 * 10. Exact source location preservation on call sites
 * 11. Call graph statistics (total, resolved, unresolved, external, ambiguous, cycles)
 */

const assert = require("assert");
const path = require("path");

const basePath = path.resolve(__dirname, "../../../src");
const { analyzeCode } = require(path.join(basePath, "services/codeAnalyzer"));
const { buildRepositoryIndex } = require(path.join(basePath, "services/repositoryIndexer"));
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: it, finish } = createTestRunner("STEP 8 TESTS", { indent: "" });

async function runTests() {
  console.log("=== RUNNING STEP 8: FUNCTION CALL GRAPH TESTS ===\n");

  // Fixture A: mathUtils.ts (Library file exporting functions)
  const mathCode = `
export function add(a: number, b: number): number {
  return a + b;
}

export function multiply(a: number, b: number): number {
  return a * b;
}
`;
  const mathEnv = await analyzeCode({
    filename: "mathUtils.ts",
    extension: ".ts",
    content: mathCode,
    relativePath: "src/utils/mathUtils.ts",
  });

  // Fixture B: calculator.ts
  // Tests:
  // - Cross-file call to imported `add`
  // - Same-file direct call to `internalHelper`
  // - Method call on `this.compute()`
  // - Recursive function call (`factorial` calling `factorial`)
  // - External call (`console.log`)
  // - Unresolved call (`unknownGlobalFunction()`)
  const calcCode = `
import { add } from "./mathUtils";

function internalHelper(x: number) {
  return x * 2;
}

export function factorial(n: number): number {
  if (n <= 1) return 1;
  return n * factorial(n - 1);
}

export class Calculator {
  public compute(val: number): number {
    const sum = add(val, 10);
    const doubled = internalHelper(sum);
    console.log("doubled", doubled);
    unknownGlobalFunction();
    return this.finish(doubled);
  }

  public finish(res: number): number {
    return res;
  }
}
`;
  const calcEnv = await analyzeCode({
    filename: "calculator.ts",
    extension: ".ts",
    content: calcCode,
    relativePath: "src/utils/calculator.ts",
  });

  // Fixture C & D: Circular call chain across files
  // ping.ts: ping() calls pong()
  // pong.ts: pong() calls ping()
  const pingCode = `
import { pong } from "./pong";

export function ping(n: number) {
  if (n > 0) pong(n - 1);
}
`;
  const pongCode = `
import { ping } from "./ping";

export function pong(n: number) {
  if (n > 0) ping(n - 1);
}
`;
  const pingEnv = await analyzeCode({
    filename: "ping.ts",
    extension: ".ts",
    content: pingCode,
    relativePath: "src/cycles/ping.ts",
  });
  const pongEnv = await analyzeCode({
    filename: "pong.ts",
    extension: ".ts",
    content: pongCode,
    relativePath: "src/cycles/pong.ts",
  });

  // Fixture E & F: Ambiguous function name test
  // fileOne.ts defines `ambiguousFunc()`
  // fileTwo.ts defines `ambiguousFunc()`
  // caller.ts calls `ambiguousFunc()` without importing either
  const fileOneCode = `export function ambiguousFunc() { return 1; }`;
  const fileTwoCode = `export function ambiguousFunc() { return 2; }`;
  const callerCode = `
function testCaller() {
  ambiguousFunc();
}
`;
  const fileOneEnv = await analyzeCode({
    filename: "fileOne.ts",
    extension: ".ts",
    content: fileOneCode,
    relativePath: "src/ambiguous/fileOne.ts",
  });
  const fileTwoEnv = await analyzeCode({
    filename: "fileTwo.ts",
    extension: ".ts",
    content: fileTwoCode,
    relativePath: "src/ambiguous/fileTwo.ts",
  });
  const callerEnv = await analyzeCode({
    filename: "caller.ts",
    extension: ".ts",
    content: callerCode,
    relativePath: "src/ambiguous/caller.ts",
  });

  // Build repository index
  const repoIndex = buildRepositoryIndex({
    repositoryId: "callgraph-repo",
    files: [mathEnv, calcEnv, pingEnv, pongEnv, fileOneEnv, fileTwoEnv, callerEnv],
  });

  const callGraph = repoIndex.callGraph;

  it("Call graph is populated in RepositoryIndex", () => {
    assert(callGraph !== null && callGraph !== undefined);
    assert.strictEqual(callGraph.schemaVersion, "1.0.0");
    assert(Array.isArray(callGraph.edges));
    assert(callGraph.stats.totalCalls > 0);
  });

  // --- 1. SAME-FILE FUNCTION CALL ---
  it("Resolves same-file function call (compute -> internalHelper)", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.calleeName === "internalHelper"
    );
    assert(edge !== undefined, "internalHelper call edge missing");
    assert.strictEqual(edge.status, "resolved");
    assert.strictEqual(edge.resolutionMethod, "same_file_declaration");
    assert.strictEqual(edge.targetRelativePath, "src/utils/calculator.ts");
    assert(edge.calleeSymbolId !== null);
    assert(edge.calleeSymbolId.includes("internalHelper"));
    assert(edge.location.startLine >= 14);
  });

  // --- 2. CROSS-FILE IMPORTED FUNCTION CALL ---
  it("Resolves cross-file imported function call (compute -> add in mathUtils.ts)", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.calleeName === "add"
    );
    assert(edge !== undefined, "add call edge missing");
    assert.strictEqual(edge.status, "resolved");
    assert.strictEqual(edge.resolutionMethod, "cross_file_import");
    assert.strictEqual(edge.targetRelativePath, "src/utils/mathUtils.ts");
    assert(edge.calleeSymbolId.includes("add"));
  });

  // --- 3. SAME-CLASS METHOD CALL ---
  it("Resolves same-class method call (this.finish)", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.calleeName === "finish"
    );
    assert(edge !== undefined, "finish method call missing");
    assert.strictEqual(edge.status, "resolved");
    assert.strictEqual(edge.isMemberCall, true);
    assert.strictEqual(edge.receiver, "this");
    assert.strictEqual(edge.resolutionMethod, "same_class_method");
    assert(edge.calleeSymbolId.includes("finish"));
  });

  // --- 4. RECURSIVE FUNCTION CALL ---
  it("Resolves recursive self-call (factorial -> factorial)", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.callerName === "factorial" && e.calleeName === "factorial"
    );
    assert(edge !== undefined, "factorial recursive call missing");
    assert.strictEqual(edge.status, "resolved");
    assert.strictEqual(edge.resolutionMethod, "same_file_declaration");
    assert(edge.calleeSymbolId.includes("factorial"));
  });

  // --- 5. EXTERNAL LIBRARY / GLOBAL CALL ---
  it("Identifies external / global calls (console.log)", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.calleeName === "log" && e.receiver === "console"
    );
    assert(edge !== undefined, "console.log call edge missing");
    assert.strictEqual(edge.status, "external");
    assert.strictEqual(edge.resolutionMethod, "external_library_call");
  });

  // --- 6. UNRESOLVED CALL ---
  it("Flags unknown function as unresolved without guessing", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/utils/calculator.ts" && e.calleeName === "unknownGlobalFunction"
    );
    assert(edge !== undefined, "unknownGlobalFunction edge missing");
    assert.strictEqual(edge.status, "unresolved");
    assert.strictEqual(edge.calleeSymbolId, null);
  });

  // --- 7. AMBIGUOUS CALL ---
  it("Flags unimported calls with multiple global matches as ambiguous", () => {
    const edge = callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/ambiguous/caller.ts" && e.calleeName === "ambiguousFunc"
    );
    assert(edge !== undefined, "ambiguousFunc edge missing");
    assert.strictEqual(edge.status, "ambiguous");
    assert.strictEqual(edge.calleeSymbolId, null);
    assert.strictEqual(edge.resolutionMethod, "multiple_global_candidates");
  });

  // --- 8. CIRCULAR CALL CHAINS ---
  it("Detects circular function call chains (ping <-> pong)", () => {
    assert(callGraph.recursiveCycles.length > 0, "No recursive cycles detected");
    const hasCycle = callGraph.recursiveCycles.some(
      (cycle) => cycle.some((s) => s.includes("ping")) && cycle.some((s) => s.includes("pong"))
    );
    assert.strictEqual(hasCycle, true, "ping-pong cycle missing");
  });

  // --- 9. STATS SUMMARY ---
  it("Accurately calculates call graph summary statistics", () => {
    const stats = callGraph.stats;
    assert(stats.totalCalls >= 7);
    assert(stats.resolvedCalls >= 4);
    assert(stats.externalCalls >= 1);
    assert(stats.unresolvedCalls >= 1);
    assert(stats.ambiguousCalls >= 1);
    assert(stats.recursiveCyclesCount >= 1);
  });

  // --- 10. BUILT-IN GLOBALS, CHAINED STRING METHODS & UNTYPED PARAMETERS ---
  const builtinChainEnv = await analyzeCode({
    filename: "builtins.js",
    extension: ".js",
    content: `
function getUser() { return {}; }

function formatData(name, values) {
  const s = String(name);
  const d = new Date();
  const trimmed = String(name).trim();
  const lower = String(name).trim().toLowerCase();
  const lit = "hello".toUpperCase();
  const tpl = \`hi \${name}\`.slice(0, 2);
  const custom = getUser().customMethod();
  return values.reduce((a, b) => a + b, 0);
}
`,
    relativePath: "src/builtins/builtins.js",
  });

  const errorsModuleEnv = await analyzeCode({
    filename: "errors.js",
    extension: ".js",
    content: `
export class Error {
  constructor(msg) { this.msg = msg; }
}
`,
    relativePath: "src/builtins/errors.js",
  });

  const shadowEnv = await analyzeCode({
    filename: "shadow.js",
    extension: ".js",
    content: `
import { Error } from "./errors";

function String(val) {
  return { customWrap: () => val };
}

function runShadowed(x) {
  const localStr = String(x);
  const importedErr = new Error("boom");
  return [localStr, importedErr];
}
`,
    relativePath: "src/builtins/shadow.js",
  });

  const builtinRepo = buildRepositoryIndex({
    repositoryId: "callgraph-builtins-repo",
    files: [builtinChainEnv, errorsModuleEnv, shadowEnv],
  });
  const builtinCg = builtinRepo.callGraph;

  it("10.1 Classifies direct String(name) call as external", () => {
    const edge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.line === 5 && e.calleeName === "String"
    );
    assert(edge, "String(name) edge missing");
    assert.strictEqual(edge.status, "external");
    assert.strictEqual(edge.resolutionMethod, "external_library_call");
    assert.strictEqual(edge.receiver, null);
  });

  it("10.2 Classifies new Date() constructor call as external", () => {
    const edge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.line === 6 && e.calleeName === "Date"
    );
    assert(edge, "new Date() edge missing");
    assert.strictEqual(edge.status, "external");
    assert.strictEqual(edge.isConstructorCall, true);
    assert.strictEqual(edge.resolutionMethod, "external_library_call");
  });

  it("10.3 Extracts String(name).trim() as two independent external edges (String and trim)", () => {
    const lineEdges = builtinCg.edges.filter(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.line === 7
    );
    const stringEdge = lineEdges.find((e) => e.calleeName === "String" && e.receiver === null);
    const trimEdge = lineEdges.find((e) => e.calleeName === "trim" && e.receiver === "String(name)");
    assert(stringEdge, "Inner String(name) edge missing on line 7");
    assert(trimEdge, "Outer .trim() edge missing on line 7");
    assert.strictEqual(stringEdge.status, "external");
    assert.strictEqual(trimEdge.status, "external");
    assert.strictEqual(trimEdge.resolutionMethod, "external_library_call");
  });

  it("10.4 Resolves String(name).trim().toLowerCase() as three independent external edges", () => {
    const lineEdges = builtinCg.edges.filter(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.line === 8
    );
    const strEdge = lineEdges.find((e) => e.calleeName === "String" && e.receiver === null);
    const trimEdge = lineEdges.find((e) => e.calleeName === "trim" && e.receiver === "String(name)");
    const lowerEdge = lineEdges.find(
      (e) => e.calleeName === "toLowerCase" && e.receiver === "String(name).trim()"
    );
    assert(strEdge && strEdge.status === "external", "String edge must be external");
    assert(trimEdge && trimEdge.status === "external", "trim edge must be external");
    assert(lowerEdge && lowerEdge.status === "external", "toLowerCase edge must be external");
    assert.strictEqual(lineEdges.length, 3, "Expected exactly 3 independent edges on chained call line");
  });

  it("10.5 Resolves string literal and template literal string-method calls as external", () => {
    const litEdge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.calleeName === "toUpperCase"
    );
    const tplEdge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.calleeName === "slice"
    );
    assert(litEdge && litEdge.status === "external", "String literal .toUpperCase() must be external");
    assert(tplEdge && tplEdge.status === "external", "Template literal .slice() must be external");
  });

  it("10.6 Same-file String declaration resolves locally before built-in external classification", () => {
    const localStrEdge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/shadow.js" && e.calleeName === "String"
    );
    assert(localStrEdge, "Local String() edge missing");
    assert.strictEqual(localStrEdge.status, "resolved");
    assert.strictEqual(localStrEdge.resolutionMethod, "same_file_declaration");
    assert(localStrEdge.calleeSymbolId && localStrEdge.calleeSymbolId.includes("String"));
  });

  it("10.7 Imported Error class resolves cross-file before built-in external classification", () => {
    const importedErrEdge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/shadow.js" && e.calleeName === "Error"
    );
    assert(importedErrEdge, "Imported Error edge missing");
    assert.strictEqual(importedErrEdge.status, "resolved");
    assert.strictEqual(importedErrEdge.resolutionMethod, "cross_file_import");
    assert.strictEqual(importedErrEdge.targetRelativePath, "src/builtins/errors.js");
  });

  it("10.8 getUser().customMethod() remains unresolved", () => {
    const customEdge = builtinCg.edges.find(
      (e) => e.sourceRelativePath === "src/builtins/builtins.js" && e.calleeName === "customMethod"
    );
    assert(customEdge, "customMethod edge missing");
    assert.strictEqual(customEdge.status, "unresolved");
    assert.strictEqual(customEdge.resolutionMethod, "dynamic_or_unknown_receiver");
  });

  it("10.9 Untyped parameter call values.reduce(...) remains unresolved", () => {
    const reduceEdge = builtinCg.edges.find(
      (e) =>
        e.sourceRelativePath === "src/builtins/builtins.js" &&
        e.receiver === "values" &&
        e.calleeName === "reduce"
    );
    assert(reduceEdge, "values.reduce edge missing");
    assert.strictEqual(reduceEdge.status, "unresolved");
    assert.strictEqual(reduceEdge.resolutionMethod, "dynamic_or_unknown_receiver");
  });

  // --- 11. EXPANDED CHAINED FUNCTION, MEMBER, OPTIONAL CHAINING & SHADOWING (LEVEL 3) ---
  const profileModEnv = await analyzeCode({
    filename: "profile.js",
    extension: ".js",
    content: `
export class Profile {
  getName() {
    return "ada";
  }
}
`,
    relativePath: "src/domain/profile.js",
  });

  const userModEnv = await analyzeCode({
    filename: "user.js",
    extension: ".js",
    content: `
import { Profile } from "./profile";

export class User {
  constructor() {
    this.profile = new Profile();
  }
  getProfile() {
    return new Profile();
  }
}
`,
    relativePath: "src/domain/user.js",
  });

  const orderTsEnv = await analyzeCode({
    filename: "order.ts",
    extension: ".ts",
    content: `
export class Order {
  public items: number[] = [];
  total: number = 0;

  getSummary(tax: number): string {
    const reduced = this.items.reduce((a, b) => a + b, 0);
    return Number(reduced + tax).toFixed(2);
  }
}

export function sumTypedOrder(order: Order): number {
  return order.items.reduce((acc, n) => acc + n, 0);
}
`,
    relativePath: "src/domain/order.ts",
  });

  const chainsConsumerEnv = await analyzeCode({
    filename: "chains.js",
    extension: ".js",
    content: `
import { User } from "./domain/user";
import { Order } from "./domain/order";

class Client {
  connect() { return true; }
}

class Service {
  getClient() { return new Client(); }
}

class Executor {
  execute() { return "ok"; }
}

class Builder {
  create() { return new Executor(); }
}

function factory() {
  return new Builder();
}

function format(v) { return String(v); }
function getValue() { return 42; }
function calculate(n) { return n * 2; }
function getUnknownItems(x) { return x; }

function runChainedScenarios(total, values, data, untypedItems, untypedOrder, untypedUser) {
  const fixed = Number(total).toFixed(2);
  const fixedTrim = Number(total).toFixed(2).trim();
  const mappedFrom = Array.from(values).map((v) => v);
  const filteredKeys = Object.keys(data).filter((k) => k.length > 0);

  const literalNums = [1, 2, 3];
  const literalReduced = literalNums.map((n) => n + 1).filter((n) => n > 1).reduce((a, b) => a + b, 0);

  const order = new Order();
  const orderReduced = order.items.reduce((a, b) => a + b, 0);

  const user = new User();
  const userName = user.getProfile().getName();
  const optUserName = user?.getProfile()?.getName();
  const optFixed = Number(total)?.toFixed(2);

  const svc = new Service();
  const connected = svc.getClient().connect();
  const executed = factory().create().execute();

  const nestedFmt = format(Number(total));
  const nestedCalc = calculate(getValue());

  const unkChain = getItems().filter((x) => x).map((x) => x).join(",");
  const unkDeclared = getUnknownItems(values).filter((x) => x);
  const untypedArr = untypedItems.map((x) => x).filter(Boolean).reduce((a, b) => a + b, 0);
  const untypedOrderRes = untypedOrder.items.reduce((a, b) => a + b, 0);
  const untypedOpt = untypedUser?.getProfile()?.getName();
  return [
    fixed, fixedTrim, mappedFrom, filteredKeys, literalReduced, orderReduced,
    userName, optUserName, optFixed, connected, executed, nestedFmt, nestedCalc,
    unkChain, unkDeclared, untypedArr, untypedOrderRes, untypedOpt,
  ];
}
`,
    relativePath: "src/chains.js",
  });

  const shadowBuiltinEnv = await analyzeCode({
    filename: "shadowBuiltins.js",
    extension: ".js",
    content: `
function Number(val) {
  return { toFixed: () => val };
}

function String(val) {
  return { trim: () => val };
}

function testShadowing(x) {
  const a = Number(x).toFixed(2);
  const b = String(x).trim();
  return [a, b];
}
`,
    relativePath: "src/shadowBuiltins.js",
  });

  const ambigModAEnv = await analyzeCode({
    filename: "ambigA.js",
    extension: ".js",
    content: `export function notifyAll() { return "A"; }`,
    relativePath: "src/ambigA.js",
  });

  const ambigModBEnv = await analyzeCode({
    filename: "ambigB.js",
    extension: ".js",
    content: `export function notifyAll() { return "B"; }`,
    relativePath: "src/ambigB.js",
  });

  const ambigCallerEnv = await analyzeCode({
    filename: "ambigCaller.js",
    extension: ".js",
    content: `
function triggerAmbiguous() {
  return notifyAll();
}
`,
    relativePath: "src/ambigCaller.js",
  });

  const expandedRepo = buildRepositoryIndex({
    repositoryId: "callgraph-expanded-chains-repo",
    files: [
      profileModEnv,
      userModEnv,
      orderTsEnv,
      chainsConsumerEnv,
      shadowBuiltinEnv,
      ambigModAEnv,
      ambigModBEnv,
      ambigCallerEnv,
    ],
  });
  const expCg = expandedRepo.callGraph;

  const chainEdgesOnLine = (relPath, line) =>
    expCg.edges.filter((e) => e.sourceRelativePath === relPath && e.line === line);

  it("11.1 Numeric built-in result chain: Number(total).toFixed(2) & .trim() resolve as independent external edges", () => {
    const l31 = chainEdgesOnLine("src/chains.js", 31);
    const numEdge = l31.find((e) => e.calleeName === "Number" && e.receiver === null);
    const toFixedEdge = l31.find((e) => e.calleeName === "toFixed");
    assert(numEdge && toFixedEdge, "Missing Number or toFixed edge on line 31");
    assert.strictEqual(numEdge.status, "external");
    assert.strictEqual(toFixedEdge.status, "external");
    assert.strictEqual(toFixedEdge.resolutionMethod, "external_library_call");
    assert.strictEqual(numEdge.callerName, "runChainedScenarios");
    assert.strictEqual(toFixedEdge.callerName, "runChainedScenarios");

    const l32 = chainEdgesOnLine("src/chains.js", 32);
    const trimEdge = l32.find((e) => e.calleeName === "trim");
    assert(trimEdge, "Missing .trim() on Number(total).toFixed(2).trim()");
    assert.strictEqual(trimEdge.status, "external");
    assert.strictEqual(trimEdge.resolutionMethod, "external_library_call");
  });

  it("11.2 Array/Object static factory chains: Array.from(...).map(...) & Object.keys(...).filter(...) resolve as external", () => {
    const l33 = chainEdgesOnLine("src/chains.js", 33);
    const fromEdge = l33.find((e) => e.calleeName === "from" && e.receiver === "Array");
    const mapEdge = l33.find((e) => e.calleeName === "map");
    assert(fromEdge && mapEdge, "Missing Array.from or .map edge");
    assert.strictEqual(fromEdge.status, "external");
    assert.strictEqual(mapEdge.status, "external");
    assert.strictEqual(mapEdge.resolutionMethod, "external_library_call");

    const l34 = chainEdgesOnLine("src/chains.js", 34);
    const keysEdge = l34.find((e) => e.calleeName === "keys" && e.receiver === "Object");
    const filterEdge = l34.find((e) => e.calleeName === "filter");
    assert(keysEdge && filterEdge, "Missing Object.keys or .filter edge");
    assert.strictEqual(keysEdge.status, "external");
    assert.strictEqual(filterEdge.status, "external");
  });

  it("11.3 Provable local literal array chain nums.map().filter().reduce() resolves all steps as external", () => {
    const l37 = chainEdgesOnLine("src/chains.js", 37);
    for (const method of ["map", "filter", "reduce"]) {
      const edge = l37.find((e) => e.calleeName === method);
      assert(edge, `Missing ${method} edge in local literal array chain`);
      assert.strictEqual(edge.status, "external", `Expected ${method} to be external`);
      assert.strictEqual(edge.resolutionMethod, "external_library_call");
    }
  });

  it("11.4 Typed/initialized class field order.items.reduce(...) resolves reduce as external (JS instance & TS parameter)", () => {
    const l40 = chainEdgesOnLine("src/chains.js", 40);
    const reduceJs = l40.find((e) => e.calleeName === "reduce");
    assert(reduceJs, "Missing order.items.reduce edge in chains.js");
    assert.strictEqual(reduceJs.status, "external");
    assert.strictEqual(reduceJs.resolutionMethod, "external_library_call");

    const tsSumEdge = expCg.edges.find(
      (e) =>
        e.sourceRelativePath === "src/domain/order.ts" &&
        e.callerName === "sumTypedOrder" &&
        e.calleeName === "reduce"
    );
    assert(tsSumEdge, "Missing order.items.reduce edge in order.ts");
    assert.strictEqual(tsSumEdge.status, "external");
  });

  it("11.5 Cross-file & same-file chained member and factory calls resolve target class methods", () => {
    const l43 = chainEdgesOnLine("src/chains.js", 43);
    const getProfileEdge = l43.find((e) => e.calleeName === "getProfile");
    const getNameEdge = l43.find((e) => e.calleeName === "getName");
    assert(getProfileEdge && getNameEdge, "Missing user.getProfile().getName() edges");
    assert.strictEqual(getProfileEdge.status, "resolved");
    assert.strictEqual(getProfileEdge.targetRelativePath, "src/domain/user.js");
    assert.strictEqual(getNameEdge.status, "resolved");
    assert.strictEqual(getNameEdge.targetRelativePath, "src/domain/profile.js");

    const l48 = chainEdgesOnLine("src/chains.js", 48);
    const getClientEdge = l48.find((e) => e.calleeName === "getClient");
    const connectEdge = l48.find((e) => e.calleeName === "connect");
    assert(getClientEdge && connectEdge, "Missing svc.getClient().connect() edges");
    assert.strictEqual(getClientEdge.status, "resolved");
    assert.strictEqual(connectEdge.status, "resolved");

    const l49 = chainEdgesOnLine("src/chains.js", 49);
    const factoryEdge = l49.find((e) => e.calleeName === "factory");
    const createEdge = l49.find((e) => e.calleeName === "create");
    const executeEdge = l49.find((e) => e.calleeName === "execute");
    assert(factoryEdge && createEdge && executeEdge, "Missing factory().create().execute() edges");
    assert.strictEqual(factoryEdge.status, "resolved");
    assert.strictEqual(createEdge.status, "resolved");
    assert.strictEqual(executeEdge.status, "resolved");
  });

  it("11.6 Optional chaining preserves provable resolution for typed receivers and external built-ins", () => {
    const l44 = chainEdgesOnLine("src/chains.js", 44);
    const optProfile = l44.find((e) => e.calleeName === "getProfile");
    const optName = l44.find((e) => e.calleeName === "getName");
    assert(optProfile && optName, "Missing user?.getProfile()?.getName() edges");
    assert.strictEqual(optProfile.status, "resolved");
    assert.strictEqual(optProfile.targetRelativePath, "src/domain/user.js");
    assert.strictEqual(optName.status, "resolved");
    assert.strictEqual(optName.targetRelativePath, "src/domain/profile.js");

    const l45 = chainEdgesOnLine("src/chains.js", 45);
    const numEdge = l45.find((e) => e.calleeName === "Number");
    const toFixedEdge = l45.find((e) => e.calleeName === "toFixed");
    assert(numEdge && toFixedEdge, "Missing Number(total)?.toFixed(2) edges");
    assert.strictEqual(numEdge.status, "external");
    assert.strictEqual(toFixedEdge.status, "external");
  });

  it("11.7 Nested function calls extract independent edges with correct callers and no duplicates", () => {
    const l51 = chainEdgesOnLine("src/chains.js", 51);
    const formatEdge = l51.find((e) => e.calleeName === "format");
    const numEdge = l51.find((e) => e.calleeName === "Number");
    assert(formatEdge && numEdge, "Missing format(Number(total)) edges");
    assert.strictEqual(l51.length, 2, `Expected 2 edges on line 51, got ${l51.length}`);
    assert.strictEqual(formatEdge.status, "resolved");
    assert.strictEqual(numEdge.status, "external");
    assert.strictEqual(formatEdge.callerName, "runChainedScenarios");
    assert.strictEqual(numEdge.callerName, "runChainedScenarios");

    const l52 = chainEdgesOnLine("src/chains.js", 52);
    const calcEdge = l52.find((e) => e.calleeName === "calculate");
    const getValEdge = l52.find((e) => e.calleeName === "getValue");
    assert(calcEdge && getValEdge, "Missing calculate(getValue()) edges");
    assert.strictEqual(l52.length, 2, `Expected 2 edges on line 52, got ${l52.length}`);
    assert.strictEqual(calcEdge.status, "resolved");
    assert.strictEqual(getValEdge.status, "resolved");
  });

  it("11.8 Unknown return types & untyped receivers remain unresolved across full chain", () => {
    const l54 = chainEdgesOnLine("src/chains.js", 54);
    for (const m of ["getItems", "filter", "map", "join"]) {
      const e = l54.find((x) => x.calleeName === m);
      assert(e, `Missing ${m} on line 54`);
      assert.strictEqual(e.status, "unresolved", `Expected ${m} in unknown chain to stay unresolved`);
    }

    const l55 = chainEdgesOnLine("src/chains.js", 55);
    const unkRet = l55.find((e) => e.calleeName === "getUnknownItems");
    const unkFilter = l55.find((e) => e.calleeName === "filter");
    assert(unkRet && unkFilter, "Missing getUnknownItems().filter() edges");
    assert.strictEqual(unkRet.status, "resolved");
    assert.strictEqual(unkFilter.status, "unresolved");

    for (const [line, methods] of [
      [56, ["map", "filter", "reduce"]],
      [57, ["reduce"]],
      [58, ["getProfile", "getName"]],
    ]) {
      const edges = chainEdgesOnLine("src/chains.js", line);
      for (const m of methods) {
        const edge = edges.find((e) => e.calleeName === m);
        assert(edge, `Missing untyped ${m} on line ${line}`);
        assert.strictEqual(edge.status, "unresolved", `Untyped ${m} on line ${line} must stay unresolved`);
      }
    }
  });

  it("11.9 Built-in name shadowing prevents treating shadowed Number/String or their chains as built-in external", () => {
    const l11 = chainEdgesOnLine("src/shadowBuiltins.js", 11);
    const numEdge = l11.find((e) => e.calleeName === "Number");
    const toFixedEdge = l11.find((e) => e.calleeName === "toFixed");
    assert(numEdge && toFixedEdge, "Missing shadowed Number(x).toFixed(2) edges");
    assert.strictEqual(numEdge.status, "resolved");
    assert.strictEqual(numEdge.targetRelativePath, "src/shadowBuiltins.js");
    assert.strictEqual(toFixedEdge.status, "unresolved");

    const l12 = chainEdgesOnLine("src/shadowBuiltins.js", 12);
    const strEdge = l12.find((e) => e.calleeName === "String");
    const trimEdge = l12.find((e) => e.calleeName === "trim");
    assert(strEdge && trimEdge, "Missing shadowed String(x).trim() edges");
    assert.strictEqual(strEdge.status, "resolved");
    assert.strictEqual(trimEdge.status, "unresolved");
  });

  it("11.10 Ambiguous unimported calls remain ambiguous", () => {
    const edge = expCg.edges.find(
      (e) => e.sourceRelativePath === "src/ambigCaller.js" && e.calleeName === "notifyAll"
    );
    assert(edge, "Missing notifyAll edge in ambigCaller.js");
    assert.strictEqual(edge.status, "ambiguous");
    assert.strictEqual(edge.resolutionMethod, "multiple_global_candidates");
  });

  // --- 12. STALE LOCAL CLASS BINDINGS & SHADOWED BUILT-IN RECEIVERS ---
  const reassignmentCode = `
import { User } from "./domain/user";

function getUnknown() { return null; }

function unknownReassign() {
  let x = new User();
  x = getUnknown();
  x.getProfile();
  return x.getProfile().getName();
}

function primitiveReassign() {
  let x = new User();
  x = "text";
  x.getProfile();
}

function validBinding() {
  const valid = new User();
  return valid.getProfile().getName();
}

function branchConflict(cond) {
  if (cond) {
    const b = new User();
    b.getProfile();
  } else {
    const b = "other";
    b.trim();
  }
  let c = new User();
  if (cond) {
    c = "other";
  }
  c.getProfile();
}

function outerIsolated() {
  const iso = new User();
  function innerIsolated() {
    const iso = "text";
    return iso.getProfile();
  }
  innerIsolated();
  return iso.getProfile();
}
`;

  const reassignmentEnv = await analyzeCode({
    filename: "reassignment.js",
    extension: ".js",
    content: reassignmentCode,
    relativePath: "src/reassignment.js",
  });

  const localShadowArrayCode = `
function Array() {
  return { from: () => ({ map: () => [] }) };
}

function runLocalShadow(data) {
  return Array.from(data).map((v) => v);
}
`;

  const localShadowArrayEnv = await analyzeCode({
    filename: "localShadowArray.js",
    extension: ".js",
    content: localShadowArrayCode,
    relativePath: "src/localShadowArray.js",
  });

  const customArrayModuleEnv = await analyzeCode({
    filename: "customArray.js",
    extension: ".js",
    content: `export function Array() { return { custom: true }; }`,
    relativePath: "src/customArray.js",
  });

  const importedShadowArrayCode = `
import { Array } from "./customArray";

function runImportedShadow(data) {
  return Array.from(data).map((v) => v);
}
`;

  const importedShadowArrayEnv = await analyzeCode({
    filename: "importedShadowArray.js",
    extension: ".js",
    content: importedShadowArrayCode,
    relativePath: "src/importedShadowArray.js",
  });

  const unshadowedExternalsCode = `
function runUnshadowed(data) {
  const mapped = Array.from(data).map((v) => v);
  console.log("hello");
  const biggest = Math.max(1, 2);
  return [mapped, biggest];
}
`;

  const unshadowedExternalsEnv = await analyzeCode({
    filename: "unshadowedExternals.js",
    extension: ".js",
    content: unshadowedExternalsCode,
    relativePath: "src/unshadowedExternals.js",
  });

  const edgeCaseRepo = buildRepositoryIndex({
    repositoryId: "callgraph-edge-cases-repo",
    files: [
      profileModEnv,
      userModEnv,
      reassignmentEnv,
      localShadowArrayEnv,
      customArrayModuleEnv,
      importedShadowArrayEnv,
      unshadowedExternalsEnv,
    ],
  });
  const ecCg = edgeCaseRepo.callGraph;

  const findEdgeIn = (relPath, predicate) =>
    ecCg.edges.find((e) => e.sourceRelativePath === relPath && predicate(e));

  it("12.1 Issue 1: Constructor initialization followed by unknown function reassignment leaves member & chained calls unresolved", () => {
    const unknownCallSites = reassignmentEnv.calls.filter((c) => c.callerName === "unknownReassign");
    const ctorSite = unknownCallSites.find((c) => c.calleeName === "User" && c.isConstructorCall);
    const directMemberSite = unknownCallSites.find((c) => c.calleeName === "getProfile" && c.receiver === "x");
    assert(ctorSite && directMemberSite, "Missing expected call sites in unknownReassign");

    const ctorEdge = findEdgeIn("src/reassignment.js", (e) => e.callerName === "unknownReassign" && e.calleeName === "User");
    assert(ctorEdge && ctorEdge.status === "resolved", "new User() must still resolve");

    const profEdges = ecCg.edges.filter(
      (e) => e.sourceRelativePath === "src/reassignment.js" && e.callerName === "unknownReassign" && e.calleeName === "getProfile"
    );
    assert.strictEqual(profEdges.length, 2, "Expected both x.getProfile() edges in unknownReassign");
    for (const edge of profEdges) {
      assert.strictEqual(edge.status, "unresolved");
      assert.strictEqual(edge.resolutionMethod, "dynamic_or_unknown_receiver");
      assert.strictEqual(edge.calleeSymbolId, null);
    }

    const nameEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "unknownReassign" && e.calleeName === "getName"
    );
    assert(nameEdge, "Missing chained x.getProfile().getName() edge");
    assert.strictEqual(nameEdge.status, "unresolved");
    assert.strictEqual(nameEdge.resolutionMethod, "dynamic_or_unknown_receiver");
  });

  it("12.2 Issue 1: Constructor initialization followed by primitive reassignment invalidates stale User binding", () => {
    const profEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "primitiveReassign" && e.calleeName === "getProfile"
    );
    assert(profEdge, "Missing x.getProfile() edge in primitiveReassign");
    assert.strictEqual(profEdge.status, "unresolved");
    assert.strictEqual(profEdge.resolutionMethod, "dynamic_or_unknown_receiver");
    assert.strictEqual(profEdge.calleeSymbolId, null);
  });

  it("12.3 Issue 1: Valid constructor binding without conflicting reassignment stays resolved", () => {
    const profEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "validBinding" && e.calleeName === "getProfile"
    );
    const nameEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "validBinding" && e.calleeName === "getName"
    );
    assert(profEdge && nameEdge, "Missing validBinding chained edges");
    assert.strictEqual(profEdge.status, "resolved");
    assert.strictEqual(profEdge.targetRelativePath, "src/domain/user.js");
    assert.strictEqual(nameEdge.status, "resolved");
    assert.strictEqual(nameEdge.targetRelativePath, "src/domain/profile.js");
  });

  it("12.4 Issue 1: Reassignment and sibling-branch conflicts inside conditionals prevent stale leakage", () => {
    const branchProfEdges = ecCg.edges.filter(
      (e) =>
        e.sourceRelativePath === "src/reassignment.js" &&
        e.callerName === "branchConflict" &&
        e.calleeName === "getProfile"
    );
    assert.strictEqual(branchProfEdges.length, 2, "Expected both branchConflict getProfile edges");
    for (const edge of branchProfEdges) {
      assert.strictEqual(edge.status, "unresolved");
      assert.strictEqual(edge.resolutionMethod, "dynamic_or_unknown_receiver");
    }

    const trimEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "branchConflict" && e.calleeName === "trim"
    );
    assert(trimEdge, "Missing b.trim() edge in branchConflict");
    assert.strictEqual(trimEdge.status, "unresolved");
  });

  it("12.5 Issue 1: Reassignment invalidation is scope-isolated between sibling and nested functions", () => {
    const innerEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "innerIsolated" && e.calleeName === "getProfile"
    );
    const outerEdge = findEdgeIn(
      "src/reassignment.js",
      (e) => e.callerName === "outerIsolated" && e.calleeName === "getProfile"
    );
    assert(innerEdge && outerEdge, "Missing innerIsolated or outerIsolated getProfile edge");
    assert.strictEqual(innerEdge.status, "unresolved");
    assert.strictEqual(outerEdge.status, "resolved");
    assert.strictEqual(outerEdge.targetRelativePath, "src/domain/user.js");
  });

  it("12.6 Issue 2: Locally shadowed Array prevents classifying Array.from(data).map() as built-in external", () => {
    const fromSite = localShadowArrayEnv.calls.find((c) => c.calleeName === "from" && c.receiver === "Array");
    const mapSite = localShadowArrayEnv.calls.find((c) => c.calleeName === "map");
    assert(fromSite && mapSite, "Missing call sites for local shadowed Array.from().map()");

    const fromEdge = findEdgeIn("src/localShadowArray.js", (e) => e.calleeName === "from");
    const mapEdge = findEdgeIn("src/localShadowArray.js", (e) => e.calleeName === "map");
    assert(fromEdge && mapEdge, "Missing edges for local shadowed Array");
    assert.strictEqual(fromEdge.status, "unresolved");
    assert.strictEqual(fromEdge.resolutionMethod, "dynamic_or_unknown_receiver");
    assert.strictEqual(mapEdge.status, "unresolved");
    assert.strictEqual(mapEdge.resolutionMethod, "dynamic_or_unknown_receiver");
  });

  it("12.7 Issue 2: Imported Array binding prevents classifying Array.from(data).map() as built-in external", () => {
    const fromEdge = findEdgeIn("src/importedShadowArray.js", (e) => e.calleeName === "from");
    const mapEdge = findEdgeIn("src/importedShadowArray.js", (e) => e.calleeName === "map");
    assert(fromEdge && mapEdge, "Missing edges for imported shadowed Array");
    assert.strictEqual(fromEdge.status, "unresolved");
    assert.strictEqual(fromEdge.resolutionMethod, "dynamic_or_unknown_receiver");
    assert.strictEqual(mapEdge.status, "unresolved");
    assert.strictEqual(mapEdge.resolutionMethod, "dynamic_or_unknown_receiver");
  });

  it("12.8 Issue 2: Unshadowed Array.from, console.log, and Math.max remain external", () => {
    const fromEdge = findEdgeIn("src/unshadowedExternals.js", (e) => e.calleeName === "from" && e.receiver === "Array");
    const mapEdge = findEdgeIn("src/unshadowedExternals.js", (e) => e.calleeName === "map");
    const logEdge = findEdgeIn("src/unshadowedExternals.js", (e) => e.calleeName === "log" && e.receiver === "console");
    const maxEdge = findEdgeIn("src/unshadowedExternals.js", (e) => e.calleeName === "max" && e.receiver === "Math");

    assert(fromEdge && mapEdge && logEdge && maxEdge, "Missing unshadowed external call edges");
    for (const edge of [fromEdge, mapEdge, logEdge, maxEdge]) {
      assert.strictEqual(edge.status, "external");
      assert.strictEqual(edge.resolutionMethod, "external_library_call");
    }
  });

  // --- 13. SCOPE-AWARE LEXICAL BUILT-IN SHADOWING (JS & TS) ---
  const topLexShadowEnv = await analyzeCode({
    filename: "topLexShadow.js",
    extension: ".js",
    content: `
const Array = { from: () => ({ map: () => [] }) };
const String = customStringFn;
const topMapped = Array.from(data).map((v) => v);
const topTrimmed = String(x).trim();
`,
    relativePath: "src/lex/topLexShadow.js",
  });

  const jsLexScopesEnv = await analyzeCode({
    filename: "jsLexScopes.js",
    extension: ".js",
    content: `
function fnParamShadow(Array) {
  return Array.from(data).map((v) => v);
}

const parenArrowShadow = (Array) => Array.from(data).map((v) => v);
const singleArrowShadow = Array => Array.from(data).map((v) => v);

function paramPatternShadow({ Array, x: String }, [Math], Number = 1, ...Date) {
  Array.from(data);
  String(val).trim();
  Math.max(1, 2);
  Number(val).toFixed(2);
  new Date().toISOString();
}

function localConstLetVarShadow(flag) {
  if (flag) {
    var Array = customVarArr;
  }
  const String = customStr;
  let Number = customNum;
  Array.from(data);
  String(val);
  Number(val).toFixed(2);
}

function catchAndLoopShadow(items) {
  try {
    doWork();
  } catch (Error) {
    new Error("boom").toString();
  }
  for (const Number of items) {
    Number(val).toFixed(2);
  }
  for (let Math in items) {
    Math.max(1, 2);
  }
}

function outerClosure() {
  const Array = customOuterArr;
  function innerInherits() {
    return Array.from(data).map((v) => v);
  }
  return innerInherits();
}

function outerBeforeNested() {
  function innerParamOnly(Array) {
    return Array.from(data);
  }
  innerParamOnly([]);
  return Array.from(data);
}

function siblingAfterNested() {
  return Array.from(data);
}

function hostNestedDecls() {
  function Array() {}
  class String {
    trim() {}
  }
  return Array.from(data);
}

function cleanOutsideNestedDecls() {
  const a = Array.from(data).map((v) => v);
  const b = String(val).trim();
  return [a, b];
}

function blockScopeIsolation(cond) {
  if (cond) {
    let Array = {};
    Array.from(data);
  }
  Array.from(data);
}

function cleanExternals() {
  const arr = Array.from(data).map((v) => v);
  console.log("hello");
  const m = Math.max(1, 2);
  return [arr, m];
}
`,
    relativePath: "src/lex/jsLexScopes.js",
  });

  const tsLexScopesEnv = await analyzeCode({
    filename: "tsLexScopes.ts",
    extension: ".ts",
    content: `
export function tsParamShadow(Array: any, String?: any, ...Number: number[]) {
  Array.from(data);
  String(val).trim();
  return Number(val).toFixed(2);
}

export const tsArrowShadow = (Array: any) => Array.from(data).map((v) => v);

export function tsClean(values: string[]) {
  return Array.from(values).map((v) => v);
}
`,
    relativePath: "src/lex/tsLexScopes.ts",
  });

  const crossReturnShadowModEnv = await analyzeCode({
    filename: "shadowFactory.js",
    extension: ".js",
    content: `
export function makeShadowedArray(values) {
  const Array = { from: () => [] };
  return Array.from(values);
}

export function makeParamShadowed(Array) {
  return Array.from(data);
}

export function makeCleanArray(values) {
  return Array.from(values);
}
`,
    relativePath: "src/lex/shadowFactory.js",
  });

  const crossReturnConsumerEnv = await analyzeCode({
    filename: "shadowConsumer.js",
    extension: ".js",
    content: `
import { makeShadowedArray, makeParamShadowed, makeCleanArray } from "./shadowFactory";

function makeSameFileShadow(values) {
  const Array = customArr;
  return Array.from(values);
}

function consumeShadowReturns(values) {
  const r1 = makeShadowedArray(values).map((v) => v);
  const r2 = makeParamShadowed(values).map((v) => v);
  const r3 = makeSameFileShadow(values).map((v) => v);
  const r4 = makeCleanArray(values).map((v) => v);
  return [r1, r2, r3, r4];
}
`,
    relativePath: "src/lex/shadowConsumer.js",
  });

  const lexShadowRepo = buildRepositoryIndex({
    repositoryId: "callgraph-lex-shadow-repo",
    files: [
      topLexShadowEnv,
      jsLexScopesEnv,
      tsLexScopesEnv,
      crossReturnShadowModEnv,
      crossReturnConsumerEnv,
    ],
  });
  const lexCg = lexShadowRepo.callGraph;

  const lexEdges = (relPath, caller, callee) =>
    lexCg.edges.filter(
      (e) =>
        e.sourceRelativePath === relPath &&
        (caller === null || e.callerName === caller) &&
        e.calleeName === callee
    );

  it("13.1 Top-level const Array and const String shadow built-ins", () => {
    const arrFrom = lexEdges("src/lex/topLexShadow.js", "(top-level)", "from")[0];
    const arrMap = lexEdges("src/lex/topLexShadow.js", "(top-level)", "map")[0];
    const strCall = lexEdges("src/lex/topLexShadow.js", "(top-level)", "String")[0];
    const strTrim = lexEdges("src/lex/topLexShadow.js", "(top-level)", "trim")[0];
    assert(arrFrom && arrMap && strCall && strTrim, "Missing top-level shadow edges");
    for (const edge of [arrFrom, arrMap, strTrim]) {
      assert.strictEqual(edge.status, "unresolved");
      assert.strictEqual(edge.resolutionMethod, "dynamic_or_unknown_receiver");
    }
    assert.strictEqual(strCall.status, "unresolved");
    assert.strictEqual(strCall.resolutionMethod, "no_matching_declaration");
  });

  it("13.2 Function parameters named Array shadow built-in without affecting external callers", () => {
    const [arrFrom] = lexEdges("src/lex/jsLexScopes.js", "fnParamShadow", "from");
    const [arrMap] = lexEdges("src/lex/jsLexScopes.js", "fnParamShadow", "map");
    assert(arrFrom && arrMap, "Missing fnParamShadow edges");
    assert.strictEqual(arrFrom.status, "unresolved");
    assert.strictEqual(arrMap.status, "unresolved");
  });

  it("13.3 Arrow-function parameters (parenthesized & single-parameter) shadow built-ins", () => {
    for (const caller of ["parenArrowShadow", "singleArrowShadow"]) {
      const [fromE] = lexEdges("src/lex/jsLexScopes.js", caller, "from");
      const [mapE] = lexEdges("src/lex/jsLexScopes.js", caller, "map");
      assert(fromE && mapE, `Missing edges for ${caller}`);
      assert.strictEqual(fromE.status, "unresolved");
      assert.strictEqual(mapE.status, "unresolved");
    }
  });

  it("13.4 Default, rest, and destructured JS parameters shadow built-ins; TS typed/optional/rest params match", () => {
    const [pFrom] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "from");
    const [pStr] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "String");
    const [pTrim] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "trim");
    const [pMax] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "max");
    const [pFixed] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "toFixed");
    const [pDate] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "Date");
    const [pIso] = lexEdges("src/lex/jsLexScopes.js", "paramPatternShadow", "toISOString");
    for (const edge of [pFrom, pStr, pTrim, pMax, pFixed, pDate, pIso]) {
      assert(edge, "Missing paramPatternShadow edge");
      assert.strictEqual(edge.status, "unresolved");
    }

    const [tsFrom] = lexEdges("src/lex/tsLexScopes.ts", "tsParamShadow", "from");
    const [tsStr] = lexEdges("src/lex/tsLexScopes.ts", "tsParamShadow", "String");
    const [tsTrim] = lexEdges("src/lex/tsLexScopes.ts", "tsParamShadow", "trim");
    const [tsNum] = lexEdges("src/lex/tsLexScopes.ts", "tsParamShadow", "Number");
    const [tsFixed] = lexEdges("src/lex/tsLexScopes.ts", "tsParamShadow", "toFixed");
    for (const edge of [tsFrom, tsStr, tsTrim, tsNum, tsFixed]) {
      assert(edge, "Missing tsParamShadow edge");
      assert.strictEqual(edge.status, "unresolved");
    }

    const [tsArrowFrom] = lexEdges("src/lex/tsLexScopes.ts", "tsArrowShadow", "from");
    const [tsArrowMap] = lexEdges("src/lex/tsLexScopes.ts", "tsArrowShadow", "map");
    assert(tsArrowFrom && tsArrowMap);
    assert.strictEqual(tsArrowFrom.status, "unresolved");
    assert.strictEqual(tsArrowMap.status, "unresolved");

    const [tsCleanFrom] = lexEdges("src/lex/tsLexScopes.ts", "tsClean", "from");
    const [tsCleanMap] = lexEdges("src/lex/tsLexScopes.ts", "tsClean", "map");
    assert(tsCleanFrom && tsCleanMap);
    assert.strictEqual(tsCleanFrom.status, "external");
    assert.strictEqual(tsCleanMap.status, "external");
  });

  it("13.5 Local const, let, and hoisted var declarations shadow built-ins inside function scope", () => {
    for (const [callee] of [["from"], ["String"], ["Number"], ["toFixed"]]) {
      const [edge] = lexEdges("src/lex/jsLexScopes.js", "localConstLetVarShadow", callee);
      assert(edge, `Missing ${callee} in localConstLetVarShadow`);
      assert.strictEqual(edge.status, "unresolved");
    }
  });

  it("13.6 catch and for...of / for...in bindings shadow built-ins within their lexical blocks", () => {
    const [errCtor] = lexEdges("src/lex/jsLexScopes.js", "catchAndLoopShadow", "Error");
    const [errStr] = lexEdges("src/lex/jsLexScopes.js", "catchAndLoopShadow", "toString");
    const [numCall] = lexEdges("src/lex/jsLexScopes.js", "catchAndLoopShadow", "Number");
    const [numFixed] = lexEdges("src/lex/jsLexScopes.js", "catchAndLoopShadow", "toFixed");
    const [mathMax] = lexEdges("src/lex/jsLexScopes.js", "catchAndLoopShadow", "max");
    for (const edge of [errCtor, errStr, numCall, numFixed, mathMax]) {
      assert(edge, "Missing catchAndLoopShadow edge");
      assert.strictEqual(edge.status, "unresolved");
    }
  });

  it("13.7 Nested functions inherit outer lexical bindings cleanly", () => {
    const [innerFrom] = lexEdges("src/lex/jsLexScopes.js", "innerInherits", "from");
    const [innerMap] = lexEdges("src/lex/jsLexScopes.js", "innerInherits", "map");
    assert(innerFrom && innerMap);
    assert.strictEqual(innerFrom.status, "unresolved");
    assert.strictEqual(innerMap.status, "unresolved");
  });

  it("13.8 Nested function parameters do not shadow enclosing or sibling functions", () => {
    const [innerFrom] = lexEdges("src/lex/jsLexScopes.js", "innerParamOnly", "from");
    const [outerFrom] = lexEdges("src/lex/jsLexScopes.js", "outerBeforeNested", "from");
    const [sibFrom] = lexEdges("src/lex/jsLexScopes.js", "siblingAfterNested", "from");
    assert(innerFrom && outerFrom && sibFrom);
    assert.strictEqual(innerFrom.status, "unresolved");
    assert.strictEqual(outerFrom.status, "external");
    assert.strictEqual(sibFrom.status, "external");
  });

  it("13.9 Nested function and class declarations do not leak shadowing into unrelated scopes", () => {
    const [insideHost] = lexEdges("src/lex/jsLexScopes.js", "hostNestedDecls", "from");
    assert(insideHost && insideHost.status === "unresolved");

    const [cleanFrom] = lexEdges("src/lex/jsLexScopes.js", "cleanOutsideNestedDecls", "from");
    const [cleanMap] = lexEdges("src/lex/jsLexScopes.js", "cleanOutsideNestedDecls", "map");
    const [cleanStr] = lexEdges("src/lex/jsLexScopes.js", "cleanOutsideNestedDecls", "String");
    const [cleanTrim] = lexEdges("src/lex/jsLexScopes.js", "cleanOutsideNestedDecls", "trim");
    for (const edge of [cleanFrom, cleanMap, cleanStr, cleanTrim]) {
      assert(edge, "Missing edge in cleanOutsideNestedDecls");
      assert.strictEqual(edge.status, "external");
      assert.strictEqual(edge.resolutionMethod, "external_library_call");
    }
  });

  it("13.10 Block-scoped let does not shadow calls outside its block", () => {
    const edges = lexEdges("src/lex/jsLexScopes.js", "blockScopeIsolation", "from").sort(
      (a, b) => a.line - b.line
    );
    assert.strictEqual(edges.length, 2, "Expected inside-block and outside-block Array.from edges");
    assert.strictEqual(edges[0].status, "unresolved");
    assert.strictEqual(edges[1].status, "external");
    assert.strictEqual(edges[1].resolutionMethod, "external_library_call");
  });

  it("13.11 Shadowed built-ins inside cross-function & same-file return expressions suppress built-in chaining", () => {
    const [factoryFrom] = lexEdges("src/lex/shadowFactory.js", "makeShadowedArray", "from");
    const [paramFrom] = lexEdges("src/lex/shadowFactory.js", "makeParamShadowed", "from");
    const [cleanFrom] = lexEdges("src/lex/shadowFactory.js", "makeCleanArray", "from");
    assert(factoryFrom && paramFrom && cleanFrom);
    assert.strictEqual(factoryFrom.status, "unresolved");
    assert.strictEqual(paramFrom.status, "unresolved");
    assert.strictEqual(cleanFrom.status, "external");

    const mapEdges = lexEdges("src/lex/shadowConsumer.js", "consumeShadowReturns", "map").sort(
      (a, b) => a.line - b.line
    );
    assert.strictEqual(mapEdges.length, 4, "Expected all 4 .map() return-chain edges");
    assert.strictEqual(mapEdges[0].status, "unresolved");
    assert.strictEqual(mapEdges[1].status, "unresolved");
    assert.strictEqual(mapEdges[2].status, "unresolved");
    assert.strictEqual(mapEdges[3].status, "external");
    assert.strictEqual(mapEdges[3].resolutionMethod, "external_library_call");
  });

  it("13.12 Unshadowed Array.from, console.log, and Math.max remain external", () => {
    const [arrFrom] = lexEdges("src/lex/jsLexScopes.js", "cleanExternals", "from");
    const [arrMap] = lexEdges("src/lex/jsLexScopes.js", "cleanExternals", "map");
    const [cLog] = lexEdges("src/lex/jsLexScopes.js", "cleanExternals", "log");
    const [mMax] = lexEdges("src/lex/jsLexScopes.js", "cleanExternals", "max");
    for (const edge of [arrFrom, arrMap, cLog, mMax]) {
      assert(edge, "Missing unshadowed external edge in cleanExternals");
      assert.strictEqual(edge.status, "external");
      assert.strictEqual(edge.resolutionMethod, "external_library_call");
    }
  });

  // --- 14. PHASE 2 TASK 2.2 CALL GRAPH ACCURACY REGRESSIONS ---
  const collisionCode = `
export class Logger {
  save() { return 2; }
}
export function makeObj() {
  return { Logger: () => ({}) };
}
export function runCollisionChecks() {
  save();
  const x = makeObj().Logger();
  x.save();
}
`;
  const t22CollisionEnv = await analyzeCode({
    filename: "collision.js",
    extension: ".js",
    content: collisionCode,
    relativePath: "src/t22/collision.js",
  });
  const t22CoreTsEnv = await analyzeCode({
    filename: "core.ts",
    extension: ".ts",
    content: `export class Account { ping() { return 1; } }\nexport function rawMakeAccount() { return new Account(); }\n`,
    relativePath: "src/t22/core.ts",
  });
  const t22BarrelTsEnv = await analyzeCode({
    filename: "barrel.ts",
    extension: ".ts",
    content: `export { rawMakeAccount as makeAccount, Account } from "./core";\n`,
    relativePath: "src/t22/barrel.ts",
  });
  const t22NsConsumerEnv = await analyzeCode({
    filename: "nsConsumer.ts",
    extension: ".ts",
    content: `import * as ns from "./barrel";\nimport { Logger } from "./collision";\nexport function consumeNs() {\n  ns.makeAccount().ping();\n  return ns.save;\n}\nexport function callNsSave() {\n  return Logger;\n}\n`,
    relativePath: "src/t22/nsConsumer.ts",
  });
  const t22CjsHintsEnv = await analyzeCode({
    filename: "cjsFactory.js",
    extension: ".js",
    content: `class Maker { make() { return 1; } }\nexports.handler = () => {\n  const m = new Maker();\n  return m;\n};\nfunction runSelf() {\n  exports.handler().make();\n}\n`,
    relativePath: "src/t22/cjsFactory.js",
  });
  const t22CjsCallerEnv = await analyzeCode({
    filename: "cjsCaller.js",
    extension: ".js",
    content: `const c = require("./cjsFactory");\nfunction callCjs() {\n  return c.handler().make();\n}\n`,
    relativePath: "src/t22/cjsCaller.js",
  });
  const t22AnonDefEnv = await analyzeCode({
    filename: "anonDefault.js",
    extension: ".js",
    content: `export default function() { return 99; }\n`,
    relativePath: "src/t22/anonDefault.js",
  });
  const t22AnonCallerEnv = await analyzeCode({
    filename: "anonCaller.js",
    extension: ".js",
    content: `import fn from "./anonDefault";\nfn();\n`,
    relativePath: "src/t22/anonCaller.js",
  });
  const t22DupDirA = await analyzeCode({
    filename: "shared.js",
    extension: ".js",
    content: `export function getTag() { return "A"; }\n`,
    relativePath: "src/t22/dirA/shared.js",
  });
  const t22DupDirB = await analyzeCode({
    filename: "shared.js",
    extension: ".js",
    content: `export function getTag() { return "B"; }\n`,
    relativePath: "src/t22/dirB/shared.js",
  });
  const t22DupCaller = await analyzeCode({
    filename: "useShared.js",
    extension: ".js",
    content: `import { getTag } from "./dirB/shared";\nexport function runTag() { return getTag(); }\n`,
    relativePath: "src/t22/useShared.js",
  });

  const t22Idx = buildRepositoryIndex({
    repositoryId: "task22-cg-regressions",
    files: [
      t22CollisionEnv,
      t22CoreTsEnv,
      t22BarrelTsEnv,
      t22NsConsumerEnv,
      t22CjsHintsEnv,
      t22CjsCallerEnv,
      t22AnonDefEnv,
      t22AnonCallerEnv,
      t22DupDirA,
      t22DupDirB,
      t22DupCaller,
    ],
  });

  it("14.1 Free-function call save() and non-constructor makeObj().Logger() do not falsely bind to Logger/Logger.save", () => {
    const freeSave = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/collision.js" && !e.isMemberCall && e.calleeName === "save"
    );
    assert(freeSave && freeSave.status === "unresolved" && freeSave.calleeSymbolId === null);

    const memberXSave = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/collision.js" && e.receiver === "x" && e.calleeName === "save"
    );
    assert(memberXSave && memberXSave.status === "unresolved" && memberXSave.calleeSymbolId === null);
  });

  it("14.2 Namespace calls through barrel re-exports resolve function and chained method", () => {
    const nsCall = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/nsConsumer.ts" && e.receiver === "ns" && e.calleeName === "makeAccount"
    );
    assert(nsCall && nsCall.status === "resolved" && nsCall.targetRelativePath === "src/t22/core.ts");
    const pingCall = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/nsConsumer.ts" && e.calleeName === "ping"
    );
    assert(pingCall && pingCall.status === "resolved" && pingCall.calleeSymbolId.includes("Account.ping"));
  });

  it("14.3 exports.handler = () => ... keys hints under handler for both cross-file and self-export chains", () => {
    const cjsChain = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/cjsCaller.js" && e.calleeName === "make"
    );
    assert(cjsChain && cjsChain.status === "resolved" && cjsChain.calleeSymbolId.includes("Maker.make"));

    const selfChain = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/cjsFactory.js" && e.calleeName === "make"
    );
    assert(selfChain && selfChain.status === "resolved" && selfChain.calleeSymbolId.includes("Maker.make"));
  });

  it("14.4 Anonymous export default function() resolves cross-file default call and duplicate-basename scoping holds", () => {
    const anonCall = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/anonCaller.js" && e.calleeName === "fn"
    );
    assert(anonCall && anonCall.status === "resolved" && anonCall.calleeSymbolId.includes("function:default"));

    const dupCall = t22Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t22/useShared.js" && e.calleeName === "getTag"
    );
    assert(dupCall && dupCall.status === "resolved" && dupCall.targetRelativePath === "src/t22/dirB/shared.js");
  });

  // --- 15. PHASE 2 TASK 2.3 OBJECT-ORIENTED & RECEIVER REGRESSIONS ---
  const baseAbsTsEnv = await analyzeCode({
    filename: "baseEntity.ts",
    extension: ".ts",
    content: `export abstract class BaseEntity {\n  greet() { return "base"; }\n  overrideMe() { return "base"; }\n}\n`,
    relativePath: "src/t23/baseEntity.ts",
  });
  const childTsEnv = await analyzeCode({
    filename: "adminUser.ts",
    extension: ".ts",
    content: `
import { BaseEntity } from "./baseEntity";
export class UserRepo {
  find() { return []; }
}
export class AuditRepo {
  write() { return true; }
}
export class AdminUser extends BaseEntity {
  private repo: UserRepo;
  constructor(repo: UserRepo, private audit: AuditRepo) {
    this.repo = repo;
  }
  overrideMe() { return "admin"; }
  run(b: any) {
    const a = this.greet();
    const bRet = super.overrideMe();
    const c = this.overrideMe();
    const r = this.repo.find();
    const au = this.audit.write();
    if (true) {
      const b = new UserRepo();
      b.find();
    }
    b.find();
    return [a, bRet, c, r, au];
  }
}
export function outsideInherited(u: AdminUser) {
  return u.greet();
}
`,
    relativePath: "src/t23/adminUser.ts",
  });
  const t23Idx = buildRepositoryIndex({
    repositoryId: "task23-oo-regressions",
    files: [baseAbsTsEnv, childTsEnv],
  });

  it("15.1 TS abstract class inheritance resolves this.greet(), super.overrideMe(), overridden this.overrideMe(), and parameter u.greet()", () => {
    const abstractCls = t23Idx.symbols.items.find(
      (s) => s.relativePath === "src/t23/baseEntity.ts" && s.kind === "class" && s.name === "BaseEntity"
    );
    const adminCls = t23Idx.symbols.items.find(
      (s) => s.relativePath === "src/t23/adminUser.ts" && s.kind === "class" && s.name === "AdminUser"
    );
    assert(abstractCls && adminCls && adminCls.extends === "BaseEntity");

    const thisGreet = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.callerName === "AdminUser.run" && e.receiver === "this" && e.calleeName === "greet"
    );
    assert(thisGreet && thisGreet.status === "resolved" && thisGreet.calleeSymbolId.includes("BaseEntity.greet"));

    const superOver = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.callerName === "AdminUser.run" && e.receiver === "super" && e.calleeName === "overrideMe"
    );
    assert(superOver && superOver.status === "resolved" && superOver.calleeSymbolId.includes("BaseEntity.overrideMe"));

    const thisOver = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.callerName === "AdminUser.run" && e.receiver === "this" && e.calleeName === "overrideMe"
    );
    assert(thisOver && thisOver.status === "resolved" && thisOver.calleeSymbolId.includes("AdminUser.overrideMe"));

    const paramGreet = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.callerName === "outsideInherited" && e.calleeName === "greet"
    );
    assert(paramGreet && paramGreet.status === "resolved" && paramGreet.calleeSymbolId.includes("BaseEntity.greet"));
  });

  it("15.2 TS constructor parameter assignment to this.repo & parameter property resolve while nested block const b does not leak", () => {
    const repoFind = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.receiver === "this.repo" && e.calleeName === "find"
    );
    assert(repoFind && repoFind.status === "resolved" && repoFind.calleeSymbolId.includes("UserRepo.find"));

    const auditWrite = t23Idx.callGraph.edges.find(
      (e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.receiver === "this.audit" && e.calleeName === "write"
    );
    assert(auditWrite && auditWrite.status === "resolved" && auditWrite.calleeSymbolId.includes("AuditRepo.write"));

    const bFindEdges = t23Idx.callGraph.edges
      .filter((e) => e.sourceRelativePath === "src/t23/adminUser.ts" && e.callerName === "AdminUser.run" && e.receiver === "b" && e.calleeName === "find")
      .sort((a, b) => a.line - b.line);
    assert.strictEqual(bFindEdges.length, 2);
    assert.strictEqual(bFindEdges[0].status, "resolved", "Inner block const b = new UserRepo() resolves b.find()");
    assert.strictEqual(bFindEdges[1].status, "unresolved", "Block-scoped const b must not leak to outer untyped param b");
  });

  finish("=== STEP 8 TESTS COMPLETE");
}

runTests();
