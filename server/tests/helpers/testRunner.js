/**
 * @file testRunner.js
 * Shared lightweight test-runner helper for backend suites (Node built-in assert only).
 */

function createTestRunner(suiteName, { indent = "  ", includeStack = false } = {}) {
  let passed = 0;
  let failed = 0;

  function runTest(name, fn) {
    try {
      fn();
      console.log(`${indent}[PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`${indent}[FAIL] ${name}: ${err.message}`);
      if (includeStack && err.stack) {
        console.error(err.stack.split("\n").slice(1, 4).join("\n"));
      }
      failed++;
    }
  }

  async function runAsyncTest(name, fn) {
    try {
      await fn();
      console.log(`${indent}[PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`${indent}[FAIL] ${name}: ${err.message}`);
      if (includeStack && err.stack) {
        console.error(err.stack.split("\n").slice(1, 4).join("\n"));
      }
      failed++;
    }
  }

  function finish(summaryLine) {
    const label = summaryLine || `${suiteName} Finished`;
    console.log(`\n${label}: ${passed} passed, ${failed} failed.`);
    if (failed > 0) {
      process.exitCode = 1;
    }
    return { passed, failed };
  }

  return {
    runTest,
    runAsyncTest,
    finish,
    getStats: () => ({ passed, failed }),
  };
}

module.exports = {
  createTestRunner,
};
