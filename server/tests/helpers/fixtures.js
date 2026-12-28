/**
 * @file fixtures.js
 * Shared fixture helpers for analyzing source snippets and repository files.
 */

const path = require("path");
const { analyzeCode } = require("../../src/services/codeAnalyzer");
const { processSourceCode } = require("../../src/parsers/universalProcessor");

async function analyzeSnippet(code, filename) {
  return analyzeCode({
    filename,
    originalName: filename,
    extension: path.extname(filename),
    content: code,
    relativePath: filename,
  });
}

async function analyzeRepoFile(code, relativePath) {
  const filename = path.posix.basename(relativePath);
  return analyzeCode({
    filename,
    originalName: filename,
    extension: path.posix.extname(relativePath),
    content: code,
    relativePath,
  });
}

async function processSnippet(code, extension, filename) {
  return processSourceCode({
    content: code,
    extension,
    filename,
    originalName: filename,
  });
}

module.exports = {
  analyzeSnippet,
  analyzeRepoFile,
  processSnippet,
};
