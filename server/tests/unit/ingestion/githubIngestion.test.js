/**
 * @file githubIngestion.test.js
 * Offline unit & mocked-HTTP integration tests for Task 4.3: Public GitHub Repository Ingestion.
 */

const assert = require("assert");
const zlib = require("zlib");
const { createTestRunner } = require("../../helpers/testRunner");
const { cleanupUploadedFiles } = require("../../../src/services/ingestionService");
const { runRepositoryAudit } = require("../../../src/services/auditService");
const {
  parseAndValidateGithubUrl,
  validateRedirectTarget,
  importGithubRepository,
} = require("../../../src/services/githubIngestionService");

const { runAsyncTest: test, finish } = createTestRunner("Task 4.3 GitHub Ingestion Tests");

function buildSimpleZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const item of entries) {
    const nameBuf = Buffer.from(item.name, "utf8");
    const raw = Buffer.from(item.data, "utf8");
    const crc = zlib.crc32(raw) >>> 0;
    const payload = zlib.deflateRawSync(raw);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); lfh.writeUInt16LE(20, 4); lfh.writeUInt16LE(0x0800, 6); lfh.writeUInt16LE(8, 8);
    lfh.writeUInt32LE(crc, 14); lfh.writeUInt32LE(payload.length, 18); lfh.writeUInt32LE(raw.length, 22); lfh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lfh, nameBuf, payload);
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); cdh.writeUInt16LE((3 << 8) | 20, 4); cdh.writeUInt16LE(20, 6); cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(8, 10); cdh.writeUInt32LE(crc, 16); cdh.writeUInt32LE(payload.length, 20); cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28); cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }
  const cd = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cd, eocd]);
}

function makeMockResponse({ status = 200, json = null, buffer = null, chunks = null, headers = {} }) {
  const hdrs = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const res = {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: (k) => hdrs.get(String(k).toLowerCase()) ?? null },
  };
  if (json !== null) {
    res.json = async () => json;
  }
  if (chunks) {
    let idx = 0;
    res.body = {
      getReader() {
        return {
          async read() {
            if (idx < chunks.length) {
              return { done: false, value: chunks[idx++] };
            }
            return { done: true, value: undefined };
          },
          async cancel() {},
        };
      },
    };
  } else if (buffer !== null) {
    res.arrayBuffer = async () => buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
  }
  return res;
}

async function main() {
  console.log("=== Task 4.3: Public GitHub Repository Ingestion Unit Tests ===");
  const createdSavedAs = [];

  try {
    await test("Valid GitHub HTTPS URLs parse owner, repo, optional .git, and optional ref cleanly", () => {
      assert.deepStrictEqual(parseAndValidateGithubUrl("https://github.com/octocat/Hello-World"), {
        owner: "octocat",
        repo: "Hello-World",
        ref: null,
        canonicalUrl: "https://github.com/octocat/Hello-World",
      });
      assert.deepStrictEqual(parseAndValidateGithubUrl("https://github.com/org-1/my_repo.git", "release/v1.2"), {
        owner: "org-1",
        repo: "my_repo",
        ref: "release/v1.2",
        canonicalUrl: "https://github.com/org-1/my_repo",
      });
      assert.deepStrictEqual(parseAndValidateGithubUrl("https://github.com/org/repo/tree/feature/sub"), {
        owner: "org",
        repo: "repo",
        ref: "feature/sub",
        canonicalUrl: "https://github.com/org/repo",
      });
    });

    await test("Rejects invalid owners, repos, localhost, private IPs, file://, http://, credentials, ports, query/fragment, and unsafe redirects", () => {
      const badUrls = [
        "http://github.com/octocat/Hello-World",
        "file:///etc/passwd",
        "ftp://github.com/octocat/Hello-World",
        "https://localhost/octocat/Hello-World",
        "https://127.0.0.1/octocat/Hello-World",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/octocat/Hello-World",
        "https://192.168.1.1/octocat/Hello-World",
        "https://[::1]/octocat/Hello-World",
        "https://evil.com/octocat/Hello-World",
        "https://raw.githubusercontent.com/octocat/Hello-World",
        "https://user:secret@github.com/octocat/Hello-World",
        "https://github.com:8443/octocat/Hello-World",
        "https://github.com/octocat/Hello-World?token=abc",
        "https://github.com/octocat/Hello-World#readme",
        "https://github.com/-badowner/repo",
        "https://github.com/octocat/..repo",
        "https://github.com/octocat",
        "https://github.com/octocat/Hello-World/issues/1",
      ];

      for (const bad of badUrls) {
        assert.throws(
          () => parseAndValidateGithubUrl(bad),
          (e) => e.code === "INVALID_GITHUB_URL",
          `Expected INVALID_GITHUB_URL for '${bad}'`
        );
      }

      assert.throws(() => parseAndValidateGithubUrl("https://github.com/octocat/repo", "../../etc"), (e) => e.code === "INVALID_GITHUB_REF");

      for (const redir of ["http://127.0.0.1/a.zip", "https://169.254.169.254/meta", "https://evil.com/repo.zip", "file:///etc/passwd"]) {
        assert.throws(
          () => validateRedirectTarget(redir, "https://codeload.github.com/o/r/zip/main"),
          (e) => e.code === "UNSAFE_REDIRECT",
          `Expected UNSAFE_REDIRECT for '${redir}'`
        );
      }
      assert.strictEqual(
        validateRedirectTarget("https://codeload.github.com/octocat/repo/zip/main", "https://api.github.com/repos/octocat/repo"),
        "https://codeload.github.com/octocat/repo/zip/main"
      );
    });

    await test("Resolves default branch via GitHub metadata endpoint, downloads ZIP into common ingestion & audit pipeline", async () => {
      const sampleZip = buildSimpleZip([
        { name: "octocat-app-develop/package.json", data: '{"name":"octocat-app","version":"1.0.0"}\n' },
        { name: "octocat-app-develop/src/util.js", data: "export function fmt(x) { return String(x).trim(); }\n" },
        { name: "octocat-app-develop/src/app.js", data: "import { fmt } from './util';\nexport function run(req, db) { return db.query('SELECT ' + fmt(req.query.q)); }\n" },
      ]);

      const requestedUrls = [];
      const mockFetch = async (url) => {
        requestedUrls.push(url);
        if (url === "https://api.github.com/repos/octocat/app") {
          return makeMockResponse({ status: 200, json: { private: false, default_branch: "develop" } });
        }
        if (url === "https://codeload.github.com/octocat/app/zip/develop") {
          return makeMockResponse({ status: 200, chunks: [sampleZip] });
        }
        throw new Error("Unexpected URL: " + url);
      };

      const res = await importGithubRepository(
        { repositoryUrl: "https://github.com/octocat/app" },
        { fetchImpl: mockFetch }
      );
      res.files.forEach((f) => createdSavedAs.push(f.savedAs));

      assert.deepStrictEqual(requestedUrls, [
        "https://api.github.com/repos/octocat/app",
        "https://codeload.github.com/octocat/app/zip/develop",
      ]);
      assert.strictEqual(res.count, 3);
      assert.strictEqual(res.github.ref, "develop");
      assert.strictEqual(res.strippedRoot, "octocat-app-develop");

      // Run through existing repository audit pipeline
      const audit = await runRepositoryAudit({ batchId: res.batchId, repositoryId: res.repositoryId });
      assert.strictEqual(audit.repository.totalFiles, 3);
      assert.ok(audit.repositoryIndex.dependencies.resolvedGraph.edges.some((e) => e.resolved === true));
    });

    await test("Uses explicit ref directly without REST default_branch lookup and handles safe redirect", async () => {
      const sampleZip = buildSimpleZip([
        { name: "repo-v2/index.js", data: "export const v = 2;\n" },
      ]);
      const calls = [];
      const mockFetch = async (url) => {
        calls.push(url);
        if (url === "https://codeload.github.com/org/repo/zip/tags/v2.0") {
          return makeMockResponse({
            status: 302,
            headers: { location: "https://codeload.github.com/org/repo/zip/refs/tags/v2.0" },
          });
        }
        if (url === "https://codeload.github.com/org/repo/zip/refs/tags/v2.0") {
          return makeMockResponse({ status: 200, chunks: [sampleZip] });
        }
        throw new Error("Unexpected URL: " + url);
      };

      const res = await importGithubRepository(
        { repositoryUrl: "https://github.com/org/repo", ref: "tags/v2.0" },
        { fetchImpl: mockFetch }
      );
      res.files.forEach((f) => createdSavedAs.push(f.savedAs));
      assert.strictEqual(calls.length, 2);
      assert.strictEqual(res.count, 1);
      assert.strictEqual(res.github.ref, "tags/v2.0");
    });

    await test("Blocks malicious redirects, handles 404/403/429 rate-limits, enforces timeout, and aborts oversized streams", async () => {
      // Malicious redirect
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/r", ref: "main" },
            {
              fetchImpl: async () =>
                makeMockResponse({ status: 302, headers: { location: "http://127.0.0.1:5000/api/health" } }),
            }
          ),
        (e) => e.code === "UNSAFE_REDIRECT"
      );

      // 404 Not Found
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/missing" },
            { fetchImpl: async () => makeMockResponse({ status: 404 }) }
          ),
        (e) => e.code === "GITHUB_NOT_FOUND" && e.statusCode === 404
      );

      // 403 Forbidden / private
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/priv" },
            { fetchImpl: async () => makeMockResponse({ status: 403, headers: { "x-ratelimit-remaining": "10" } }) }
          ),
        (e) => e.code === "GITHUB_FORBIDDEN" && e.statusCode === 403
      );

      // 429 / Rate limited
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/rl" },
            { fetchImpl: async () => makeMockResponse({ status: 403, headers: { "x-ratelimit-remaining": "0" } }) }
          ),
        (e) => e.code === "GITHUB_RATE_LIMITED" && e.statusCode === 429
      );

      // Timeout
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/slow", ref: "main" },
            {
              timeoutMs: 40,
              fetchImpl: (_url, opts) =>
                new Promise((_, reject) => {
                  opts.signal.addEventListener("abort", () => {
                    const err = new Error("Aborted");
                    err.name = "AbortError";
                    reject(err);
                  });
                }),
            }
          ),
        (e) => e.code === "GITHUB_TIMEOUT" && e.statusCode === 504
      );

      // Stream byte-size limit enforced while streaming even without Content-Length
      await assert.rejects(
        () =>
          importGithubRepository(
            { repositoryUrl: "https://github.com/o/huge", ref: "main" },
            {
              maxArchiveBytes: 1024,
              fetchImpl: async () =>
                makeMockResponse({
                  status: 200,
                  chunks: [Buffer.alloc(600, 0x41), Buffer.alloc(600, 0x42)],
                }),
            }
          ),
        (e) => e.code === "LIMIT_GITHUB_ARCHIVE_SIZE"
      );
    });
  } finally {
    await cleanupUploadedFiles(createdSavedAs);
  }

  finish("Task 4.3 GitHub Ingestion Tests Finished");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
