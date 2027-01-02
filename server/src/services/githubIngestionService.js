/**
 * @file githubIngestionService.js
 * Public GitHub repository URL ingestion service (Task 4.3).
 *
 * Strict SSRF & download safeguards:
 * - Accepts HTTPS URLs pointing strictly to `github.com/<owner>/<repo>` (optional `/tree/<ref>`)
 * - Rejects credentials, unexpected ports, query strings, fragments, non-HTTPS schemes,
 *   private/loopback IPs, and non-GitHub hosts
 * - Resolves default branch via GitHub REST metadata endpoint when `ref` is omitted
 * - Downloads repository ZIP archive from fixed trusted `codeload.github.com` host
 * - Enforces manual redirect allowlisting (`github.com`, `api.github.com`, `codeload.github.com`)
 * - Streams archive with timeout (`20s`) and hard byte cap (`25 MB`)
 * - Delegates archive extraction and storage cleanly to `zipIngestionService` -> `ingestionService`
 */

const crypto = require("crypto");
const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const {
  MAX_GITHUB_ARCHIVE_BYTES,
  GITHUB_REQUEST_TIMEOUT_MS,
} = require("../config/supportedExtensions");
const { IngestionError } = require("./ingestionService");
const { ingestZipArchive } = require("./zipIngestionService");

const OWNER_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_REGEX = /^[A-Za-z0-9._-]{1,100}$/;
const REF_REGEX = /^[A-Za-z0-9._/-]{1,120}$/;

const ALLOWED_REDIRECT_HOSTS = new Set(["github.com", "api.github.com", "codeload.github.com"]);
const MAX_REDIRECT_HOPS = 3;

function isPrivateOrDisallowedHost(hostname) {
  if (!hostname || typeof hostname !== "string") return true;
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (lower === "localhost" || lower.endsWith(".localhost") || lower.endsWith(".local")) {
    return true;
  }
  const ipVer = net.isIP(lower);
  if (ipVer === 4) {
    const octets = lower.split(".").map(Number);
    if (
      octets[0] === 127 ||
      octets[0] === 10 ||
      octets[0] === 0 ||
      (octets[0] === 169 && octets[1] === 254) ||
      (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] === 192 && octets[1] === 168)
    ) {
      return true;
    }
    return false;
  }
  if (ipVer === 6) {
    return lower === "::1" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
  }
  return false;
}

function validateRefSlug(rawRef) {
  if (typeof rawRef !== "string") {
    throw new IngestionError("Branch or commit ref must be a non-empty string.", "INVALID_GITHUB_REF", 400);
  }
  const trimmed = rawRef.trim();
  if (
    !trimmed ||
    !REF_REGEX.test(trimmed) ||
    trimmed.includes("..") ||
    trimmed.includes("//") ||
    trimmed.startsWith("/") ||
    trimmed.endsWith("/") ||
    trimmed.startsWith("-") ||
    trimmed.endsWith(".lock")
  ) {
    throw new IngestionError(`Invalid GitHub branch, tag, or commit ref: '${rawRef}'.`, "INVALID_GITHUB_REF", 400);
  }
  return trimmed;
}

/**
 * Parses and strictly validates a public GitHub repository HTTPS URL and optional ref.
 *
 * @param {string} repositoryUrl
 * @param {string | null} [explicitRef]
 * @returns {{ owner: string, repo: string, ref: string | null, canonicalUrl: string }}
 */
function parseAndValidateGithubUrl(repositoryUrl, explicitRef = null) {
  if (!repositoryUrl || typeof repositoryUrl !== "string") {
    throw new IngestionError("GitHub repositoryUrl is required.", "INVALID_GITHUB_URL", 400);
  }

  const trimmed = repositoryUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 500 || /\s/.test(trimmed)) {
    throw new IngestionError("GitHub repositoryUrl must be a valid HTTPS URL without whitespace.", "INVALID_GITHUB_URL", 400);
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new IngestionError("Invalid GitHub repository URL syntax.", "INVALID_GITHUB_URL", 400);
  }

  if (parsed.protocol !== "https:") {
    throw new IngestionError("Only HTTPS GitHub repository URLs are permitted.", "INVALID_GITHUB_URL", 400);
  }

  if (parsed.username || parsed.password) {
    throw new IngestionError("Embedded credentials are not permitted in repository URLs.", "INVALID_GITHUB_URL", 400);
  }

  if (parsed.port) {
    throw new IngestionError("Custom ports are not permitted in GitHub repository URLs.", "INVALID_GITHUB_URL", 400);
  }

  if (parsed.search || parsed.hash) {
    throw new IngestionError("Query strings and fragments are not permitted in GitHub repository URLs.", "INVALID_GITHUB_URL", 400);
  }

  const host = parsed.hostname.toLowerCase();
  if (host !== "github.com" || isPrivateOrDisallowedHost(host)) {
    throw new IngestionError("Only public github.com repository URLs are permitted.", "INVALID_GITHUB_URL", 400);
  }

  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length < 2) {
    throw new IngestionError("GitHub URL must include both owner and repository name (https://github.com/owner/repo).", "INVALID_GITHUB_URL", 400);
  }

  const owner = segments[0];
  let repo = segments[1];
  if (repo.endsWith(".git")) {
    repo = repo.slice(0, -4);
  }

  if (!OWNER_REGEX.test(owner)) {
    throw new IngestionError(`Invalid GitHub owner name '${owner}'.`, "INVALID_GITHUB_URL", 400);
  }

  if (!REPO_REGEX.test(repo) || repo === "." || repo === ".." || repo.includes("..")) {
    throw new IngestionError(`Invalid GitHub repository name '${repo}'.`, "INVALID_GITHUB_URL", 400);
  }

  let urlRef = null;
  if (segments.length === 2) {
    urlRef = null;
  } else if (segments.length >= 4 && segments[2] === "tree") {
    urlRef = validateRefSlug(segments.slice(3).join("/"));
  } else {
    throw new IngestionError(
      "Unsupported GitHub URL path. Use https://github.com/owner/repo or https://github.com/owner/repo/tree/<branch>.",
      "INVALID_GITHUB_URL",
      400
    );
  }

  if (explicitRef !== undefined && explicitRef !== null && typeof explicitRef !== "string") {
    throw new IngestionError("Branch or commit ref must be a string when provided.", "INVALID_GITHUB_REF", 400);
  }
  const finalRef = explicitRef && explicitRef.trim().length > 0
    ? validateRefSlug(explicitRef)
    : urlRef;

  return {
    owner,
    repo,
    ref: finalRef,
    canonicalUrl: `https://github.com/${owner}/${repo}`,
  };
}

/**
 * Validates any HTTP redirect target strictly against approved GitHub hosts before following.
 */
function validateRedirectTarget(locationHeader, currentUrl) {
  if (!locationHeader || typeof locationHeader !== "string") {
    throw new IngestionError("Redirect response missing Location header.", "UNSAFE_REDIRECT", 400);
  }
  let target;
  try {
    target = new URL(locationHeader, currentUrl);
  } catch {
    throw new IngestionError("Invalid redirect target URL.", "UNSAFE_REDIRECT", 400);
  }

  const host = target.hostname.toLowerCase();
  if (
    target.protocol !== "https:" ||
    target.username ||
    target.password ||
    target.port ||
    isPrivateOrDisallowedHost(host) ||
    !ALLOWED_REDIRECT_HOSTS.has(host)
  ) {
    throw new IngestionError(
      `Blocked unsafe redirect to unapproved target '${target.protocol}//${host}'.`,
      "UNSAFE_REDIRECT",
      400
    );
  }
  return target.toString();
}

/**
 * Executes a bounded GET request using manual redirect verification and AbortController timeout.
 */
async function fetchSafeGithubUrl(initialUrl, { fetchImpl, headers, signal }) {
  let currentUrl = initialUrl;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    let response;
    try {
      response = await fetchImpl(currentUrl, {
        method: "GET",
        redirect: "manual",
        headers,
        signal,
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new IngestionError(
          "GitHub repository request timed out.",
          "GITHUB_TIMEOUT",
          504
        );
      }
      throw new IngestionError(
        `Network failure contacting GitHub: ${err && err.message ? err.message : String(err)}`,
        "GITHUB_NETWORK_ERROR",
        502
      );
    }

    if (response.status >= 300 && response.status < 400) {
      if (hop === MAX_REDIRECT_HOPS) {
        throw new IngestionError("Too many redirects while fetching GitHub archive.", "UNSAFE_REDIRECT", 400);
      }
      const location = response.headers?.get("location");
      currentUrl = validateRedirectTarget(location, currentUrl);
      continue;
    }

    return response;
  }

  throw new IngestionError("Redirect resolution failed.", "UNSAFE_REDIRECT", 400);
}

function mapGithubErrorResponse(response, owner, repo, ref = null) {
  const status = response.status;
  const rateRemaining = response.headers?.get("x-ratelimit-remaining");
  if (status === 429 || (status === 403 && rateRemaining === "0")) {
    return new IngestionError(
      "GitHub API rate limit exceeded. Wait briefly or specify a branch ref explicitly.",
      "GITHUB_RATE_LIMITED",
      429
    );
  }
  if (status === 403) {
    return new IngestionError(
      `Access denied by GitHub for '${owner}/${repo}'. Private repositories are not supported.`,
      "GITHUB_FORBIDDEN",
      403
    );
  }
  if (status === 404) {
    const targetMsg = ref
      ? `Public GitHub repository '${owner}/${repo}' or ref '${ref}' was not found (or repository is private).`
      : `Public GitHub repository '${owner}/${repo}' was not found (or repository is private).`;
    return new IngestionError(targetMsg, "GITHUB_NOT_FOUND", 404);
  }
  return new IngestionError(
    `GitHub returned unexpected status HTTP ${status} for '${owner}/${repo}'.`,
    "GITHUB_UPSTREAM_ERROR",
    status >= 500 ? 502 : 400
  );
}

/**
 * Resolves the default branch from GitHub REST metadata when no explicit `ref` was provided.
 */
async function resolveDefaultBranch(owner, repo, { fetchImpl, signal }) {
  const metaUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const response = await fetchSafeGithubUrl(metaUrl, {
    fetchImpl,
    signal,
    headers: {
      "User-Agent": "AI-Code-Reviewer-Repository-Auditor",
      Accept: "application/vnd.github+json",
    },
  });

  if (!response.ok) {
    throw mapGithubErrorResponse(response, owner, repo);
  }

  let data;
  try {
    data = await response.json();
  } catch {
    throw new IngestionError("Invalid JSON response received from GitHub repository API.", "GITHUB_UPSTREAM_ERROR", 502);
  }

  if (data && data.private === true) {
    throw new IngestionError(
      `Repository '${owner}/${repo}' is private. Only public GitHub repositories are supported.`,
      "GITHUB_FORBIDDEN",
      403
    );
  }

  if (!data || typeof data.default_branch !== "string" || !data.default_branch.trim()) {
    throw new IngestionError(
      `Unable to resolve default branch for '${owner}/${repo}'. Provide 'ref' explicitly.`,
      "INVALID_GITHUB_REF",
      400
    );
  }

  return validateRefSlug(data.default_branch);
}

/**
 * Streams a bounded archive response directly to disk, aborting immediately if size exceeds `maxArchiveBytes`.
 */
async function streamArchiveToTempFile(response, destZipPath, maxArchiveBytes, abortController) {
  const contentLengthHeader = response.headers?.get("content-length");
  if (contentLengthHeader !== null && contentLengthHeader !== undefined && contentLengthHeader !== "") {
    const declaredLen = Number(contentLengthHeader);
    if (Number.isFinite(declaredLen) && declaredLen > maxArchiveBytes) {
      try {
        abortController.abort();
      } catch {
        // Ignore abort error
      }
      throw new IngestionError(
        `GitHub archive exceeds maximum allowed download size of 25 MB.`,
        "LIMIT_GITHUB_ARCHIVE_SIZE",
        400
      );
    }
  }

  if (!response.body || typeof response.body.getReader !== "function") {
    const arrBuf = await response.arrayBuffer();
    const buf = Buffer.from(arrBuf);
    if (buf.length > maxArchiveBytes) {
      throw new IngestionError(
        "GitHub archive exceeds maximum allowed download size of 25 MB.",
        "LIMIT_GITHUB_ARCHIVE_SIZE",
        400
      );
    }
    if (buf.length === 0) {
      throw new IngestionError("Downloaded GitHub archive is empty.", "INVALID_ARCHIVE", 400);
    }
    await fs.promises.writeFile(destZipPath, buf, { mode: 0o600 });
    return buf.length;
  }

  const reader = response.body.getReader();
  const writeStream = fs.createWriteStream(destZipPath, { flags: "wx", mode: 0o600 });
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.length === 0) continue;

      totalBytes += value.length;
      if (totalBytes > maxArchiveBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore reader cancel errors
        }
        try {
          abortController.abort();
        } catch {
          // Ignore abort errors
        }
        throw new IngestionError(
          "GitHub archive exceeds maximum allowed download size of 25 MB.",
          "LIMIT_GITHUB_ARCHIVE_SIZE",
          400
        );
      }

      if (!writeStream.write(value)) {
        await new Promise((resolve, reject) => {
          writeStream.once("drain", resolve);
          writeStream.once("error", reject);
        });
      }
    }

    await new Promise((resolve, reject) => {
      writeStream.once("finish", resolve);
      writeStream.once("error", reject);
      writeStream.end();
    });
  } catch (err) {
    writeStream.destroy();
    if (err && err.name === "AbortError") {
      throw new IngestionError("GitHub repository download timed out.", "GITHUB_TIMEOUT", 504);
    }
    throw err;
  }

  if (totalBytes === 0) {
    throw new IngestionError("Downloaded GitHub archive is empty.", "INVALID_ARCHIVE", 400);
  }

  return totalBytes;
}

/**
 * Validates and imports a public GitHub repository into the shared ingestion pipeline.
 *
 * @param {object} params
 * @param {string} params.repositoryUrl
 * @param {string | null} [params.ref]
 * @param {string | null} [params.repositoryId]
 * @param {object} [runtimeHooks] - Internal testing overrides (`fetchImpl`, `timeoutMs`, `maxArchiveBytes`)
 * @returns {Promise<object>}
 */
async function importGithubRepository(
  { repositoryUrl, ref = null, repositoryId = null } = {},
  {
    fetchImpl = globalThis.fetch,
    timeoutMs = GITHUB_REQUEST_TIMEOUT_MS,
    maxArchiveBytes = MAX_GITHUB_ARCHIVE_BYTES,
  } = {}
) {
  if (typeof fetchImpl !== "function") {
    throw new IngestionError("HTTP fetch implementation is unavailable.", "GITHUB_NETWORK_ERROR", 500);
  }

  const parsed = parseAndValidateGithubUrl(repositoryUrl, ref);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const stagingDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "repo-auditor-gh-"));
  const tempZipPath = path.join(stagingDir, `${crypto.randomUUID()}.zip`);

  try {
    const resolvedRef = parsed.ref
      ? parsed.ref
      : await resolveDefaultBranch(parsed.owner, parsed.repo, { fetchImpl, signal: controller.signal });

    const encodedRefPath = resolvedRef.split("/").map(encodeURIComponent).join("/");
    const archiveUrl = `https://codeload.github.com/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/zip/${encodedRefPath}`;

    const archiveResponse = await fetchSafeGithubUrl(archiveUrl, {
      fetchImpl,
      signal: controller.signal,
      headers: {
        "User-Agent": "AI-Code-Reviewer-Repository-Auditor",
        Accept: "application/zip, application/octet-stream",
      },
    });

    if (!archiveResponse.ok) {
      throw mapGithubErrorResponse(archiveResponse, parsed.owner, parsed.repo, resolvedRef);
    }

    await streamArchiveToTempFile(archiveResponse, tempZipPath, maxArchiveBytes, controller);

    const derivedRepoId = repositoryId || `${parsed.owner}-${parsed.repo}`;
    const result = await ingestZipArchive({
      zipPath: tempZipPath,
      repositoryId: derivedRepoId,
      stripCommonRoot: true,
      deleteSourceZip: true,
    });

    return {
      ...result,
      github: {
        owner: parsed.owner,
        repo: parsed.repo,
        ref: resolvedRef,
        repositoryUrl: parsed.canonicalUrl,
      },
    };
  } catch (err) {
    if (timedOut || (err && err.name === "AbortError")) {
      throw new IngestionError(
        `GitHub repository import timed out after ${Math.round(timeoutMs / 1000)} seconds.`,
        "GITHUB_TIMEOUT",
        504
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
    await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
  }
}

module.exports = {
  parseAndValidateGithubUrl,
  validateRedirectTarget,
  importGithubRepository,
};
