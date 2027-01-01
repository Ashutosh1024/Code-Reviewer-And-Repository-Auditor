/**
 * @file dependencyResolver.js
 * Repository Intelligence Engine - Step 7: Cross-File Dependency & Symbol Resolver
 *
 * Provides:
 * 1. Language-aware module path & package resolution across all 12 official languages
 * 2. Safe repository-relative path resolution with boundary protection
 * 3. Alias, default-export, namespace, and transitive re-export symbol resolution
 * 4. External package vs local repository dependency classification
 * 5. Duplicate edge prevention and circular dependency detection
 */

const path = require("path");
const { isStdlibModule, extractEcosystemPackageName, normalizeLanguageKey } = require("./ecosystemCatalogs");

// Common file extensions considered during module path resolution (all 12 languages + JSON)
const RESOLUTION_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".pyw",
  ".java",
  ".kt",
  ".kts",
  ".c",
  ".h",
  ".cpp",
  ".cc",
  ".cxx",
  ".hpp",
  ".cs",
  ".go",
  ".rs",
  ".php",
  ".swift",
  ".json",
];

// Index file candidates in directory imports
const INDEX_FILENAMES = [
  "index.ts",
  "index.tsx",
  "index.js",
  "index.jsx",
  "__init__.py",
  "mod.rs",
  "lib.rs",
  "main.rs",
  "index.php",
  "main.go",
];

/**
 * Normalizes a repository-relative path to forward slashes without leading slash.
 * @param {string} p
 * @returns {string}
 */
function normalizeRepoPath(p) {
  if (!p) return "";
  let norm = p.replace(/\\/g, "/").replace(/^\/+/, "");
  while (norm.startsWith("./")) {
    norm = norm.slice(2);
  }
  return norm === "." ? "" : norm;
}

/**
 * Infers import type from source file extension when caller calls resolveModulePath standalone.
 */
function inferImportType(sourceRelativePath) {
  const ext = path.posix.extname(normalizeRepoPath(sourceRelativePath)).toLowerCase();
  if ([".py", ".pyw"].includes(ext)) return "python_import";
  if ([".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"].includes(ext)) return "c_include";
  if (ext === ".rs") return "rust_use";
  if (ext === ".java") return "java_import";
  if ([".kt", ".kts"].includes(ext)) return "kotlin_import";
  if (ext === ".go") return "go_import";
  if (ext === ".php") return "php_require";
  if (ext === ".cs") return "csharp_using";
  if (ext === ".swift") return "swift_import";
  return "es_import";
}

/**
 * Builds lookup tables from repository files & symbols for fast language-aware resolution.
 */
function buildRepoContext(files = [], symbolInventory = [], ecosystem = null) {
  const fileByPath = new Map();
  const fileByPathLower = new Map();
  const fileById = new Map();
  const filesByDir = new Map();
  const filesByPackage = new Map();
  const symbolsByFileId = new Map();
  const goModules = [];
  const composerPsr4 = [];

  if (ecosystem && Array.isArray(ecosystem.repositoryModules)) {
    for (const mod of ecosystem.repositoryModules) {
      if (mod.ecosystem === "go" && mod.moduleName) {
        goModules.push(mod.moduleName.replace(/\/+$/, ""));
      } else if (mod.ecosystem === "composer" && mod.psr4Autoload) {
        for (const [nsPrefix, rawDir] of Object.entries(mod.psr4Autoload)) {
          const cleanNs = nsPrefix.replace(/^\\+/, "").replace(/\\+$/, "");
          const cleanDir = String(Array.isArray(rawDir) ? rawDir[0] : rawDir).replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
          if (cleanNs) composerPsr4.push({ nsPrefix: cleanNs, baseDir: cleanDir });
        }
      }
    }
    // Match longest prefixes first
    goModules.sort((a, b) => b.length - a.length);
    composerPsr4.sort((a, b) => b.nsPrefix.length - a.nsPrefix.length);
  }

  for (const s of symbolInventory) {
    if (!symbolsByFileId.has(s.fileId)) {
      symbolsByFileId.set(s.fileId, []);
    }
    symbolsByFileId.get(s.fileId).push(s);
  }

  for (const f of files) {
    fileById.set(f.fileId, f);
    const normPath = normalizeRepoPath(f.identity?.relativePath || f.fileId);
    fileByPath.set(normPath, f);

    const lower = normPath.toLowerCase();
    if (!fileByPathLower.has(lower)) {
      fileByPathLower.set(lower, []);
    }
    fileByPathLower.get(lower).push(f);

    const dir = path.posix.dirname(normPath);
    const dirKey = dir === "." ? "" : dir;
    if (!filesByDir.has(dirKey)) {
      filesByDir.set(dirKey, []);
    }
    filesByDir.get(dirKey).push(f);

    const fileSyms = symbolsByFileId.get(f.fileId) || [];
    for (const s of fileSyms) {
      if ((s.kind === "package" || s.kind === "namespace") && s.name) {
        if (!filesByPackage.has(s.name)) {
          filesByPackage.set(s.name, []);
        }
        if (!filesByPackage.get(s.name).includes(f)) {
          filesByPackage.get(s.name).push(f);
        }
      }
    }
  }

  return {
    fileByPath,
    fileByPathLower,
    fileById,
    filesByDir,
    filesByPackage,
    symbolsByFileId,
    goModules,
    composerPsr4,
  };
}

/**
 * Searches `fileMap` for the first matching normalized candidate path.
 */
function matchFirstCandidate(candidates, fileMap) {
  for (const rawCandidate of candidates) {
    const candidate = normalizeRepoPath(rawCandidate);
    const matched = fileMap.get(candidate);
    if (matched) return matched;
  }
  return null;
}

/**
 * Generates file + index candidates for a base repo-relative path without traversing outside root.
 */
function buildExtensionCandidates(basePath, extensions = RESOLUTION_EXTENSIONS, indexFiles = INDEX_FILENAMES) {
  const candidates = basePath ? [basePath] : [];
  const ext = path.posix.extname(basePath).toLowerCase();
  const isKnownExt = Boolean(ext && extensions.includes(ext));
  if (!ext || !isKnownExt) {
    if (basePath) {
      for (const candidateExt of extensions) {
        candidates.push(`${basePath}${candidateExt}`);
      }
    }
    for (const idx of indexFiles) {
      candidates.push(basePath ? `${basePath}/${idx}` : idx);
    }
  } else if (ext === ".js" || ext === ".jsx" || ext === ".mjs") {
    // Support TS projects writing ESM imports with .js extensions
    const stem = basePath.slice(0, -ext.length);
    candidates.push(`${stem}.ts`, `${stem}.tsx`);
  }
  return candidates;
}

/**
 * Checks if path.posix.normalize escaped repository root.
 */
function escapesRepoRoot(normalizedPath) {
  return normalizedPath === ".." || normalizedPath.startsWith("../");
}

/**
 * Resolves Python absolute or relative imports (`import pkg.sub`, `from ..utils import fn`).
 */
function resolvePythonModulePath({ sourceDir, targetModule, importedSymbols, fileMap }) {
  const trimmed = targetModule.trim();
  const dotMatch = trimmed.match(/^(\.+)(.*)$/);

  if (dotMatch) {
    const dotCount = dotMatch[1].length;
    const remainder = dotMatch[2].replace(/\./g, "/").replace(/^\/+/, "");
    let baseDir = sourceDir === "." ? "" : sourceDir;

    for (let i = 1; i < dotCount; i++) {
      if (!baseDir) {
        return {
          isExternal: false,
          resolvedFileId: null,
          resolvedRelativePath: null,
          resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
        };
      }
      const next = path.posix.dirname(baseDir);
      baseDir = next === "." ? "" : next;
    }

    const joined = baseDir ? (remainder ? `${baseDir}/${remainder}` : baseDir) : remainder;
    const candidates = [];
    const matchedSubmodules = [];
    if (!remainder && Array.isArray(importedSymbols) && importedSymbols.length > 0) {
      for (const sym of importedSymbols) {
        const subPath = joined ? `${joined}/${sym}` : sym;
        const subCandidates = [`${subPath}.py`, `${subPath}.pyw`, `${subPath}/__init__.py`];
        candidates.push(...subCandidates);
        const subMatch = matchFirstCandidate(subCandidates, fileMap);
        if (subMatch) matchedSubmodules.push(subMatch.fileId);
      }
    }
    candidates.push(...buildExtensionCandidates(joined, [".py", ".pyw"], ["__init__.py"]));

    const matched = matchFirstCandidate(candidates, fileMap);
    if (matched) {
      return {
        isExternal: false,
        resolvedFileId: matched.fileId,
        resolvedRelativePath: matched.identity.relativePath,
        ...(matchedSubmodules.length > 1 ? { packageFileIds: Array.from(new Set(matchedSubmodules)) } : {}),
        resolutionError: null,
      };
    }

    return {
      isExternal: false,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: "MODULE_NOT_FOUND",
    };
  }

  // Absolute dotted Python import (check repo root and optional src/ root)
  const modPath = trimmed.replace(/\./g, "/");
  const absCandidates = [
    ...buildExtensionCandidates(modPath, [".py", ".pyw"], ["__init__.py"]),
    ...buildExtensionCandidates(`src/${modPath}`, [".py", ".pyw"], ["__init__.py"]),
  ];
  const matched = matchFirstCandidate(absCandidates, fileMap);
  if (matched) {
    return {
      isExternal: false,
      resolvedFileId: matched.fileId,
      resolvedRelativePath: matched.identity.relativePath,
      resolutionError: null,
    };
  }

  // External Python stdlib / third-party module (e.g. os, sys, flask)
  return {
    isExternal: true,
    resolvedFileId: null,
    resolvedRelativePath: null,
    resolutionError: null,
  };
}

/**
 * Resolves Rust `mod sub;` and `use crate::...` / `use super::...` / `use self::...`.
 */
function resolveRustModulePath({ sourceRelativePath, sourceDir, targetModule, importType, fileMap }) {
  const trimmed = targetModule.trim();
  const normSource = normalizeRepoPath(sourceRelativePath);
  const srcBase = path.posix.basename(normSource);
  const srcStem = path.posix.basename(normSource, ".rs");
  const isModContainer = srcBase === "lib.rs" || srcBase === "main.rs" || srcBase === "mod.rs";

  // Determine crate source root (prefer src/ if src/lib.rs or src/main.rs exists)
  let crateRoot = "";
  if (fileMap.has("src/lib.rs") || fileMap.has("src/main.rs") || normSource.startsWith("src/")) {
    crateRoot = "src";
  }

  if (importType === "rust_mod" || trimmed.startsWith("mod::")) {
    const modName = trimmed.replace(/^mod::/, "").trim();
    const modBaseDir = isModContainer
      ? (sourceDir === "." ? "" : sourceDir)
      : (sourceDir && sourceDir !== "." ? `${sourceDir}/${srcStem}` : srcStem);
    const targetPrefix = modBaseDir ? `${modBaseDir}/${modName}` : modName;
    const matched = matchFirstCandidate([`${targetPrefix}.rs`, `${targetPrefix}/mod.rs`], fileMap);
    if (matched) {
      return {
        isExternal: false,
        resolvedFileId: matched.fileId,
        resolvedRelativePath: matched.identity.relativePath,
        resolutionError: null,
      };
    }
    return {
      isExternal: false,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: "MODULE_NOT_FOUND",
    };
  }

  const isLocalRust = trimmed.startsWith("crate::") || trimmed.startsWith("super::") || trimmed.startsWith("self::");
  if (!isLocalRust) {
    return {
      isExternal: true,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: null,
    };
  }

  let baseDir = sourceDir === "." ? "" : sourceDir;
  let rest = trimmed;

  if (rest.startsWith("crate::")) {
    baseDir = crateRoot;
    rest = rest.slice("crate::".length);
  } else if (rest.startsWith("self::")) {
    rest = rest.slice("self::".length);
    if (!isModContainer) {
      baseDir = baseDir ? `${baseDir}/${srcStem}` : srcStem;
    }
  } else {
    // Count `super::` prefixes (from non-mod.rs file, one super moves up from file stem dir)
    let isNonModFile = !isModContainer;
    while (rest.startsWith("super::")) {
      rest = rest.slice("super::".length);
      if (isNonModFile) {
        isNonModFile = false; // current module sits in sourceDir directly
      } else {
        if (!baseDir) {
          return {
            isExternal: false,
            resolvedFileId: null,
            resolvedRelativePath: null,
            resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
          };
        }
        const parent = path.posix.dirname(baseDir);
        baseDir = parent === "." ? "" : parent;
      }
    }
  }

  const segments = rest.split("::").filter(Boolean);
  // Try longest module path prefix down to parent module (last segment is often a function/struct)
  for (let len = segments.length; len >= 1; len--) {
    const subPath = segments.slice(0, len).join("/");
    const joined = baseDir ? `${baseDir}/${subPath}` : subPath;
    const matched = matchFirstCandidate([`${joined}.rs`, `${joined}/mod.rs`], fileMap);
    if (matched) {
      return {
        isExternal: false,
        resolvedFileId: matched.fileId,
        resolvedRelativePath: matched.identity.relativePath,
        resolutionError: null,
      };
    }
  }

  // Fallback to crate root (lib.rs / main.rs) if item is imported from crate::item
  if (trimmed.startsWith("crate::") && segments.length === 1) {
    const rootCandidates = crateRoot
      ? [`${crateRoot}/lib.rs`, `${crateRoot}/main.rs`]
      : ["lib.rs", "main.rs"];
    const matched = matchFirstCandidate(rootCandidates, fileMap);
    if (matched) {
      return {
        isExternal: false,
        resolvedFileId: matched.fileId,
        resolvedRelativePath: matched.identity.relativePath,
        resolutionError: null,
      };
    }
  }

  return {
    isExternal: false,
    resolvedFileId: null,
    resolvedRelativePath: null,
    resolutionError: "MODULE_NOT_FOUND",
  };
}

/**
 * Finds matching local file(s) for package-oriented imports (Java, Kotlin, C#, PHP `use`, Go, Swift).
 */
function resolvePackageImport({ targetModule, importType, importedSymbols, repoContext, fileMap }) {
  const trimmed = targetModule.trim();
  const candidates = [];

  if (importType === "go_import") {
    const hasGoModules = repoContext && Array.isArray(repoContext.goModules) && repoContext.goModules.length > 0;

    // 1. Exact Go module path resolution using go.mod `module <name>` prefix
    if (hasGoModules) {
      for (const modName of repoContext.goModules) {
        if (trimmed === modName || trimmed.startsWith(`${modName}/`)) {
          const subDir = trimmed === modName ? "" : trimmed.slice(modName.length + 1);
          const dirFiles = repoContext.filesByDir.get(subDir) || [];
          const goFiles = dirFiles.filter((f) => normalizeRepoPath(f.identity.relativePath).endsWith(".go"));
          if (goFiles.length > 0) {
            return {
              isExternal: false,
              resolvedFileId: goFiles[0].fileId,
              resolvedRelativePath: goFiles[0].identity.relativePath,
              packageFileIds: goFiles.map((f) => f.fileId),
              resolutionError: null,
            };
          }
          return {
            isExternal: false,
            resolvedFileId: null,
            resolvedRelativePath: null,
            resolutionError: "MODULE_NOT_FOUND",
          };
        }
      }
      // When go.mod declares module path(s), non-matching package paths are external
      return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
    }

    // 2. Conservative suffix fallback only when go.mod wasn't supplied (e.g. "myrepo/internal/auth" -> "internal/auth")
    const segments = trimmed.split("/").filter(Boolean);
    const looksLikeExternalHost = segments.length >= 2 && segments[0].includes(".");
    if (repoContext && segments.length > 0) {
      let bestSegCount = 0;
      let bestMatches = [];
      for (const [dirPath, dirFiles] of repoContext.filesByDir.entries()) {
        if (!dirPath) continue;
        const dirSegCount = dirPath.split("/").filter(Boolean).length;
        if (looksLikeExternalHost && dirSegCount < 2) continue;
        if (trimmed === dirPath || trimmed.endsWith(`/${dirPath}`)) {
          const goFiles = dirFiles.filter((f) => normalizeRepoPath(f.identity.relativePath).endsWith(".go"));
          if (goFiles.length > 0) {
            if (dirSegCount > bestSegCount) {
              bestSegCount = dirSegCount;
              bestMatches = [goFiles];
            } else if (dirSegCount === bestSegCount) {
              bestMatches.push(goFiles);
            }
          }
        }
      }
      if (bestMatches.length === 1) {
        const goFiles = bestMatches[0];
        return {
          isExternal: false,
          resolvedFileId: goFiles[0].fileId,
          resolvedRelativePath: goFiles[0].identity.relativePath,
          packageFileIds: goFiles.map((f) => f.fileId),
          resolutionError: null,
        };
      }
      if (bestMatches.length > 1) {
        return { isExternal: false, resolvedFileId: null, resolvedRelativePath: null, resolutionError: "AMBIGUOUS_MODULE" };
      }
    }
    return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
  }

  if (importType === "php_use") {
    const cleanPhp = trimmed.replace(/^\\+/, "");
    // 1. Composer PSR-4 autoload prefix mapping (e.g. `"App\\": "src/"` + `App\Services\Auth`)
    if (repoContext && Array.isArray(repoContext.composerPsr4)) {
      for (const { nsPrefix, baseDir } of repoContext.composerPsr4) {
        if (cleanPhp === nsPrefix || cleanPhp.startsWith(`${nsPrefix}\\`)) {
          const rest = cleanPhp === nsPrefix ? "" : cleanPhp.slice(nsPrefix.length + 1).replace(/\\/g, "/");
          const candidate = baseDir ? (rest ? `${baseDir}/${rest}.php` : `${baseDir}.php`) : `${rest}.php`;
          const matched = matchFirstCandidate([candidate], fileMap);
          if (matched) {
            return {
              isExternal: false,
              resolvedFileId: matched.fileId,
              resolvedRelativePath: matched.identity.relativePath,
              resolutionError: null,
            };
          }
        }
      }
    }

    const parts = cleanPhp.split("\\").filter(Boolean);
    const symName = parts[parts.length - 1] || trimmed;
    const nsName = parts.slice(0, -1).join("\\");

    if (repoContext && nsName && repoContext.filesByPackage.has(nsName)) {
      const pkgFiles = repoContext.filesByPackage.get(nsName);
      const exactSymFile = pkgFiles.find((f) => {
        const syms = repoContext.symbolsByFileId.get(f.fileId) || [];
        return syms.some((s) => s.name === symName);
      });
      const chosen = exactSymFile || (pkgFiles.length === 1 ? pkgFiles[0] : null);
      if (chosen) {
        return {
          isExternal: false,
          resolvedFileId: chosen.fileId,
          resolvedRelativePath: chosen.identity.relativePath,
          packageFileIds: pkgFiles.map((f) => f.fileId),
          resolutionError: null,
        };
      }
    }

    // Fallback PSR-4 normalized path suffix match (segment-boundary enforced; exact case before case-insensitive)
    const slashPath = parts.join("/");
    const slashLower = slashPath.toLowerCase();
    const exactPhpMatches = [];
    const ciPhpMatches = [];
    for (const normPath of fileMap.keys()) {
      if (normPath === `${slashPath}.php` || normPath.endsWith(`/${slashPath}.php`)) {
        exactPhpMatches.push(fileMap.get(normPath));
      } else {
        const lowerPath = normPath.toLowerCase();
        if (lowerPath === `${slashLower}.php` || lowerPath.endsWith(`/${slashLower}.php`)) {
          ciPhpMatches.push(fileMap.get(normPath));
        }
      }
    }
    const phpMatches = exactPhpMatches.length > 0 ? exactPhpMatches : ciPhpMatches;
    if (phpMatches.length === 1) {
      return {
        isExternal: false,
        resolvedFileId: phpMatches[0].fileId,
        resolvedRelativePath: phpMatches[0].identity.relativePath,
        resolutionError: null,
      };
    }
    if (phpMatches.length > 1) {
      return { isExternal: false, resolvedFileId: null, resolvedRelativePath: null, resolutionError: "AMBIGUOUS_MODULE" };
    }

    return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
  }

  if (importType === "java_import" || importType === "kotlin_import" || importType === "csharp_using") {
    const clean = trimmed.replace(/\.\*$/, "");
    const parts = clean.split(".").filter(Boolean);
    const isWildcard = trimmed.endsWith(".*");
    const lastSeg = parts[parts.length - 1] || clean;
    const pkgPrefix = isWildcard ? clean : parts.slice(0, -1).join(".");

    const exts = importType === "java_import"
      ? [".java"]
      : (importType === "kotlin_import" ? [".kt", ".kts"] : [".cs"]);

    // 1. Package symbol lookup
    if (repoContext) {
      const lookupPackages = [];
      if (isWildcard || importType === "csharp_using") {
        if (clean) lookupPackages.push({ pkg: clean, sym: null });
      }
      if (!isWildcard && pkgPrefix) {
        lookupPackages.push({ pkg: pkgPrefix, sym: lastSeg });
      }
      for (const { pkg, sym } of lookupPackages) {
        if (repoContext.filesByPackage.has(pkg)) {
          const pkgFiles = repoContext.filesByPackage.get(pkg);
          const symMatch = sym
            ? pkgFiles.find((f) => (repoContext.symbolsByFileId.get(f.fileId) || []).some((s) => s.name === sym))
            : null;
          if (!sym || symMatch) {
            const chosen = symMatch || pkgFiles[0];
            if (chosen) {
              return {
                isExternal: false,
                resolvedFileId: chosen.fileId,
                resolvedRelativePath: chosen.identity.relativePath,
                packageFileIds: pkgFiles.map((f) => f.fileId),
                resolutionError: null,
              };
            }
          }
        }
      }
    }

    // 2. Repository file-path suffix lookup (e.g. com/app/utils/Helper.java or Helper.kt)
    const relPath = parts.join("/");
    for (const ext of exts) {
      candidates.push(`${relPath}${ext}`, `src/${relPath}${ext}`, `src/main/java/${relPath}${ext}`, `src/main/kotlin/${relPath}${ext}`);
    }
    const directMatch = matchFirstCandidate(candidates, fileMap);
    if (directMatch) {
      return {
        isExternal: false,
        resolvedFileId: directMatch.fileId,
        resolvedRelativePath: directMatch.identity.relativePath,
        resolutionError: null,
      };
    }

    const suffixMatches = [];
    for (const [normPath, fileEntry] of fileMap.entries()) {
      for (const ext of exts) {
        if (normPath.endsWith(`/${relPath}${ext}`) || normPath === `${relPath}${ext}`) {
          suffixMatches.push(fileEntry);
          break;
        }
      }
    }
    if (suffixMatches.length === 1) {
      return {
        isExternal: false,
        resolvedFileId: suffixMatches[0].fileId,
        resolvedRelativePath: suffixMatches[0].identity.relativePath,
        resolutionError: null,
      };
    }
    if (suffixMatches.length > 1) {
      return { isExternal: false, resolvedFileId: null, resolvedRelativePath: null, resolutionError: "AMBIGUOUS_MODULE" };
    }

    return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
  }

  if (importType === "swift_import") {
    const matchedSwiftFiles = [];
    for (const [normPath, fileEntry] of fileMap.entries()) {
      if (
        normPath.endsWith(".swift") &&
        (normPath === `${trimmed}.swift` || normPath.startsWith(`${trimmed}/`) || normPath.startsWith(`Sources/${trimmed}/`))
      ) {
        matchedSwiftFiles.push(fileEntry);
      }
    }
    if (matchedSwiftFiles.length > 0) {
      return {
        isExternal: false,
        resolvedFileId: matchedSwiftFiles[0].fileId,
        resolvedRelativePath: matchedSwiftFiles[0].identity.relativePath,
        packageFileIds: matchedSwiftFiles.map((f) => f.fileId),
        resolutionError: null,
      };
    }
    return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
  }

  // Fallback for unknown non-relative specifiers (check explicit relative handled outside)
  void importedSymbols;
  return { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null };
}

/**
 * Resolves a module specifier against a source file's repository-relative path.
 *
 * @param {object} params
 * @param {string} params.sourceRelativePath
 * @param {string} params.targetModule
 * @param {Map<string, object>} params.fileMap
 * @param {string} [params.importType]
 * @param {boolean} [params.isLocalHint]
 * @param {Array<string>} [params.importedSymbols]
 * @param {object} [params.repoContext]
 * @returns {{
 *   isExternal: boolean,
 *   resolvedFileId: string | null,
 *   resolvedRelativePath: string | null,
 *   packageFileIds?: string[],
 *   resolutionError: string | null
 * }}
 */
function resolveModulePath({
  sourceRelativePath,
  targetModule,
  fileMap,
  importType = null,
  isLocalHint = false,
  importedSymbols = [],
  repoContext = null,
}) {
  if (!targetModule || typeof targetModule !== "string") {
    return {
      isExternal: false,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: "EMPTY_MODULE_SPECIFIER",
    };
  }

  const trimmed = targetModule.trim();
  const effectiveImportType = importType || inferImportType(sourceRelativePath);
  const rawSourceDir = path.posix.dirname(normalizeRepoPath(sourceRelativePath));
  const sourceDir = rawSourceDir === "." ? "" : rawSourceDir;

  // Python relative & absolute dotted imports
  if (effectiveImportType === "python_import" || effectiveImportType === "python_from") {
    return resolvePythonModulePath({ sourceDir, targetModule: trimmed, importedSymbols, fileMap });
  }

  // Rust mod & use declarations
  if (effectiveImportType === "rust_mod" || effectiveImportType === "rust_use") {
    return resolveRustModulePath({
      sourceRelativePath,
      sourceDir,
      targetModule: trimmed,
      importType: effectiveImportType,
      fileMap,
    });
  }

  // C / C++ includes: system headers vs quoted local headers
  if (effectiveImportType === "c_include") {
    const isExplicitRelative = trimmed.startsWith("./") || trimmed.startsWith("../") || trimmed.startsWith("/");
    if (!isLocalHint && !isExplicitRelative) {
      return {
        isExternal: true,
        resolvedFileId: null,
        resolvedRelativePath: null,
        resolutionError: null,
      };
    }

    const joined = trimmed.startsWith("/")
      ? path.posix.normalize(trimmed.slice(1))
      : path.posix.normalize(sourceDir ? `${sourceDir}/${trimmed}` : trimmed);

    if (escapesRepoRoot(joined)) {
      return {
        isExternal: false,
        resolvedFileId: null,
        resolvedRelativePath: null,
        resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
      };
    }

    const cCandidates = [
      joined,
      normalizeRepoPath(trimmed),
      `include/${normalizeRepoPath(trimmed)}`,
      `src/${normalizeRepoPath(trimmed)}`,
    ];
    const matched = matchFirstCandidate(cCandidates, fileMap);
    if (matched) {
      return {
        isExternal: false,
        resolvedFileId: matched.fileId,
        resolvedRelativePath: matched.identity.relativePath,
        resolutionError: null,
      };
    }

    return {
      isExternal: false,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: "MODULE_NOT_FOUND",
    };
  }

  // Go relative vs repo package imports
  if (effectiveImportType === "go_import") {
    const isRelGo = trimmed.startsWith("./") || trimmed.startsWith("../") || trimmed === ".";
    if (isRelGo) {
      const targetDir = path.posix.normalize(sourceDir ? `${sourceDir}/${trimmed}` : trimmed);
      if (escapesRepoRoot(targetDir)) {
        return {
          isExternal: false,
          resolvedFileId: null,
          resolvedRelativePath: null,
          resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
        };
      }
      const normDir = normalizeRepoPath(targetDir);
      const goFiles = repoContext && repoContext.filesByDir.get(normDir)
        ? repoContext.filesByDir.get(normDir).filter((f) => normalizeRepoPath(f.identity.relativePath).endsWith(".go"))
        : [];
      if (goFiles.length > 0) {
        return {
          isExternal: false,
          resolvedFileId: goFiles[0].fileId,
          resolvedRelativePath: goFiles[0].identity.relativePath,
          packageFileIds: goFiles.map((f) => f.fileId),
          resolutionError: null,
        };
      }
      return { isExternal: false, resolvedFileId: null, resolvedRelativePath: null, resolutionError: "MODULE_NOT_FOUND" };
    }
    return resolvePackageImport({ targetModule: trimmed, importType: "go_import", importedSymbols, repoContext, fileMap });
  }

  // Package / namespace based imports (Java, Kotlin, C#, PHP use, Swift)
  if (
    effectiveImportType === "java_import" ||
    effectiveImportType === "kotlin_import" ||
    effectiveImportType === "csharp_using" ||
    effectiveImportType === "php_use" ||
    effectiveImportType === "swift_import"
  ) {
    return resolvePackageImport({
      targetModule: trimmed,
      importType: effectiveImportType,
      importedSymbols,
      repoContext,
      fileMap,
    });
  }

  // Standard relative path resolution (JS/TS, PHP require/include, etc.)
  const slashTrimmed = trimmed.replace(/\\/g, "/");
  const isExplicitRelative =
    slashTrimmed.startsWith("./") ||
    slashTrimmed.startsWith("../") ||
    slashTrimmed === "." ||
    slashTrimmed === "..";

  if (!isExplicitRelative && !slashTrimmed.startsWith("/")) {
    if (effectiveImportType === "php_require" && isLocalHint) {
      // PHP bare relative filename like `require 'helpers.php';` or `require 'sub/../../../secret.php';`
      const joined = path.posix.normalize(sourceDir ? `${sourceDir}/${slashTrimmed}` : slashTrimmed);
      if (escapesRepoRoot(joined)) {
        return {
          isExternal: false,
          resolvedFileId: null,
          resolvedRelativePath: null,
          resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
        };
      }
      const rootNorm = path.posix.normalize(slashTrimmed);
      const candidates = [...buildExtensionCandidates(joined, [".php"], ["index.php"])];
      if (!escapesRepoRoot(rootNorm)) {
        candidates.push(...buildExtensionCandidates(normalizeRepoPath(rootNorm), [".php"], ["index.php"]));
      }
      const matched = matchFirstCandidate(candidates, fileMap);
      if (matched) {
        return {
          isExternal: false,
          resolvedFileId: matched.fileId,
          resolvedRelativePath: matched.identity.relativePath,
          resolutionError: null,
        };
      }
      return {
        isExternal: false,
        resolvedFileId: null,
        resolvedRelativePath: null,
        resolutionError: "MODULE_NOT_FOUND",
      };
    }

    return {
      isExternal: true,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: null,
    };
  }

  let targetNormalized;
  if (slashTrimmed.startsWith("/")) {
    targetNormalized = path.posix.normalize(slashTrimmed.slice(1));
  } else {
    targetNormalized = path.posix.normalize(sourceDir ? `${sourceDir}/${slashTrimmed}` : slashTrimmed);
  }

  if (escapesRepoRoot(targetNormalized)) {
    return {
      isExternal: false,
      resolvedFileId: null,
      resolvedRelativePath: null,
      resolutionError: "PATH_TRAVERSAL_OUTSIDE_REPOSITORY",
    };
  }

  targetNormalized = normalizeRepoPath(targetNormalized);
  const candidates = buildExtensionCandidates(targetNormalized);
  const matched = matchFirstCandidate(candidates, fileMap);

  if (matched) {
    return {
      isExternal: false,
      resolvedFileId: matched.fileId,
      resolvedRelativePath: matched.identity.relativePath,
      resolutionError: null,
    };
  }

  return {
    isExternal: false,
    resolvedFileId: null,
    resolvedRelativePath: null,
    resolutionError: "MODULE_NOT_FOUND",
  };
}

/**
 * Resolves a single requested export/declaration inside a target file, following transitive re-exports safely.
 */
function resolveSingleExportSymbol({
  lookupName,
  isDefault,
  targetFileEntry,
  repoContext,
  _visited = new Set(),
  _depth = 0,
}) {
  if (!targetFileEntry || _depth > 8 || _visited.has(targetFileEntry.fileId)) {
    return { status: "unresolved", resolvedSymbolId: null };
  }

  const visited = new Set(_visited);
  visited.add(targetFileEntry.fileId);

  const targetEnvelope = targetFileEntry.envelope || {};
  const targetCode = targetEnvelope.code || (targetEnvelope.classification?.fileCategory === "code" ? targetEnvelope.structure : null);
  const targetExports = (targetCode && Array.isArray(targetCode.exports)) ? targetCode.exports : [];
  const targetSymbols = (repoContext && repoContext.symbolsByFileId.get(targetFileEntry.fileId)) || [];

  // Build non-export declaration map & export entry map
  const symbolMap = new Map();
  for (const sym of targetSymbols) {
    if (sym.kind === "export") continue;
    if (!symbolMap.has(sym.name)) {
      symbolMap.set(sym.name, []);
    }
    symbolMap.get(sym.name).push(sym);
  }

  // 1. Default export resolution
  if (isDefault || lookupName === "default") {
    const defaultExp = targetExports.find((e) => e.isDefault === true);
    if (defaultExp) {
      if (defaultExp.reexportFrom && repoContext) {
        const downMod = resolveModulePath({
          sourceRelativePath: targetFileEntry.identity.relativePath,
          targetModule: defaultExp.reexportFrom,
          fileMap: repoContext.fileByPath,
          repoContext,
        });
        if (downMod.resolvedFileId) {
          const downFile = repoContext.fileById.get(downMod.resolvedFileId);
          return resolveSingleExportSymbol({
            lookupName: defaultExp.localName || "default",
            isDefault: (defaultExp.localName || "default") === "default",
            targetFileEntry: downFile,
            repoContext,
            _visited: visited,
            _depth: _depth + 1,
          });
        }
      }

      const candidates = symbolMap.get(defaultExp.localName || defaultExp.name) || [];
      const matchingSym = candidates.find((s) => s.line === defaultExp.line) || candidates[0];
      const fallbackExportSym = !matchingSym
        ? targetSymbols.find((s) => s.kind === "export" && s.name === defaultExp.name && s.line === defaultExp.line)
        : null;
      const finalSym = matchingSym || fallbackExportSym;
      return {
        status: "resolved",
        resolvedSymbolId: finalSym ? finalSym.id : null,
        targetKind: finalSym ? finalSym.kind : "export",
        targetLine: defaultExp.line,
        location: defaultExp.location || (finalSym ? finalSym.location : null),
        resolvedTargetFileId: targetFileEntry.fileId,
        resolvedTargetRelativePath: targetFileEntry.identity.relativePath,
      };
    }
  }

  // 2. Explicit named / re-exported symbol match
  const explicitExp = targetExports.find((e) => !e.isWildcard && e.name === lookupName);
  if (explicitExp) {
    if (explicitExp.reexportFrom && repoContext) {
      const downMod = resolveModulePath({
        sourceRelativePath: targetFileEntry.identity.relativePath,
        targetModule: explicitExp.reexportFrom,
        fileMap: repoContext.fileByPath,
        repoContext,
      });
      if (downMod.resolvedFileId) {
        const downFile = repoContext.fileById.get(downMod.resolvedFileId);
        const downRes = resolveSingleExportSymbol({
          lookupName: explicitExp.localName || lookupName,
          isDefault: explicitExp.localName === "default",
          targetFileEntry: downFile,
          repoContext,
          _visited: visited,
          _depth: _depth + 1,
        });
        if (downRes.status === "resolved") {
          return { ...downRes, resolvedViaReExport: true };
        }
      }
    }

    const searchName = explicitExp.localName || explicitExp.name;
    const candidates = symbolMap.get(searchName) || symbolMap.get(lookupName) || [];
    const matchingSym = candidates.find((s) => s.line === explicitExp.line) || candidates[0];
    const fallbackSym = !matchingSym
      ? targetSymbols.find((s) => s.name === lookupName)
      : null;
    const finalSym = matchingSym || fallbackSym;
    return {
      status: "resolved",
      resolvedSymbolId: finalSym ? finalSym.id : null,
      targetKind: finalSym ? finalSym.kind : "export",
      targetLine: explicitExp.line,
      location: explicitExp.location || (finalSym ? finalSym.location : null),
      resolvedTargetFileId: targetFileEntry.fileId,
      resolvedTargetRelativePath: targetFileEntry.identity.relativePath,
    };
  }

  // 3. Wildcard re-exports (`export * from './sub'`)
  const wildcardExports = targetExports.filter((e) => e.isWildcard && e.reexportFrom);
  if (wildcardExports.length > 0 && repoContext) {
    const resolvedCandidates = [];
    for (const wExp of wildcardExports) {
      const downMod = resolveModulePath({
        sourceRelativePath: targetFileEntry.identity.relativePath,
        targetModule: wExp.reexportFrom,
        fileMap: repoContext.fileByPath,
        repoContext,
      });
      if (downMod.resolvedFileId) {
        const downFile = repoContext.fileById.get(downMod.resolvedFileId);
        const downRes = resolveSingleExportSymbol({
          lookupName,
          isDefault: false,
          targetFileEntry: downFile,
          repoContext,
          _visited: visited,
          _depth: _depth + 1,
        });
        if (downRes.status === "resolved") {
          resolvedCandidates.push(downRes);
        }
      }
    }
    if (resolvedCandidates.length === 1) {
      return { ...resolvedCandidates[0], resolvedViaReExport: true };
    }
    if (resolvedCandidates.length > 1) {
      return {
        status: "ambiguous",
        resolvedSymbolId: null,
        candidateCount: resolvedCandidates.length,
        candidateIds: resolvedCandidates.map((c) => c.resolvedSymbolId).filter(Boolean),
      };
    }
  }

  // 4. Direct declaration lookup (primarily for non-explicit-export languages & CJS modules)
  const rawMatchingSymbols = symbolMap.get(lookupName) || [];
  // Collapse multiple symbol records emitted for the exact same declaration (e.g. class vs struct at same line)
  const matchingByLine = new Map();
  for (const s of rawMatchingSymbols) {
    const key = `${s.name}@${s.line}`;
    const existing = matchingByLine.get(key);
    if (!existing || (existing.kind === "class" && s.kind !== "class")) {
      matchingByLine.set(key, s);
    }
  }
  const matchingSymbols = Array.from(matchingByLine.values());

  if (matchingSymbols.length === 1) {
    const singleSym = matchingSymbols[0];
    return {
      status: "resolved",
      resolvedSymbolId: singleSym.id,
      targetKind: singleSym.kind,
      targetLine: singleSym.line,
      location: singleSym.location,
      resolvedTargetFileId: targetFileEntry.fileId,
      resolvedTargetRelativePath: targetFileEntry.identity.relativePath,
    };
  }

  if (matchingSymbols.length > 1) {
    return {
      status: "ambiguous",
      resolvedSymbolId: null,
      candidateCount: matchingSymbols.length,
      candidateIds: matchingSymbols.map((s) => s.id),
    };
  }

  return { status: "unresolved", resolvedSymbolId: null };
}

/**
 * Resolves imported symbols from target file's exports and declarations.
 *
 * @param {object} params
 * @param {Array<string>} params.importedSymbols
 * @param {Array<object>} [params.symbolBindings]
 * @param {string} params.importType
 * @param {object} params.targetFileEntry
 * @param {Array<object>} params.targetFileSymbols
 * @param {Array<string>} [params.packageFileIds]
 * @param {object} [params.repoContext]
 * @returns {Array<object>}
 */
function resolveImportedSymbols({
  importedSymbols = [],
  symbolBindings = [],
  importType,
  targetFileEntry,
  targetFileSymbols = [],
  packageFileIds = null,
  repoContext = null,
}) {
  const results = [];
  if (!targetFileEntry) return results;

  // Ensure repoContext is always available even when resolveImportedSymbols is called directly
  const effectiveContext = repoContext || buildRepoContext([targetFileEntry], targetFileSymbols);

  const normalizedBindings = Array.isArray(symbolBindings) && symbolBindings.length > 0
    ? symbolBindings
    : importedSymbols.map((s) => ({
        importedName: s,
        localName: s,
        isDefault: s === "default",
        isNamespace: s === "*",
      }));

  // If no specific imported symbols listed (e.g. side-effect or wildcard import)
  if (normalizedBindings.length === 0) {
    results.push({
      importedName: "*",
      localName: "*",
      resolvedSymbolId: null,
      status: "namespace",
      note: "Full module namespace or side-effect import",
    });
    return results;
  }

  // Namespace-level package imports (Go packages, C/C++ includes, PHP includes, Swift modules)
  for (const binding of normalizedBindings) {
    if (binding.isNamespace || binding.importedName === "*") {
      results.push({
        importedName: "*",
        localName: binding.localName || "*",
        resolvedSymbolId: null,
        status: "namespace",
        resolvedTargetFileId: targetFileEntry.fileId,
        resolvedTargetRelativePath: targetFileEntry.identity.relativePath,
        note: `Namespace binding '${binding.localName || "*"}'`,
      });
      continue;
    }

    // Search primary file first, then sibling package files (Java/Kotlin/C#/Go multi-file packages)
    const candidateFiles = [targetFileEntry];
    if (Array.isArray(packageFileIds) && effectiveContext.fileById) {
      for (const pId of packageFileIds) {
        if (pId !== targetFileEntry.fileId && effectiveContext.fileById.has(pId)) {
          candidateFiles.push(effectiveContext.fileById.get(pId));
        }
      }
    }

    let finalRes = null;
    for (const candFile of candidateFiles) {
      const res = resolveSingleExportSymbol({
        lookupName: binding.importedName,
        isDefault: !!binding.isDefault,
        targetFileEntry: candFile,
        repoContext: effectiveContext,
      });
      if (res.status === "resolved" || res.status === "ambiguous") {
        finalRes = res;
        break;
      }
      if (!finalRes) finalRes = res;
    }

    finalRes = finalRes || { status: "unresolved", resolvedSymbolId: null };

    if (finalRes.status === "resolved") {
      results.push({
        importedName: binding.importedName,
        localName: binding.localName || binding.importedName,
        resolvedSymbolId: finalRes.resolvedSymbolId,
        status: "resolved",
        targetKind: finalRes.targetKind,
        targetLine: finalRes.targetLine,
        location: finalRes.location,
        resolvedTargetFileId: finalRes.resolvedTargetFileId || targetFileEntry.fileId,
        resolvedTargetRelativePath: finalRes.resolvedTargetRelativePath || targetFileEntry.identity.relativePath,
        resolvedViaReExport: !!finalRes.resolvedViaReExport,
      });
    } else if (finalRes.status === "ambiguous") {
      results.push({
        importedName: binding.importedName,
        localName: binding.localName || binding.importedName,
        resolvedSymbolId: null,
        status: "ambiguous",
        candidateCount: finalRes.candidateCount,
        candidateIds: finalRes.candidateIds,
      });
    } else {
      // Python `from . import submod` imports a submodule file directly as a namespace binding
      const pySubmodFile = importType === "python_from"
        ? candidateFiles.find((cf) => {
            const rp = normalizeRepoPath(cf.identity?.relativePath || "");
            return (
              rp === `${binding.importedName}.py` ||
              rp === `${binding.importedName}.pyw` ||
              rp.endsWith(`/${binding.importedName}.py`) ||
              rp.endsWith(`/${binding.importedName}.pyw`) ||
              rp === `${binding.importedName}/__init__.py` ||
              rp.endsWith(`/${binding.importedName}/__init__.py`)
            );
          })
        : null;
      if (pySubmodFile) {
        results.push({
          importedName: binding.importedName,
          localName: binding.localName || binding.importedName,
          resolvedSymbolId: null,
          status: "namespace",
          resolvedTargetFileId: pySubmodFile.fileId,
          resolvedTargetRelativePath: pySubmodFile.identity.relativePath,
        });
      } else if (importType === "csharp_using" || ((importType === "java_import" || importType === "kotlin_import") && binding.importedName.includes("."))) {
        // Java/Kotlin wildcard imports or C# namespace `using System.Linq` shouldn't warn on namespace symbol
        results.push({
          importedName: binding.importedName,
          localName: binding.localName || binding.importedName,
          resolvedSymbolId: null,
          status: "namespace",
        });
      } else {
        results.push({
          importedName: binding.importedName,
          localName: binding.localName || binding.importedName,
          resolvedSymbolId: null,
          status: "unresolved",
        });
      }
    }
  }

  return results;
}

/**
 * Merges importedSymbols, symbolBindings, and resolvedSymbols onto an existing deduplicated edge.
 */
function mergeIntoExistingEdge(existingEdge, additions) {
  for (const sym of additions.importedSymbols || []) {
    if (!existingEdge.importedSymbols.includes(sym)) {
      existingEdge.importedSymbols.push(sym);
    }
  }
  if (!Array.isArray(existingEdge.symbolBindings)) {
    existingEdge.symbolBindings = [];
  }
  for (const b of additions.symbolBindings || []) {
    const dup = existingEdge.symbolBindings.some(
      (eb) => eb.importedName === b.importedName && eb.localName === b.localName
    );
    if (!dup) {
      existingEdge.symbolBindings.push(b);
    }
  }
  for (const rs of additions.resolvedSymbols || []) {
    const dup = existingEdge.resolvedSymbols.some(
      (ers) => ers.importedName === rs.importedName && (ers.localName || ers.importedName) === (rs.localName || rs.importedName)
    );
    if (!dup) {
      existingEdge.resolvedSymbols.push(rs);
    }
  }
}

/**
 * Builds the complete resolved dependency graph for the repository.
 *
 * @param {object} params
 * @param {Array<object>} params.files - Inventory files array
 * @param {Array<object>} params.symbolInventory - Complete symbol inventory items
 * @param {Array<object>} params.dependencyDeclarations - Declared dependencies from Step 6
 * @returns {{
 *   resolvedGraph: object,
 *   resolutionDiagnostics: Array<object>
 * }}
 */
function resolveRepositoryDependencies({
  files = [],
  symbolInventory = [],
  dependencyDeclarations = [],
  ecosystem = null,
}) {
  const diagnostics = [];
  const repoContext = buildRepoContext(files, symbolInventory, ecosystem);

  const nodes = [];
  const edges = [];
  const edgeMap = new Map(); // Deduplicate edges per (sourceFileId, resolvedTarget/specifier, status)
  const fileLanguageById = new Map();
  const activeSourceLanguages = new Set();

  let resolvedModulesCount = 0;
  let unresolvedModulesCount = 0;
  let externalModulesCount = 0;
  let resolvedSymbolsCount = 0;
  let unresolvedSymbolsCount = 0;

  for (const f of files) {
    const langKey = normalizeLanguageKey(f.classification?.language || "");
    fileLanguageById.set(f.fileId, f.classification?.language || "");
    if (f.classification?.fileCategory === "code" && langKey !== "unknown") {
      activeSourceLanguages.add(langKey);
    }
    nodes.push({
      fileId: f.fileId,
      relativePath: f.identity.relativePath,
      language: f.classification.language,
      fileCategory: f.classification.fileCategory,
    });
  }

  const undeclaredEmitted = new Set();

  function classifyExternalDependency(sourceLanguage, sourceRelativePath, targetModule, importType, line) {
    if (isStdlibModule(sourceLanguage, targetModule, importType)) {
      return {
        apiOrigin: "stdlib",
        manifestStatus: "stdlib",
        packageRef: null,
        framework: null,
      };
    }

    const match = ecosystem && ecosystem._helpers && ecosystem._helpers.matchExternalPackage
      ? ecosystem._helpers.matchExternalPackage(sourceLanguage, targetModule)
      : null;

    if (match && match.manifestDeclared && match.packageRecord) {
      const pkg = match.packageRecord;
      if (Array.isArray(pkg.usedInFiles) && sourceRelativePath && !pkg.usedInFiles.includes(sourceRelativePath)) {
        pkg.usedInFiles.push(sourceRelativePath);
      }
      return {
        apiOrigin: match.matchedFramework ? "framework" : "third_party",
        manifestStatus: "declared",
        packageRef: {
          name: pkg.name,
          declaredVersion: pkg.declaredVersion || null,
          lockedVersion: pkg.lockedVersion || null,
          manifestDeclared: true,
          dependencyDepth: pkg.dependencyDepth || "direct",
        },
        framework: match.matchedFramework || null,
      };
    }

    const fallbackName = match ? match.candidateName : extractEcosystemPackageName(sourceLanguage, targetModule);
    const hasManifestForLang = Boolean(match && match.hasManifestForLanguage);
    if (ecosystem && hasManifestForLang && fallbackName) {
      const warnKey = `${sourceRelativePath}::${fallbackName}`;
      if (!undeclaredEmitted.has(warnKey)) {
        undeclaredEmitted.add(warnKey);
        ecosystem.diagnostics.push({
          severity: "warning",
          code: "UNDECLARED_EXTERNAL_IMPORT",
          message: `External package '${fallbackName}' imported by '${sourceRelativePath}' is not declared in repository manifests.`,
          relativePath: sourceRelativePath,
          packageName: fallbackName,
          line: line || null,
        });
      }
    }

    if (match && match.matchedFramework) {
      return {
        apiOrigin: "framework",
        manifestStatus: hasManifestForLang ? "undeclared" : "no_manifest",
        packageRef: fallbackName
          ? { name: fallbackName, declaredVersion: null, lockedVersion: null, manifestDeclared: false, dependencyDepth: null }
          : null,
        framework: match.matchedFramework,
      };
    }

    return {
      apiOrigin: "unknown",
      manifestStatus: hasManifestForLang ? "undeclared" : "no_manifest",
      packageRef: fallbackName
        ? { name: fallbackName, declaredVersion: null, lockedVersion: null, manifestDeclared: false, dependencyDepth: null }
        : null,
      framework: null,
    };
  }

  for (const dep of dependencyDeclarations) {
    const {
      sourceFileId,
      sourceRelativePath,
      targetModule,
      isExternal: declaredExternal = false,
      isLocalHint = false,
      importType,
      importedSymbols = [],
      symbolBindings = [],
      line,
      location,
    } = dep;

    // Preserve explicit external flag for C/C++ angle-bracket headers & unknown external specifiers
    const modResolution = (importType === "c_include" && declaredExternal)
      ? { isExternal: true, resolvedFileId: null, resolvedRelativePath: null, resolutionError: null }
      : resolveModulePath({
          sourceRelativePath,
          targetModule,
          fileMap: repoContext.fileByPath,
          importType,
          isLocalHint,
          importedSymbols,
          repoContext,
        });

    if (modResolution.isExternal) {
      const dedupKey = `${sourceFileId}::EXT::${targetModule}`;
      if (edgeMap.has(dedupKey)) {
        mergeIntoExistingEdge(edgeMap.get(dedupKey), { importedSymbols, symbolBindings, resolvedSymbols: [] });
        continue;
      }

      const sourceLang = dep.sourceLanguage || fileLanguageById.get(sourceFileId) || "";
      const originInfo = classifyExternalDependency(sourceLang, sourceRelativePath, targetModule, importType, line);

      externalModulesCount++;
      const edge = {
        sourceFileId,
        sourceRelativePath,
        targetModule,
        targetFileId: null,
        targetRelativePath: null,
        isExternal: true,
        resolved: true,
        apiOrigin: originInfo.apiOrigin,
        manifestStatus: originInfo.manifestStatus,
        ...(originInfo.packageRef ? { packageRef: originInfo.packageRef } : {}),
        ...(originInfo.framework ? { framework: originInfo.framework } : {}),
        importType,
        importedSymbols: [...importedSymbols],
        symbolBindings: [...symbolBindings],
        resolvedSymbols: [],
        line,
        location,
      };
      edgeMap.set(dedupKey, edge);
      edges.push(edge);
      continue;
    }

    if (modResolution.resolvedFileId) {
      const targetFileEntry = repoContext.fileById.get(modResolution.resolvedFileId);
      const targetSymbols = repoContext.symbolsByFileId.get(modResolution.resolvedFileId) || [];

      const symbolResults = resolveImportedSymbols({
        importedSymbols,
        symbolBindings,
        importType,
        targetFileEntry,
        targetFileSymbols: targetSymbols,
        packageFileIds: modResolution.packageFileIds || null,
        repoContext,
      });

      const dedupKey = `${sourceFileId}::LOCAL::${modResolution.resolvedFileId}`;
      const existing = edgeMap.get(dedupKey);

      for (const sr of symbolResults) {
        if (existing) {
          const alreadySeen = existing.resolvedSymbols.some(
            (ers) => ers.importedName === sr.importedName && (ers.localName || ers.importedName) === (sr.localName || sr.importedName)
          );
          if (alreadySeen) continue;
        }
        if (sr.status === "resolved") {
          resolvedSymbolsCount++;
        } else if (sr.status === "unresolved") {
          unresolvedSymbolsCount++;
          diagnostics.push({
            severity: "warning",
            code: "UNRESOLVED_SYMBOL",
            message: `Symbol '${sr.importedName}' imported from '${targetModule}' is not exported by '${modResolution.resolvedRelativePath}'.`,
            fileId: sourceFileId,
            relativePath: sourceRelativePath,
            line,
            importedName: sr.importedName,
          });
        } else if (sr.status === "ambiguous") {
          diagnostics.push({
            severity: "warning",
            code: "AMBIGUOUS_SYMBOL",
            message: `Symbol '${sr.importedName}' in '${modResolution.resolvedRelativePath}' has multiple declarations.`,
            fileId: sourceFileId,
            relativePath: sourceRelativePath,
            line,
            importedName: sr.importedName,
          });
        }
      }

      if (existing) {
        mergeIntoExistingEdge(existing, {
          importedSymbols,
          symbolBindings,
          resolvedSymbols: symbolResults,
        });
        continue;
      }

      resolvedModulesCount++;
      const edge = {
        sourceFileId,
        sourceRelativePath,
        targetModule,
        targetFileId: modResolution.resolvedFileId,
        targetRelativePath: modResolution.resolvedRelativePath,
        packageFileIds: modResolution.packageFileIds || undefined,
        isExternal: false,
        resolved: true,
        apiOrigin: "project",
        importType,
        importedSymbols: [...importedSymbols],
        symbolBindings: [...symbolBindings],
        resolvedSymbols: symbolResults,
        line,
        location,
      };
      edgeMap.set(dedupKey, edge);
      edges.push(edge);
    } else {
      const errorCode = modResolution.resolutionError || "UNRESOLVED_MODULE";
      const dedupKey = `${sourceFileId}::UNRES::${targetModule}::${errorCode}`;
      if (edgeMap.has(dedupKey)) {
        mergeIntoExistingEdge(edgeMap.get(dedupKey), { importedSymbols, symbolBindings, resolvedSymbols: [] });
        continue;
      }

      unresolvedModulesCount++;
      diagnostics.push({
        severity: errorCode === "PATH_TRAVERSAL_OUTSIDE_REPOSITORY" ? "error" : "warning",
        code: errorCode,
        message: errorCode === "PATH_TRAVERSAL_OUTSIDE_REPOSITORY"
          ? `Module path '${targetModule}' resolves outside the repository boundary.`
          : errorCode === "AMBIGUOUS_MODULE"
            ? `Module '${targetModule}' referenced in '${sourceRelativePath}' matches multiple repository files ambiguously.`
            : `Module '${targetModule}' referenced in '${sourceRelativePath}' could not be resolved inside the repository.`,
        fileId: sourceFileId,
        relativePath: sourceRelativePath,
        line,
        targetModule,
      });

      const edge = {
        sourceFileId,
        sourceRelativePath,
        targetModule,
        targetFileId: null,
        targetRelativePath: null,
        isExternal: false,
        resolved: false,
        apiOrigin: "project",
        resolutionError: errorCode,
        importType,
        importedSymbols: [...importedSymbols],
        symbolBindings: [...symbolBindings],
        resolvedSymbols: [],
        line,
        location,
      };
      edgeMap.set(dedupKey, edge);
      edges.push(edge);
    }
  }

  const circularDependencyChains = detectCircularDependencies(edges);
  for (const cycle of circularDependencyChains) {
    diagnostics.push({
      severity: "info",
      code: "CIRCULAR_DEPENDENCY",
      message: `Circular dependency detected: ${cycle.join(" -> ")}`,
      cycle,
    });
  }

  // Record unused direct runtime dependencies when code files for that ecosystem were audited
  if (ecosystem && Array.isArray(ecosystem.packages)) {
    const ecoToLangs = {
      npm: ["javascript", "typescript"],
      pypi: ["python"],
      go: ["go"],
      cargo: ["rust"],
      composer: ["php"],
      maven: ["java", "kotlin"],
      gradle: ["java", "kotlin"],
      nuget: ["c_sharp"],
      swiftpm: ["swift"],
      vcpkg: ["c", "cpp"],
      conan: ["c", "cpp"],
    };
    for (const pkg of ecosystem.packages) {
      if (pkg.dependencyDepth !== "direct" || pkg.scope !== "runtime") continue;
      if (pkg.usedInFiles && pkg.usedInFiles.length > 0) continue;
      const langsForEco = ecoToLangs[pkg.ecosystem] || [];
      const hasMatchingCode = langsForEco.some((l) => activeSourceLanguages.has(l));
      if (hasMatchingCode) {
        ecosystem.diagnostics.push({
          severity: "info",
          code: "UNUSED_DECLARED_DEPENDENCY",
          message: `Direct runtime dependency '${pkg.name}' declared in '${pkg.sourceFile || pkg.ecosystem}' was not imported by analyzed source files.`,
          packageName: pkg.name,
          ecosystem: pkg.ecosystem,
          sourceFile: pkg.sourceFile || null,
        });
      }
    }
  }

  const resolvedGraph = {
    schemaVersion: "1.0.0",
    stats: {
      totalEdges: edges.length,
      resolvedModulesCount,
      unresolvedModulesCount,
      externalModulesCount,
      resolvedSymbolsCount,
      unresolvedSymbolsCount,
      circularDependenciesCount: circularDependencyChains.length,
    },
    nodes,
    edges,
    circularDependencies: circularDependencyChains,
  };

  return {
    resolvedGraph,
    resolutionDiagnostics: diagnostics,
  };
}

/**
 * Detects circular module dependency chains using DFS.
 * @param {Array<object>} edges
 * @returns {Array<string[]>} List of circular dependency paths
 */
function detectCircularDependencies(edges) {
  const adj = new Map();

  for (const edge of edges) {
    if (edge.resolved && !edge.isExternal && edge.targetRelativePath && edge.sourceRelativePath !== edge.targetRelativePath) {
      if (!adj.has(edge.sourceRelativePath)) {
        adj.set(edge.sourceRelativePath, new Set());
      }
      adj.get(edge.sourceRelativePath).add(edge.targetRelativePath);
    }
  }

  const cycles = [];
  const visited = new Set();
  const recursionStack = new Set();
  const currentPath = [];

  function dfs(node) {
    visited.add(node);
    recursionStack.add(node);
    currentPath.push(node);

    const neighbors = adj.get(node) || [];
    for (const neighbor of neighbors) {
      if (!visited.has(neighbor)) {
        dfs(neighbor);
      } else if (recursionStack.has(neighbor)) {
        const cycleStartIndex = currentPath.indexOf(neighbor);
        if (cycleStartIndex !== -1) {
          const cycle = currentPath.slice(cycleStartIndex).concat(neighbor);
          cycles.push(cycle);
        }
      }
    }

    currentPath.pop();
    recursionStack.delete(node);
  }

  for (const node of adj.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }

  return cycles;
}

module.exports = {
  RESOLUTION_EXTENSIONS,
  INDEX_FILENAMES,
  normalizeRepoPath,
  resolveModulePath,
  resolveImportedSymbols,
  resolveRepositoryDependencies,
  detectCircularDependencies,
};
