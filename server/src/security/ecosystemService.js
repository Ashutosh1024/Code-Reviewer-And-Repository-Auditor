/**
 * @file ecosystemService.js
 * Milestones M4 & E2/E3 — Offline Framework & Language Ecosystem Metadata Layer.
 *
 * Aggregates declared package manifests, lockfiles (`package-lock.json`, `npm-shrinkwrap.json`),
 * repository module metadata (`go.mod` module, `composer.json` PSR-4, `.csproj` SDK/TargetFramework,
 * `package.json` workspaces/exports), and code-level imports into an evidence-backed Schema v1.0.0
 * ecosystem profile that feeds dependency resolution, call graph, security, and reporting.
 *
 * Never integrates online/offline CVE databases (`vulnerabilityDatabaseAvailable: false`).
 */

const { getDefaultRegistry } = require("./registry");
const { normalizeLanguageKey, extractEcosystemPackageName } = require("../services/ecosystemCatalogs");
const {
  checkVersionConstraintCompatibility,
  evaluatePackageVersionCompatibility,
} = require("./versionConstraint");

const ECOSYSTEM_SCHEMA_VERSION = "1.0.0";

function canonicalPackageName(pkgName, ecosystem) {
  if (!pkgName || typeof pkgName !== "string") return "";
  const cleaned = pkgName.trim();
  if (ecosystem === "pypi") {
    return cleaned.replace(/[-_.]+/g, "-").toLowerCase();
  }
  if (ecosystem === "cargo") {
    return cleaned.replace(/[-_]+/g, "-").toLowerCase();
  }
  return cleaned.toLowerCase();
}

function packageMatchesPattern(pkgName, pattern, ecosystem) {
  const pNorm = canonicalPackageName(pkgName, ecosystem);
  const patNorm = canonicalPackageName(pattern, ecosystem);
  if (!pNorm || !patNorm) return false;
  if (pNorm === patNorm) return true;
  // Exact scoped/artifact boundary match only (no arbitrary substring matches)
  if (pNorm.startsWith(`${patNorm}:`) || pNorm.startsWith(`${patNorm}/`) || pNorm.startsWith(`${patNorm}.`)) {
    return true;
  }
  if (patNorm.endsWith(`:${pNorm}`) || pNorm.endsWith(`:${patNorm}`)) {
    return true;
  }
  return false;
}

function buildEcosystemMetadata({ files = [] } = {}) {
  const registry = getDefaultRegistry();
  const packs = registry.getFrameworkPacks();

  const ecosystemSet = new Set();
  const manifests = [];
  const repositoryModules = [];
  const diagnostics = [];
  const frameworkSignals = new Map(); // fwId -> { pack, manifestHits: Set, importHits: Set }

  // Consolidated package map: `${ecosystem}::${canonicalName}` -> record
  const packageMap = new Map();
  // Track declared versions across different manifest files for conflict detection
  const declaredVersionsByPkg = new Map(); // `${ecosystem}::${canonicalName}` -> Array<{ version, file }>

  const recordFrameworkSignal = (fw, kind, evidence) => {
    if (!fw) return;
    if (!frameworkSignals.has(fw.id)) {
      frameworkSignals.set(fw.id, {
        pack: fw,
        manifestHits: new Set(),
        importHits: new Set(),
      });
    }
    const entry = frameworkSignals.get(fw.id);
    if (kind === "manifest") entry.manifestHits.add(evidence);
    else entry.importHits.add(evidence);
  };

  for (const file of files) {
    const env = file && file.envelope ? file.envelope : file;
    const relPath =
      (file && file.identity && file.identity.relativePath) ||
      (env && env.identity && env.identity.relativePath) ||
      (file && file.relativePath) ||
      (env && env.relativePath) ||
      (env && env.originalName) ||
      (file && file.fileId) ||
      "";

    const manifest =
      (env && env.extractedData && env.extractedData.manifest) ||
      (env && env.configuration && env.configuration.data && env.configuration.data.manifest) ||
      (env && env.data && env.data.extractedData && env.data.extractedData.manifest) ||
      null;

    if (manifest && manifest.isManifest && manifest.ecosystem) {
      ecosystemSet.add(manifest.ecosystem);
      manifests.push({
        ecosystem: manifest.ecosystem,
        manifestType: manifest.manifestType,
        relativePath: relPath,
        packageCount: manifest.packageCount || (manifest.packages ? manifest.packages.length : 0),
        status: manifest.status || "parsed",
        isLockfile: Boolean(manifest.isLockfile),
        diagnostics: Array.isArray(manifest.diagnostics) ? manifest.diagnostics : [],
      });

      if (Array.isArray(manifest.diagnostics)) {
        for (const d of manifest.diagnostics) {
          diagnostics.push({ ...d, relativePath: d.relativePath || relPath });
        }
      }

      if (manifest.projectMeta) {
        repositoryModules.push({
          ...manifest.projectMeta,
          sourceFile: relPath,
        });

        // `.csproj` SDK `Microsoft.NET.Sdk.Web` is direct manifest evidence for ASP.NET Core
        if (
          manifest.ecosystem === "nuget" &&
          typeof manifest.projectMeta.sdk === "string" &&
          manifest.projectMeta.sdk.toLowerCase().includes("microsoft.net.sdk.web")
        ) {
          const aspFw = packs.find((p) => p.id === "aspnet");
          if (aspFw) recordFrameworkSignal(aspFw, "manifest", `${relPath}:Sdk=${manifest.projectMeta.sdk}`);
        }
      }

      for (const pkg of manifest.packages || []) {
        const canon = canonicalPackageName(pkg.name, manifest.ecosystem);
        const key = `${manifest.ecosystem}::${canon}`;

        if (!manifest.isLockfile && pkg.declaredVersion != null) {
          if (!declaredVersionsByPkg.has(key)) declaredVersionsByPkg.set(key, []);
          declaredVersionsByPkg.get(key).push({ version: pkg.declaredVersion, file: relPath });
        }

        if (!packageMap.has(key)) {
          packageMap.set(key, {
            name: pkg.name,
            canonicalName: canon,
            ecosystem: manifest.ecosystem,
            dependencyDepth: pkg.dependencyDepth || "direct",
            scope: pkg.scope || "runtime",
            declaredVersion: manifest.isLockfile ? null : (pkg.declaredVersion || pkg.version || "*"),
            lockedVersion: manifest.isLockfile ? (pkg.lockedVersion || pkg.version || null) : (pkg.lockedVersion || null),
            version: pkg.lockedVersion || pkg.declaredVersion || pkg.version || "*",
            versionSource: pkg.versionSource || (manifest.isLockfile ? "lockfile" : "declared"),
            sourceFile: manifest.isLockfile ? null : relPath,
            lockfileSource: manifest.isLockfile ? relPath : null,
            parentPackage: pkg.parentPackage || null,
            usedInFiles: [],
          });
        } else {
          const cur = packageMap.get(key);
          if (manifest.isLockfile) {
            cur.lockedVersion = pkg.lockedVersion || pkg.version || cur.lockedVersion;
            cur.lockfileSource = cur.lockfileSource || relPath;
            cur.version = cur.lockedVersion || cur.declaredVersion || cur.version;
            cur.versionSource = cur.declaredVersion ? "lockfile+declared" : "lockfile";
            if (!cur.sourceFile && pkg.dependencyDepth) cur.dependencyDepth = pkg.dependencyDepth;
            if (!cur.parentPackage && pkg.parentPackage) cur.parentPackage = pkg.parentPackage;
          } else {
            cur.declaredVersion = pkg.declaredVersion || pkg.version || cur.declaredVersion;
            cur.sourceFile = cur.sourceFile || relPath;
            cur.dependencyDepth = pkg.dependencyDepth || "direct";
            cur.version = cur.lockedVersion || cur.declaredVersion || cur.version;
            cur.versionSource = cur.lockedVersion ? "lockfile+declared" : "declared";
          }
        }

        for (const fw of packs) {
          const fwEcos = fw.ecosystems || [];
          const ecoCompat = fwEcos.length === 0 || fwEcos.includes(manifest.ecosystem);
          if (ecoCompat && (fw.packages || []).some((fp) => packageMatchesPattern(pkg.name, fp, manifest.ecosystem))) {
            recordFrameworkSignal(fw, "manifest", `${relPath}:${pkg.name}`);
          }
        }
      }
    }

    // Code-level imports & file-detected frameworks from universalProcessor
    const fileFw = env && env.code && env.code.metadata && env.code.metadata.detectedFrameworks;
    if (Array.isArray(fileFw)) {
      for (const fwId of fileFw) {
        const fw = packs.find((p) => p.id === fwId);
        if (fw) recordFrameworkSignal(fw, "import", `${relPath}:code_import`);
      }
    }

    const imports =
      (env && env.code && env.code.imports) ||
      (env && env.structure && env.structure.imports) ||
      [];
    for (const imp of imports) {
      const src = String(imp.source || imp.module || imp.packageName || "").toLowerCase();
      if (!src) continue;
      for (const fw of packs) {
        if ((fw.imports || []).some((fi) => src === fi.toLowerCase() || src.startsWith(`${fi.toLowerCase()}.`) || src.startsWith(`${fi.toLowerCase()}/`))) {
          recordFrameworkSignal(fw, "import", `${relPath}:${imp.source || imp.module}`);
        }
      }
    }
  }

  // Evaluate semantic version compatibility across declared manifests
  for (const [key, entries] of declaredVersionsByPkg.entries()) {
    const pkg = packageMap.get(key);
    const ecosystemName = pkg ? pkg.ecosystem : "";
    const evalRes = evaluatePackageVersionCompatibility(entries, ecosystemName);

    const uniqueRaw = [];
    const seenNorm = new Set();
    for (const e of entries) {
      if (!e.version || e.version === "*") continue;
      const norm = String(e.version).replace(/\s+/g, "").trim();
      if (!seenNorm.has(norm)) {
        seenNorm.add(norm);
        uniqueRaw.push(e.version);
      }
    }

    if (evalRes.status === "conflict" && uniqueRaw.length > 1) {
      diagnostics.push({
        severity: "warning",
        code: "MANIFEST_VERSION_CONFLICT",
        message: `Incompatible declared versions for '${pkg ? pkg.name : key}' (${uniqueRaw.join(" vs ")}) across manifests.`,
        packageName: pkg ? pkg.name : key,
        ecosystem: pkg ? pkg.ecosystem : null,
        compatibilityStatus: "conflict",
        occurrences: entries,
      });
    }
    if (pkg && seenNorm.size > 1) {
      pkg.versionCompatibility = evalRes.status;
    }
  }

  const packages = Array.from(packageMap.values());
  const manifestsByEcosystem = new Set(manifests.filter((m) => !m.isLockfile).map((m) => m.ecosystem));

  const frameworks = [];
  for (const [id, data] of frameworkSignals.entries()) {
    const manifestEvidence = Array.from(data.manifestHits);
    const importEvidence = Array.from(data.importHits);
    const declaredInManifest = manifestEvidence.length > 0;
    const usedInSource = importEvidence.length > 0;
    let provenance = "code_import";
    let confidence = "high";
    if (declaredInManifest && usedInSource) {
      provenance = "manifest+code_import";
      confidence = "high";
    } else if (declaredInManifest) {
      provenance = "manifest";
      confidence = "medium";
    }

    frameworks.push({
      id,
      displayName: data.pack.displayName || id,
      ecosystems: data.pack.ecosystems || [],
      confidence,
      provenance,
      declaredInManifest,
      usedInSource,
      usageStatus: usedInSource ? "confirmed_in_source" : "declared_only_inferred",
      evidenceSources: {
        manifests: manifestEvidence,
        imports: importEvidence,
      },
      evidence: [...manifestEvidence, ...importEvidence].slice(0, 12),
    });
  }

  /**
   * Matches an external module specifier against declared/locked packages for the file's language.
   */
  function matchExternalPackage(languageOrGrammar, moduleSpec) {
    const langKey = normalizeLanguageKey(languageOrGrammar);
    const pkgCandidate = extractEcosystemPackageName(langKey, moduleSpec);
    if (!pkgCandidate) return null;

    const targetEcoMap = {
      javascript: ["npm"],
      typescript: ["npm"],
      python: ["pypi"],
      java: ["maven", "gradle"],
      kotlin: ["gradle", "maven"],
      go: ["go"],
      rust: ["cargo"],
      php: ["composer"],
      c_sharp: ["nuget"],
      swift: ["swiftpm"],
      c: ["vcpkg", "conan"],
      cpp: ["vcpkg", "conan"],
    };
    const allowedEcos = targetEcoMap[langKey] || [];
    const hasManifestForLanguage = allowedEcos.some((e) => manifestsByEcosystem.has(e));

    let matchedPkg = null;
    for (const p of packages) {
      if (!allowedEcos.includes(p.ecosystem)) continue;
      if (packageMatchesPattern(p.name, pkgCandidate, p.ecosystem) || canonicalPackageName(p.name, p.ecosystem) === canonicalPackageName(pkgCandidate, p.ecosystem)) {
        matchedPkg = p;
        break;
      }
      // Java/Kotlin package prefix matching with strict group dot boundary (never broad 2-segment org families like `org.apache.`)
      if ((langKey === "java" || langKey === "kotlin") && p.name.includes(":")) {
        const [grp] = p.name.split(":");
        const grpLower = grp.toLowerCase();
        const modLowerSpec = moduleSpec.toLowerCase();
        if (grpLower && (modLowerSpec === grpLower || modLowerSpec.startsWith(`${grpLower}.`))) {
          matchedPkg = p;
          break;
        }
      }
      // C# package matching requires exact name or dot-separated sub-namespace
      if (langKey === "c_sharp") {
        const pkgLower = p.name.toLowerCase();
        const modLowerSpec = moduleSpec.toLowerCase();
        if (modLowerSpec === pkgLower || modLowerSpec.startsWith(`${pkgLower}.`)) {
          matchedPkg = p;
          break;
        }
      }
      // C/C++ header path matching against declared vcpkg/conan package name (e.g. openssl -> openssl/ssl.h, zlib -> zlib.h)
      if (langKey === "c" || langKey === "cpp") {
        const pNorm = canonicalPackageName(p.name, p.ecosystem);
        const modClean = moduleSpec.replace(/\\/g, "/").replace(/^\/+/, "").toLowerCase();
        if (
          pNorm &&
          (modClean === pNorm ||
            modClean.startsWith(`${pNorm}/`) ||
            modClean === `${pNorm}.h` ||
            modClean === `${pNorm}.hpp` ||
            modClean === `${pNorm}.hh` ||
            modClean === `${pNorm}.hxx`)
        ) {
          matchedPkg = p;
          break;
        }
      }
    }

    const modLower = moduleSpec.toLowerCase();
    const matchedFramework = packs.find(
      (fw) =>
        (fw.imports || []).some((fi) => modLower === fi.toLowerCase() || modLower.startsWith(`${fi.toLowerCase()}.`) || modLower.startsWith(`${fi.toLowerCase()}/`)) ||
        (matchedPkg && (fw.packages || []).some((fp) => packageMatchesPattern(matchedPkg.name, fp, matchedPkg.ecosystem)))
    ) || null;

    return {
      candidateName: matchedPkg ? matchedPkg.name : pkgCandidate,
      manifestDeclared: Boolean(matchedPkg),
      hasManifestForLanguage,
      packageRecord: matchedPkg,
      matchedFramework: matchedFramework ? matchedFramework.id : null,
    };
  }

  const profile = {
    schemaVersion: ECOSYSTEM_SCHEMA_VERSION,
    detectedEcosystems: Array.from(ecosystemSet).sort(),
    repositoryModules,
    manifests,
    packages,
    frameworks,
    activeFrameworkIds: frameworks.map((f) => f.id),
    diagnostics,
    vulnerabilityDatabaseAvailable: false,
  };

  // Attach non-enumerable helper methods so JSON.stringify / REST serialization stays pure data
  Object.defineProperty(profile, "_helpers", {
    enumerable: false,
    value: {
      matchExternalPackage,
      manifestsByEcosystem,
    },
  });

  return profile;
}

module.exports = {
  ECOSYSTEM_SCHEMA_VERSION,
  canonicalPackageName,
  packageMatchesPattern,
  checkVersionConstraintCompatibility,
  evaluatePackageVersionCompatibility,
  buildEcosystemMetadata,
  detectRepositoryEcosystem: buildEcosystemMetadata,
};
