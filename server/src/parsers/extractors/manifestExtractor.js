/**
 * @file manifestExtractor.js
 * Offline manifest, build-file, and lockfile extractor (Milestones M4 & E2).
 * Extracts package names, declared constraints, lockfile-pinned versions, direct vs. transitive
 * depth, project/module coordinates, and malformed manifest diagnostics without network access.
 * Dependency vulnerability matching against CVE databases is NOT performed.
 */

const path = require("path");

const KNOWN_MANIFEST_BASENAMES = new Set([
  "package.json",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "composer.json",
  "requirements.txt",
  "pyproject.toml",
  "cargo.toml",
  "go.mod",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
  "package.swift",
  "vcpkg.json",
  "conanfile.txt",
]);

function normalizeManifestFilename(filename = "") {
  return path.posix.basename(String(filename || "").replace(/\\/g, "/")).toLowerCase();
}

function isManifestFile(filename = "", ext = "") {
  const base = normalizeManifestFilename(filename);
  const normExt = String(ext || path.extname(base)).toLowerCase();
  return KNOWN_MANIFEST_BASENAMES.has(base) || normExt === ".csproj" || normExt === ".mod" || normExt === ".gradle";
}

function isDedicatedManifestOnlyFile(filename = "", ext = "") {
  const base = normalizeManifestFilename(filename);
  const normExt = String(ext || path.extname(base)).toLowerCase();
  return (
    base === "requirements.txt" ||
    base === "conanfile.txt" ||
    base === "package.swift" ||
    base === "build.gradle" ||
    base === "build.gradle.kts" ||
    base === "settings.gradle" ||
    base === "settings.gradle.kts" ||
    normExt === ".mod" ||
    normExt === ".gradle" ||
    normExt === ".csproj"
  );
}

function buildDeclaredPkg({
  name,
  version = "*",
  scope = "runtime",
  ecosystem,
  dependencyDepth = "direct",
  declaredVersion = undefined,
  lockedVersion = null,
  versionSource = "declared",
  parentPackage = null,
}) {
  const rawDeclared = declaredVersion !== undefined ? declaredVersion : (version != null ? String(version).trim() : "*");
  const finalVer = lockedVersion || rawDeclared || "*";
  return {
    name: String(name).trim(),
    version: finalVer,
    declaredVersion: rawDeclared,
    lockedVersion,
    versionSource,
    dependencyDepth,
    scope,
    ecosystem,
    ...(parentPackage ? { parentPackage } : {}),
  };
}

function parseJsonManifestPackages(obj, ecosystem) {
  const packages = [];
  if (!obj || typeof obj !== "object") return { packages, projectMeta: null };

  const sections =
    ecosystem === "composer"
      ? [
          ["require", "runtime"],
          ["require-dev", "dev"],
        ]
      : [
          ["dependencies", "runtime"],
          ["devDependencies", "dev"],
          ["peerDependencies", "peer"],
          ["optionalDependencies", "optional"],
        ];

  for (const [secName, scope] of sections) {
    const sec = obj[secName];
    if (sec && typeof sec === "object" && !Array.isArray(sec)) {
      for (const [name, version] of Object.entries(sec)) {
        if (typeof name === "string" && name.trim()) {
          // In composer.json, skip platform constraints like `php` and `ext-*` from 3rd-party packages
          if (ecosystem === "composer" && (name === "php" || name.startsWith("ext-") || name.startsWith("lib-"))) {
            continue;
          }
          packages.push(
            buildDeclaredPkg({
              name,
              version: version != null ? String(version).trim() : "*",
              scope,
              ecosystem,
              dependencyDepth: "direct",
              versionSource: "declared",
            })
          );
        }
      }
    }
  }

  let projectMeta = null;
  if (ecosystem === "npm") {
    const workspaces = Array.isArray(obj.workspaces)
      ? obj.workspaces
      : (obj.workspaces && Array.isArray(obj.workspaces.packages) ? obj.workspaces.packages : null);
    projectMeta = {
      ecosystem: "npm",
      packageName: typeof obj.name === "string" ? obj.name : null,
      version: typeof obj.version === "string" ? obj.version : null,
      main: typeof obj.main === "string" ? obj.main : null,
      exportsField: obj.exports || null,
      workspaces: workspaces || null,
    };
  } else if (ecosystem === "composer") {
    const psr4Autoload = {};
    for (const sec of [obj.autoload, obj["autoload-dev"]]) {
      if (sec && sec["psr-4"] && typeof sec["psr-4"] === "object") {
        for (const [ns, dir] of Object.entries(sec["psr-4"])) {
          psr4Autoload[ns] = dir;
        }
      }
    }
    projectMeta = {
      ecosystem: "composer",
      packageName: typeof obj.name === "string" ? obj.name : null,
      psr4Autoload: Object.keys(psr4Autoload).length > 0 ? psr4Autoload : null,
    };
  }

  return { packages, projectMeta };
}

function parsePackageLockJson(obj) {
  const packages = [];
  if (!obj || typeof obj !== "object") return { packages, projectMeta: null };

  // npm lockfile v2 / v3 (`packages` keyed by `"node_modules/<pkg>"`)
  if (obj.packages && typeof obj.packages === "object") {
    const rootPkg = obj.packages[""] || {};
    const rootRuntime = new Set(Object.keys(rootPkg.dependencies || {}));
    const rootDev = new Set(Object.keys(rootPkg.devDependencies || {}));
    const rootPeer = new Set(Object.keys(rootPkg.peerDependencies || {}));
    const rootOptional = new Set(Object.keys(rootPkg.optionalDependencies || {}));

    for (const [pkgKey, meta] of Object.entries(obj.packages)) {
      if (!pkgKey || pkgKey === "" || !meta || typeof meta !== "object") continue;
      if (!pkgKey.includes("node_modules/")) continue;

      const segments = pkgKey.split("node_modules/").filter(Boolean);
      const pkgName = segments[segments.length - 1].replace(/\/$/, "");
      if (!pkgName) continue;

      const isDirect =
        segments.length === 1 &&
        (rootRuntime.has(pkgName) ||
          rootDev.has(pkgName) ||
          rootPeer.has(pkgName) ||
          rootOptional.has(pkgName) ||
          rootRuntime.size + rootDev.size + rootPeer.size + rootOptional.size === 0);

      let scope = meta.dev ? "dev" : "runtime";
      if (rootDev.has(pkgName)) scope = "dev";
      else if (rootPeer.has(pkgName) || meta.peer) scope = "peer";
      else if (rootOptional.has(pkgName) || meta.optional) scope = "optional";

      const parentPackage = segments.length > 1 ? segments[segments.length - 2].replace(/\/$/, "") : null;
      const lockedVer = meta.version ? String(meta.version).trim() : null;

      packages.push(
        buildDeclaredPkg({
          name: pkgName,
          declaredVersion: null,
          lockedVersion: lockedVer,
          versionSource: "lockfile",
          dependencyDepth: isDirect ? "direct" : "transitive",
          scope,
          ecosystem: "npm",
          parentPackage,
        })
      );
    }

    return {
      packages,
      projectMeta: {
        ecosystem: "npm",
        packageName: typeof obj.name === "string" ? obj.name : (typeof rootPkg.name === "string" ? rootPkg.name : null),
        lockfileVersion: obj.lockfileVersion || null,
      },
    };
  }

  // Fallback npm lockfile v1 (`dependencies` recursive tree)
  const walkV1 = (depsObj, depth = 0, parentName = null) => {
    if (!depsObj || typeof depsObj !== "object") return;
    for (const [name, info] of Object.entries(depsObj)) {
      if (!info || typeof info !== "object") continue;
      packages.push(
        buildDeclaredPkg({
          name,
          declaredVersion: null,
          lockedVersion: info.version ? String(info.version).trim() : null,
          versionSource: "lockfile",
          dependencyDepth: depth === 0 ? "direct" : "transitive",
          scope: info.dev ? "dev" : "runtime",
          ecosystem: "npm",
          parentPackage: parentName,
        })
      );
      if (info.dependencies) {
        walkV1(info.dependencies, depth + 1, name);
      }
    }
  };
  if (obj.dependencies && typeof obj.dependencies === "object") {
    walkV1(obj.dependencies, 0, null);
  }

  return {
    packages,
    projectMeta: {
      ecosystem: "npm",
      packageName: typeof obj.name === "string" ? obj.name : null,
      lockfileVersion: obj.lockfileVersion || null,
    },
  };
}

function parseVcpkgJson(obj) {
  const packages = [];
  if (!obj || typeof obj !== "object") return { packages, projectMeta: null };
  for (const dep of Array.isArray(obj.dependencies) ? obj.dependencies : []) {
    if (typeof dep === "string" && dep.trim()) {
      packages.push(buildDeclaredPkg({ name: dep.trim(), version: "*", scope: "runtime", ecosystem: "vcpkg" }));
    } else if (dep && typeof dep === "object" && typeof dep.name === "string") {
      const ver = dep["version>="] || dep.version || "*";
      packages.push(buildDeclaredPkg({ name: dep.name.trim(), version: String(ver), scope: "runtime", ecosystem: "vcpkg" }));
    }
  }
  return {
    packages,
    projectMeta: {
      ecosystem: "vcpkg",
      packageName: typeof obj.name === "string" ? obj.name : null,
      version: typeof obj.version === "string" ? obj.version : (typeof obj["version-string"] === "string" ? obj["version-string"] : null),
    },
  };
}

function parseConanfileTxt(content) {
  const packages = [];
  let section = "";
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) {
      section = sec[1].trim().toLowerCase();
      continue;
    }
    if (section === "requires" || section === "tool_requires" || section === "build_requires") {
      const m = line.match(/^([A-Za-z0-9_.-]+)\/([^\s@#]+)/);
      if (m) {
        packages.push(
          buildDeclaredPkg({
            name: m[1],
            version: m[2],
            scope: section === "requires" ? "runtime" : "dev",
            ecosystem: "conan",
          })
        );
      }
    }
  }
  return { packages, projectMeta: null };
}

function parseRequirementsTxt(content) {
  const packages = [];
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line || line.startsWith("-") || line.startsWith("git+")) continue;
    const m = line.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(?:((?:===|==|>=|<=|~=|!=|>|<)[^;#]*))?/);
    if (m) {
      const cleanedVer = m[2] ? m[2].replace(/\s+/g, " ").trim() : "*";
      packages.push(
        buildDeclaredPkg({
          name: m[1].replace(/\[.*\]$/, ""),
          version: cleanedVer || "*",
          scope: "runtime",
          ecosystem: "pypi",
        })
      );
    }
  }
  return packages;
}

function parsePyprojectToml(content) {
  const packages = [];
  const seen = new Set();
  const pushPkg = (name, version, scope = "runtime") => {
    const cleanName = String(name || "").replace(/\[.*\]$/, "").trim();
    if (!cleanName || cleanName.toLowerCase() === "python") return;
    const key = `${cleanName.toLowerCase()}::${scope}`;
    if (seen.has(key)) return;
    seen.add(key);
    packages.push(
      buildDeclaredPkg({
        name: cleanName,
        version: version ? String(version).trim() : "*",
        scope,
        ecosystem: "pypi",
      })
    );
  };

  const text = String(content || "");
  const extractItemsFromBracket = (rawArrayBody, scope) => {
    const itemRegex = /["']([^"']+)["']/g;
    let m;
    while ((m = itemRegex.exec(rawArrayBody)) !== null) {
      const spec = m[1].split(";")[0].trim();
      const parts = spec.match(/^([A-Za-z0-9_.\-\[\]]+)\s*(.*)$/);
      if (parts) {
        pushPkg(parts[1], parts[2] || "*", scope);
      }
    }
  };

  // Walk sections line-by-line / block-by-block so [project], [project.optional-dependencies],
  // [dependency-groups], and [tool.poetry.*] are all captured with accurate scope
  const sections = text.split(/^\s*\[([^\]]+)\]\s*$/m);
  for (let i = 0; i < sections.length; i++) {
    if (i === 0) continue;
    const secName = sections[i].trim().toLowerCase();
    const secBody = sections[i + 1] || "";
    i++;

    if (secName === "project") {
      const depMatch = secBody.match(/\bdependencies\s*=\s*\[((?:[^\]"']|"[^"]*"|'[^']*')*)\]/);
      if (depMatch) extractItemsFromBracket(depMatch[1], "runtime");
    } else if (secName === "project.optional-dependencies" || secName === "dependency-groups") {
      const arrRe = /^([A-Za-z0-9_.-]+)\s*=\s*\[((?:[^\]"']|"[^"]*"|'[^']*')*)\]/gm;
      let am;
      while ((am = arrRe.exec(secBody)) !== null) {
        const grp = am[1].toLowerCase();
        const scope = grp === "dev" || grp === "test" || grp === "lint" ? "dev" : "optional";
        extractItemsFromBracket(am[2], scope);
      }
    } else if (
      secName === "tool.poetry.dependencies" ||
      secName === "tool.poetry.dev-dependencies" ||
      /^tool\.poetry\.group\.[^.]+\.dependencies$/.test(secName)
    ) {
      const scope = secName.includes("dev") || secName.includes("test") ? "dev" : "runtime";
      for (const rawLine of secBody.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, "").trim();
        const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
        if (kv) {
          pushPkg(kv[1], kv[2], scope);
          continue;
        }
        const tbl = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/);
        if (tbl) {
          const isOpt = /optional\s*=\s*true/i.test(line);
          pushPkg(tbl[1], tbl[2], isOpt ? "optional" : scope);
        }
      }
    }
  }
  return packages;
}

function parseCargoToml(content) {
  const packages = [];
  let currentSection = "";
  let packageName = null;
  let packageVersion = null;
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) {
      currentSection = sec[1].trim();
      continue;
    }
    if (currentSection === "package") {
      const nm = line.match(/^name\s*=\s*["']([^"']+)["']/);
      if (nm) packageName = nm[1];
      const vm = line.match(/^version\s*=\s*["']([^"']+)["']/);
      if (vm) packageVersion = vm[1];
      continue;
    }
    if (currentSection === "dependencies" || currentSection === "dev-dependencies") {
      const scope = currentSection === "dev-dependencies" ? "dev" : "runtime";
      const simple = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
      if (simple) {
        packages.push(buildDeclaredPkg({ name: simple[1], version: simple[2], scope, ecosystem: "cargo" }));
        continue;
      }
      const inlineTable = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/);
      if (inlineTable) {
        packages.push(buildDeclaredPkg({ name: inlineTable[1], version: inlineTable[2], scope, ecosystem: "cargo" }));
      }
    }
  }
  return {
    packages,
    projectMeta: packageName ? { ecosystem: "cargo", packageName, version: packageVersion } : null,
  };
}

function parseGoMod(content) {
  const packages = [];
  let inBlock = false;
  let moduleName = null;
  let goVersion = null;

  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const hasIndirect = /\/\/\s*indirect\b/i.test(rawLine);
    const line = rawLine.replace(/\/\/.*$/, "").trim();
    if (!line) continue;

    const modMatch = line.match(/^module\s+([^\s]+)$/);
    if (modMatch) {
      moduleName = modMatch[1].trim();
      continue;
    }
    const goVerMatch = line.match(/^go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)$/);
    if (goVerMatch) {
      goVersion = goVerMatch[1].trim();
      continue;
    }
    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ")") {
      inBlock = false;
      continue;
    }
    const reqLine = inBlock ? line : (line.startsWith("require ") ? line.slice(8).trim() : null);
    if (reqLine) {
      const m = reqLine.match(/^([^\s]+)\s+(v[^\s]+|[^\s]+)/);
      if (m) {
        packages.push(
          buildDeclaredPkg({
            name: m[1],
            version: m[2],
            scope: "runtime",
            ecosystem: "go",
            dependencyDepth: hasIndirect ? "transitive" : "direct",
          })
        );
      }
    }
  }
  return {
    packages,
    projectMeta: moduleName || goVersion ? { ecosystem: "go", moduleName, goVersion } : null,
  };
}

function parsePomXml(content, relativePath) {
  const packages = [];
  const diagnostics = [];
  const text = String(content || "");

  // Extract <properties> map for `${prop.name}` version resolution
  const properties = {};
  const propsBlockMatch = text.match(/<properties\b[^>]*>([\s\S]*?)<\/properties>/i);
  if (propsBlockMatch) {
    const propRegex = /<([A-Za-z0-9_.-]+)>([^<]+)<\/\1>/g;
    let pm;
    while ((pm = propRegex.exec(propsBlockMatch[1])) !== null) {
      properties[pm[1].trim()] = pm[2].trim();
    }
  }

  // Extract top-level project groupId / artifactId / version (stripping dependencies block first)
  const headerXml = text.replace(/<dependencies\b[\s\S]*?<\/dependencies>/gi, "");
  const rootGroup = (headerXml.match(/<groupId>([^<]+)<\/groupId>/i) || [])[1];
  const rootArtifact = (headerXml.match(/<artifactId>([^<]+)<\/artifactId>/i) || [])[1];
  const rootVersion = (headerXml.match(/<version>([^<]+)<\/version>/i) || [])[1];

  const resolvePomProps = (rawVal) => {
    if (!rawVal) return rawVal;
    return rawVal.replace(/\$\{([^}]+)\}/g, (full, key) => {
      const k = key.trim();
      if (Object.prototype.hasOwnProperty.call(properties, k)) return properties[k];
      if (k === "project.version" && rootVersion) return rootVersion.trim();
      return full;
    });
  };

  const openDeps = (text.match(/<dependency\b/gi) || []).length;
  const depRegex = /<dependency\b[^>]*>([\s\S]*?)<\/dependency>/gi;
  let matchedCount = 0;
  let m;
  while ((m = depRegex.exec(text)) !== null) {
    matchedCount++;
    const block = m[1];
    const g = (block.match(/<groupId>([^<]+)<\/groupId>/i) || [])[1];
    const a = (block.match(/<artifactId>([^<]+)<\/artifactId>/i) || [])[1];
    const rawV = (block.match(/<version>([^<]+)<\/version>/i) || [])[1];
    const s = (block.match(/<scope>([^<]+)<\/scope>/i) || [])[1];
    if (!a || !a.trim()) {
      diagnostics.push({
        severity: "error",
        code: "MALFORMED_MANIFEST",
        message: "Maven <dependency> entry is missing required <artifactId>.",
        relativePath,
        manifestType: "pom.xml",
      });
      continue;
    }
    const resolvedV = rawV ? resolvePomProps(rawV.trim()) : "*";
    packages.push(
      buildDeclaredPkg({
        name: g ? `${g.trim()}:${a.trim()}` : a.trim(),
        version: resolvedV,
        declaredVersion: rawV ? rawV.trim() : "*",
        lockedVersion: rawV && resolvedV !== rawV.trim() ? resolvedV : null,
        versionSource: "declared",
        scope: s ? s.trim() : "runtime",
        ecosystem: "maven",
      })
    );
  }

  if (openDeps > matchedCount) {
    diagnostics.push({
      severity: "error",
      code: "MALFORMED_MANIFEST",
      message: `pom.xml contains unclosed or malformed <dependency> element (${openDeps} opened, ${matchedCount} parsed).`,
      relativePath,
      manifestType: "pom.xml",
    });
  }

  const projectMeta = rootArtifact
    ? {
        ecosystem: "maven",
        packageName: rootGroup ? `${rootGroup.trim()}:${rootArtifact.trim()}` : rootArtifact.trim(),
        version: rootVersion ? rootVersion.trim() : null,
        properties,
      }
    : null;

  return { packages, projectMeta, diagnostics };
}

function parseGradle(content) {
  const packages = [];
  const plugins = [];
  const text = String(content || "");
  const re = /\b(implementation|api|compileOnly|runtimeOnly|testImplementation|kapt|ksp)\s*\(?\s*["']([^:"'\s]+):([^:"'\s]+)(?::([^"'\s)]+))?["']\s*\)?/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    packages.push(
      buildDeclaredPkg({
        name: `${m[2]}:${m[3]}`,
        version: m[4] || "*",
        scope: m[1] === "testImplementation" ? "test" : "runtime",
        ecosystem: "gradle",
      })
    );
  }
  const pluginRe = /\bid\s*\(?\s*["']([^"'\s]+)["']\s*\)?(?:\s+version\s*\(?\s*["']([^"'\s]+)["']\s*\)?)?/g;
  let pm;
  while ((pm = pluginRe.exec(text)) !== null) {
    plugins.push(pm[2] ? `${pm[1]}:${pm[2]}` : pm[1]);
  }
  const rootMatch = text.match(/rootProject\.name\s*=\s*["']([^"']+)["']/);
  const projectMeta = plugins.length > 0 || rootMatch
    ? {
        ecosystem: "gradle",
        packageName: rootMatch ? rootMatch[1] : null,
        plugins,
      }
    : null;
  return { packages, projectMeta };
}

function parseCsproj(content, relativePath) {
  const packages = [];
  const diagnostics = [];
  const text = String(content || "");

  const sdkMatch = text.match(/<Project\b[^>]*\bSdk\s*=\s*["']([^"']+)["']/i);
  const tfMatches = [];
  const tfRe = /<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/gi;
  let tfm;
  while ((tfm = tfRe.exec(text)) !== null) {
    for (const part of tfm[1].split(";")) {
      const cleaned = part.trim();
      if (cleaned && !tfMatches.includes(cleaned)) tfMatches.push(cleaned);
    }
  }

  const re = /<PackageReference\b([^>]*)\/?\s*>/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    const attrs = m[1];
    const inc = (attrs.match(/\bInclude\s*=\s*["']([^"']+)["']/i) || [])[1];
    const ver = (attrs.match(/\bVersion\s*=\s*["']([^"']+)["']/i) || [])[1];
    if (inc && inc.trim()) {
      packages.push(
        buildDeclaredPkg({
          name: inc.trim(),
          version: ver ? ver.trim() : "*",
          scope: "runtime",
          ecosystem: "nuget",
        })
      );
    } else {
      diagnostics.push({
        severity: "error",
        code: "MALFORMED_MANIFEST",
        message: "<PackageReference> element in .csproj is missing required Include attribute.",
        relativePath,
        manifestType: ".csproj",
      });
    }
  }

  const projectMeta = sdkMatch || tfMatches.length > 0
    ? {
        ecosystem: "nuget",
        sdk: sdkMatch ? sdkMatch[1].trim() : null,
        targetFrameworks: tfMatches,
      }
    : null;

  return { packages, projectMeta, diagnostics };
}

function parsePackageSwift(content) {
  const packages = [];
  const text = String(content || "");
  const re = /\.package\s*\(([^)]+)\)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const args = m[1];
    const url = (args.match(/url:\s*["']([^"']+)["']/) || [])[1];
    const nameAttr = (args.match(/name:\s*["']([^"']+)["']/) || [])[1];
    const ver = (args.match(/(?:from|exact):\s*["']([^"']+)["']/) || [])[1];
    const pkgName = nameAttr || (url ? url.split("/").pop().replace(/\.git$/i, "") : null);
    if (pkgName) {
      packages.push(
        buildDeclaredPkg({
          name: pkgName,
          version: ver || "*",
          scope: "runtime",
          ecosystem: "swiftpm",
        })
      );
    }
  }
  const pkgNameMatch = text.match(/let\s+package\s*=\s*Package\s*\([\s\S]*?\bname:\s*["']([^"']+)["']/);
  const projectMeta = pkgNameMatch
    ? {
        ecosystem: "swiftpm",
        packageName: pkgNameMatch[1],
      }
    : null;
  return { packages, projectMeta };
}

function extractManifestData({ content = "", filename = "", relativePath = "" } = {}) {
  const targetName = relativePath || filename || "";
  const base = normalizeManifestFilename(targetName);
  const ext = path.extname(base).toLowerCase();

  let ecosystem = null;
  const manifestType = base || ext;
  let packages = [];
  let projectMeta = null;
  const diagnostics = [];
  let isLockfile = false;
  let status = "parsed";

  const parseJsonSafe = () => {
    try {
      return JSON.parse(content);
    } catch (err) {
      status = "error";
      diagnostics.push({
        severity: "error",
        code: "MALFORMED_MANIFEST",
        message: `Malformed JSON in '${manifestType}': ${err.message}`,
        relativePath: targetName,
        manifestType,
      });
      return null;
    }
  };

  if (base === "package.json") {
    ecosystem = "npm";
    const parsed = parseJsonSafe();
    if (parsed) {
      const res = parseJsonManifestPackages(parsed, "npm");
      packages = res.packages;
      projectMeta = res.projectMeta;
    }
  } else if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
    ecosystem = "npm";
    isLockfile = true;
    const parsed = parseJsonSafe();
    if (parsed) {
      const res = parsePackageLockJson(parsed);
      packages = res.packages;
      projectMeta = res.projectMeta;
    }
  } else if (base === "composer.json") {
    ecosystem = "composer";
    const parsed = parseJsonSafe();
    if (parsed) {
      const res = parseJsonManifestPackages(parsed, "composer");
      packages = res.packages;
      projectMeta = res.projectMeta;
    }
  } else if (base === "vcpkg.json") {
    ecosystem = "vcpkg";
    const parsed = parseJsonSafe();
    if (parsed) {
      const res = parseVcpkgJson(parsed);
      packages = res.packages;
      projectMeta = res.projectMeta;
    }
  } else if (base === "conanfile.txt") {
    ecosystem = "conan";
    const res = parseConanfileTxt(content);
    packages = res.packages;
    projectMeta = res.projectMeta;
  } else if (base === "requirements.txt") {
    ecosystem = "pypi";
    packages = parseRequirementsTxt(content);
  } else if (base === "pyproject.toml") {
    ecosystem = "pypi";
    packages = parsePyprojectToml(content);
  } else if (base === "cargo.toml") {
    ecosystem = "cargo";
    const res = parseCargoToml(content);
    packages = res.packages;
    projectMeta = res.projectMeta;
  } else if (base === "go.mod" || ext === ".mod") {
    ecosystem = "go";
    const res = parseGoMod(content);
    packages = res.packages;
    projectMeta = res.projectMeta;
  } else if (base === "pom.xml") {
    ecosystem = "maven";
    const res = parsePomXml(content, targetName);
    packages = res.packages;
    projectMeta = res.projectMeta;
    diagnostics.push(...res.diagnostics);
    if (res.diagnostics.length > 0) status = "partial";
  } else if (base === "build.gradle" || base === "build.gradle.kts" || base === "settings.gradle" || base === "settings.gradle.kts" || ext === ".gradle") {
    ecosystem = "gradle";
    const res = parseGradle(content);
    packages = res.packages;
    projectMeta = res.projectMeta;
  } else if (ext === ".csproj") {
    ecosystem = "nuget";
    const res = parseCsproj(content, targetName);
    packages = res.packages;
    projectMeta = res.projectMeta;
    diagnostics.push(...res.diagnostics);
    if (res.diagnostics.length > 0) status = "partial";
  } else if (base === "package.swift") {
    ecosystem = "swiftpm";
    const res = parsePackageSwift(content);
    packages = res.packages;
    projectMeta = res.projectMeta;
  }

  return {
    isManifest: Boolean(ecosystem),
    isLockfile,
    ecosystem,
    manifestType,
    relativePath: targetName,
    status,
    packageCount: packages.length,
    packages,
    projectMeta,
    diagnostics,
  };
}

module.exports = {
  KNOWN_MANIFEST_BASENAMES,
  isManifestFile,
  isDedicatedManifestOnlyFile,
  extractManifestData,
};
