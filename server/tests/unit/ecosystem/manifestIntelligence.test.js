const assert = require("assert");
const path = require("path");
const { extractManifestData } = require("../../../src/parsers/extractors/manifestExtractor");
const {
  ECOSYSTEM_SCHEMA_VERSION,
  canonicalPackageName,
  packageMatchesPattern,
  checkVersionConstraintCompatibility,
  buildEcosystemMetadata,
} = require("../../../src/security/ecosystemService");
const goWebPack = require("../../../src/security/registry/frameworks/goWeb");
const { createTestRunner } = require("../../helpers/testRunner");

const { runTest: test, finish } = createTestRunner("E2 Manifest & Package Intelligence", {
  includeStack: true,
});

function makeManifestFile(relativePath, rawContent, language = "json") {
  const manifest = extractManifestData({
    content: rawContent,
    filename: relativePath.split("/").pop(),
    relativePath,
  });
  return {
    fileId: relativePath,
    classification: { language, category: "manifest" },
    envelope: {
      identity: { filename: relativePath, relativePath, language },
      rawContent,
      configuration: {
        isManifest: true,
        data: { manifest },
      },
      extractedData: { manifest },
    },
  };
}

console.log("=== Running E2 Manifest & Package Intelligence Tests ===");

test("Schema 1.0.0 metadata, canonical naming & exact package matching guards", () => {
  assert.strictEqual(ECOSYSTEM_SCHEMA_VERSION, "1.0.0");
  assert.strictEqual(canonicalPackageName("PyYAML", "pypi"), "pyyaml");
  assert.strictEqual(canonicalPackageName("flask_cors", "pypi"), "flask-cors");
  assert.strictEqual(packageMatchesPattern("express", "express"), true);
  assert.strictEqual(packageMatchesPattern("express-validator", "express"), false);
  assert.strictEqual(packageMatchesPattern("@acme/core/utils", "@acme/core"), true);
  assert.deepStrictEqual(goWebPack.ecosystems, ["go"]);
});

test("Correlates package.json workspaces/exports with package-lock.json v2/v3 direct & transitive versions", () => {
  const pkgJson = JSON.stringify({
    name: "web-app",
    workspaces: ["packages/*"],
    exports: { ".": "./dist/index.js", "./client": "./dist/client.js" },
    dependencies: { express: "^4.18.2" },
    devDependencies: { vitest: "^1.2.0" },
  });
  const pkgLock = JSON.stringify({
    name: "web-app",
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { express: "^4.18.2" }, devDependencies: { vitest: "^1.2.0" } },
      "node_modules/express": { version: "4.19.2" },
      "node_modules/body-parser": { version: "1.20.2" },
      "node_modules/vitest": { version: "1.4.0", dev: true },
    },
  });

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("package.json", pkgJson, "json"),
      makeManifestFile("package-lock.json", pkgLock, "json"),
    ],
  });

  assert.strictEqual(eco.schemaVersion, "1.0.0");
  assert.strictEqual(eco.vulnerabilityDatabaseAvailable, false);
  assert(eco.detectedEcosystems.includes("npm"));

  const expressPkg = eco.packages.find((p) => p.ecosystem === "npm" && p.name === "express");
  assert(expressPkg, "express package should exist");
  assert.strictEqual(expressPkg.declaredVersion, "^4.18.2");
  assert.strictEqual(expressPkg.lockedVersion, "4.19.2");
  assert.strictEqual(expressPkg.version, "4.19.2");
  assert.strictEqual(expressPkg.dependencyDepth, "direct");
  assert.strictEqual(expressPkg.versionSource, "lockfile+declared");

  const transitivePkg = eco.packages.find((p) => p.ecosystem === "npm" && p.name === "body-parser");
  assert(transitivePkg, "transitive body-parser should be extracted from lockfile");
  assert.strictEqual(transitivePkg.dependencyDepth, "transitive");
  assert.strictEqual(transitivePkg.versionSource, "lockfile");

  const webMod = eco.repositoryModules.find((m) => m.ecosystem === "npm");
  assert(webMod);
  assert.deepStrictEqual(webMod.workspaces, ["packages/*"]);
  assert.strictEqual(webMod.exportsField["./client"], "./dist/client.js");
  assert(eco.activeFrameworkIds.includes("express"));
});

test("Detects conflicting declared versions across manifests & handles package-lock v1 / shrinkwrap", () => {
  const pkgA = JSON.stringify({
    name: "pkg-a",
    dependencies: { axios: "^1.6.0" },
  });
  const pkgB = JSON.stringify({
    name: "pkg-b",
    dependencies: { axios: "^2.0.0" },
  });
  const shrinkwrap = JSON.stringify({
    name: "pkg-a",
    lockfileVersion: 1,
    dependencies: {
      axios: {
        version: "1.6.8",
        dependencies: {
          "follow-redirects": { version: "1.15.6" },
        },
      },
    },
  });

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("packages/a/package.json", pkgA, "json"),
      makeManifestFile("packages/b/package.json", pkgB, "json"),
      makeManifestFile("npm-shrinkwrap.json", shrinkwrap, "json"),
    ],
  });

  const conflictDiag = eco.diagnostics.find((d) => d.code === "MANIFEST_VERSION_CONFLICT");
  assert(conflictDiag, "Expected MANIFEST_VERSION_CONFLICT diagnostic when declared versions across manifests diverge");
  const followPkg = eco.packages.find((p) => p.name === "follow-redirects");
  assert(followPkg && followPkg.dependencyDepth === "transitive");
});

test("Parses go.mod module, Go version & indirect dependencies accurately", () => {
  const goMod = `
module github.com/acme/payments

go 1.22

require (
\tgithub.com/gin-gonic/gin v1.9.1
\tgolang.org/x/crypto v0.21.0 // indirect
)
`;
  const eco = buildEcosystemMetadata({
    files: [makeManifestFile("go.mod", goMod, "gomod")],
  });

  assert(eco.detectedEcosystems.includes("go"));
  const goModMeta = eco.repositoryModules.find((m) => m.ecosystem === "go");
  assert(goModMeta);
  assert.strictEqual(goModMeta.moduleName, "github.com/acme/payments");
  assert.strictEqual(goModMeta.goVersion, "1.22");

  const gin = eco.packages.find((p) => p.name === "github.com/gin-gonic/gin");
  const crypto = eco.packages.find((p) => p.name === "golang.org/x/crypto");
  assert(gin && gin.dependencyDepth === "direct");
  assert(crypto && crypto.dependencyDepth === "transitive");
  assert(eco.activeFrameworkIds.includes("go-web"));
});

test("Resolves pom.xml properties, detects .csproj Web SDK -> aspnet, and parses Composer PSR-4", () => {
  const pomXml = `
<project>
  <properties>
    <spring.boot.version>3.2.4</spring.boot.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
      <version>\${spring.boot.version}</version>
    </dependency>
  </dependencies>
</project>`;

  const csproj = `
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Dapper" Version="2.1.35" />
  </ItemGroup>
</Project>`;

  const composerJson = JSON.stringify({
    name: "acme/api",
    autoload: { "psr-4": { "App\\": "src/" } },
    require: {
      php: "^8.2",
      "ext-json": "*",
      "laravel/framework": "^10.10",
    },
  });

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("pom.xml", pomXml, "xml"),
      makeManifestFile("Api.csproj", csproj, "xml"),
      makeManifestFile("composer.json", composerJson, "json"),
    ],
  });

  const springPkg = eco.packages.find((p) => p.name === "org.springframework.boot:spring-boot-starter-web");
  assert(springPkg && springPkg.version === "3.2.4", "Maven property substitution should resolve version");
  assert(eco.activeFrameworkIds.includes("spring"));
  assert(eco.activeFrameworkIds.includes("aspnet"), "Microsoft.NET.Sdk.Web should detect aspnet framework");
  assert(eco.activeFrameworkIds.includes("laravel"));
  assert(!eco.packages.some((p) => p.name === "php" || p.name === "ext-json"), "Composer php/ext-* runtime constraints must not inflate package list");

  const psrMod = eco.repositoryModules.find((m) => m.ecosystem === "composer");
  assert(psrMod && psrMod.psr4Autoload && psrMod.psr4Autoload["App\\"] === "src/");
});

test("Parses C/C++ vcpkg.json & conanfile.txt and emits structured diagnostics on malformed manifests", () => {
  const vcpkg = JSON.stringify({
    name: "native-svc",
    dependencies: ["openssl", { name: "sqlite3", "version>=": "3.45.0" }],
  });
  const conan = `
[requires]
zlib/1.3.1
boost/1.84.0
`;
  const badPkg = extractManifestData({ content: "{ broken json", filename: "package.json", relativePath: "package.json" });
  const badPom = extractManifestData({ content: "<project><dependencies><dependency></dependency></project>", filename: "pom.xml", relativePath: "pom.xml" });

  assert.strictEqual(badPkg.status, "error");
  assert(badPkg.diagnostics.some((d) => d.code === "MALFORMED_MANIFEST"));
  assert.strictEqual(badPom.status, "partial");
  assert(badPom.diagnostics.some((d) => d.code === "MALFORMED_MANIFEST"));

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("vcpkg.json", vcpkg, "json"),
      makeManifestFile("conanfile.txt", conan, "plaintext"),
      makeManifestFile("bad/package.json", "{ broken", "json"),
    ],
  });

  assert(eco.packages.some((p) => p.ecosystem === "vcpkg" && p.name === "openssl"));
  assert(eco.packages.some((p) => p.ecosystem === "conan" && p.name === "zlib" && p.version === "1.3.1"));
  assert(eco.diagnostics.some((d) => d.code === "MALFORMED_MANIFEST"));
  assert.strictEqual(eco.vulnerabilityDatabaseAvailable, false);
});

test("Parses pyproject optional/dev groups, Gradle/Swift DSL manifests, Rust hyphen canonicalization, and manifest-only framework provenance", () => {
  const pyproject = `
[project]
name = "fastapi-svc"
dependencies = [
  "fastapi >= 0.110.0",
  "pydantic==2.6.0",
]

[project.optional-dependencies]
dev = ["pytest>=8.0.0"]
auth = ["python-jose[cryptography]>=3.3.0"]
`;
  const reqTxt = "fastapi>=0.110.0\n";
  const cargoToml = `
[package]
name = "edge-gw"
version = "0.1.0"

[dependencies]
actix-web = "4.5.1"
`;
  const gradleKts = `
plugins {
  id("org.springframework.boot") version "3.2.5"
}
repositories { mavenCentral() }
dependencies {
  implementation("org.springframework.boot:spring-boot-starter-web:3.2.5")
}
`;
  const packageSwift = `
// swift-tools-version:5.9
import PackageDescription
let package = Package(
  name: "SwiftGateway",
  dependencies: [
    .package(url: "https://github.com/vapor/vapor.git", from: "4.92.0")
  ]
)
`;

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("pyproject.toml", pyproject, "toml"),
      makeManifestFile("requirements.txt", reqTxt, "plaintext"),
      makeManifestFile("Cargo.toml", cargoToml, "toml"),
      makeManifestFile("build.gradle.kts", gradleKts, "kotlin"),
      makeManifestFile("Package.swift", packageSwift, "swift"),
    ],
  });

  // Whitespace equivalence between ">= 0.110.0" and ">=0.110.0" must NOT trigger false conflict
  assert.strictEqual(
    eco.diagnostics.some((d) => d.code === "MANIFEST_VERSION_CONFLICT" && d.packageName === "fastapi"),
    false,
    "Whitespace-equivalent version specifiers must not emit false MANIFEST_VERSION_CONFLICT"
  );
  assert(eco.packages.some((p) => p.name === "pytest" && p.scope === "dev"));
  assert(eco.packages.some((p) => p.name === "python-jose" && p.scope === "optional"));
  assert.strictEqual(canonicalPackageName("actix_web", "cargo"), canonicalPackageName("actix-web", "cargo"));

  // Frameworks declared only in manifests must NOT claim confirmed source usage
  const springFw = eco.frameworks.find((f) => f.id === "spring");
  assert(springFw && springFw.usageStatus === "declared_only_inferred" && springFw.usedInSource === false && springFw.confidence === "medium");
  const fastApiFw = eco.frameworks.find((f) => f.id === "python-web");
  assert(fastApiFw && fastApiFw.usageStatus === "declared_only_inferred");
});

test("Semantic dependency version compatibility distinguishes compatible, conflicting, whitespace-normalized, and unsupported constraints", () => {
  // Unit compatibility checks across required regression matrix
  const compatPy = checkVersionConstraintCompatibility(">=0.110.0", "==0.110.2", "pypi");
  assert.strictEqual(compatPy.status, "compatible");
  assert.strictEqual(compatPy.compatible, true);

  const compatNpm = checkVersionConstraintCompatibility("^3.0", "^3.2", "npm");
  assert.strictEqual(compatNpm.status, "compatible");
  assert.strictEqual(compatNpm.compatible, true);

  const conflictPyRange = checkVersionConstraintCompatibility(">=2.0,<3.0", ">=3.0", "pypi");
  assert.strictEqual(conflictPyRange.status, "conflict");
  assert.strictEqual(conflictPyRange.compatible, false);

  const compatTilde = checkVersionConstraintCompatibility("~1.2.0", "==1.2.5", "npm");
  assert.strictEqual(compatTilde.status, "compatible");
  assert.strictEqual(compatTilde.compatible, true);

  const conflictPyExact = checkVersionConstraintCompatibility(">=0.110.0", "==0.109.0", "pypi");
  assert.strictEqual(conflictPyExact.status, "conflict");
  assert.strictEqual(conflictPyExact.compatible, false);

  const whitespaceNorm = checkVersionConstraintCompatibility(">= 2.0 , < 3.0", "==2.5.1", "pypi");
  assert.strictEqual(whitespaceNorm.status, "compatible");

  const unsupportedGit = checkVersionConstraintCompatibility("git+https://github.com/org/repo.git", ">=1.0.0", "pypi");
  assert.strictEqual(unsupportedGit.status, "unknown");
  assert.strictEqual(unsupportedGit.compatible, null);

  const unsupportedProp = checkVersionConstraintCompatibility("${spring.version}", "3.2.5", "maven");
  assert.strictEqual(unsupportedProp.status, "unknown");
  assert.strictEqual(unsupportedProp.compatible, null);

  // End-to-end buildEcosystemMetadata regression check:
  // 1) pyproject fastapi >=0.110.0 + requirements.txt fastapi ==0.110.2 => NO conflict
  // 2) express ^3.0 + ^3.2 => NO conflict
  // 3) pydantic >=2.0, <3.0 + pydantic >=3.0 => CONFLICT
  // 4) uvicorn >=0.110.0 + uvicorn ==0.109.0 => CONFLICT
  // 5) custom-tool git URL vs * / >=1.0.0 => NO false conflict
  const pyproject = `
[project]
name = "multi-manifest"
dependencies = [
  "fastapi >=0.110.0",
  "pydantic >= 2.0, < 3.0",
  "uvicorn >=0.110.0",
]
`;
  const reqTxt = `
fastapi ==0.110.2
pydantic >=3.0
uvicorn ==0.109.0
custom-tool @ git+https://github.com/example/custom-tool.git
`;
  const pkgA = JSON.stringify({
    name: "pkg-a",
    dependencies: {
      express: "^3.0",
      lodash: "~1.2.0",
      localpkg: "workspace:*",
    },
  });
  const pkgB = JSON.stringify({
    name: "pkg-b",
    dependencies: {
      express: "^3.2",
      lodash: "==1.2.5",
      localpkg: ">=1.0.0",
    },
  });

  const eco = buildEcosystemMetadata({
    files: [
      makeManifestFile("pyproject.toml", pyproject, "toml"),
      makeManifestFile("requirements.txt", reqTxt, "plaintext"),
      makeManifestFile("a/package.json", pkgA, "json"),
      makeManifestFile("b/package.json", pkgB, "json"),
    ],
  });

  const conflicts = eco.diagnostics.filter((d) => d.code === "MANIFEST_VERSION_CONFLICT");
  assert.strictEqual(conflicts.some((c) => c.packageName === "fastapi"), false, "fastapi >=0.110.0 and ==0.110.2 must be compatible");
  assert.strictEqual(conflicts.some((c) => c.packageName === "express"), false, "express ^3.0 and ^3.2 must be compatible");
  assert.strictEqual(conflicts.some((c) => c.packageName === "lodash"), false, "lodash ~1.2.0 and ==1.2.5 must be compatible");
  assert.strictEqual(conflicts.some((c) => c.packageName === "localpkg"), false, "workspace:* unparseable constraint must not produce false conflict");
  assert.strictEqual(conflicts.some((c) => c.packageName === "pydantic"), true, "pydantic >=2.0,<3.0 vs >=3.0 must flag conflict");
  assert.strictEqual(conflicts.some((c) => c.packageName === "uvicorn"), true, "uvicorn >=0.110.0 vs ==0.109.0 must flag conflict");
});

finish();
