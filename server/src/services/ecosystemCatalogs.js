/**
 * @file ecosystemCatalogs.js
 * Milestone E1 — Offline Language-Scoped Built-in & Standard Library Metadata Registry.
 *
 * Covers all 12 officially supported programming languages:
 *   JavaScript, TypeScript (+TSX), Python, Java, C, C++, Go, C#, Rust, PHP, Kotlin, Swift.
 *
 * Design rules:
 * - Strictly scoped per language: never match stdlib/builtin identifiers across unrelated languages.
 * - Offline & deterministic: zero network calls, zero CVE claims.
 */

const LANGUAGE_ECOSYSTEM_PROFILES = {
  javascript: {
    language: "javascript",
    ecosystems: ["npm"],
    builtinGlobals: new Set([
      "String", "Number", "Boolean", "Array", "Object", "Symbol", "BigInt",
      "Date", "RegExp", "Error", "TypeError", "RangeError", "SyntaxError",
      "Map", "Set", "WeakMap", "WeakSet", "Promise",
      "parseInt", "parseFloat", "isNaN", "isFinite",
      "decodeURI", "decodeURIComponent", "encodeURI", "encodeURIComponent",
      "setTimeout", "clearTimeout", "setInterval", "clearInterval", "setImmediate",
      "fetch", "require", "eval", "Function", "URL", "URLSearchParams",
    ]),
    builtinReceivers: new Set([
      "console", "Math", "JSON", "Promise", "Object", "Array",
      "Number", "String", "Date", "process", "Buffer", "Reflect", "Intl", "Symbol",
    ]),
    stdlibModules: new Set([
      "assert", "assert/strict", "async_hooks", "buffer", "child_process", "cluster",
      "console", "constants", "crypto", "dgram", "diagnostics_channel", "dns",
      "domain", "events", "fs", "fs/promises", "http", "http2", "https",
      "inspector", "module", "net", "os", "path", "path/posix", "path/win32",
      "perf_hooks", "process", "punycode", "querystring", "readline", "repl",
      "stream", "stream/promises", "string_decoder", "timers", "tls", "trace_events",
      "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib",
    ]),
    stdlibPrefixes: ["node:"],
  },

  typescript: {
    language: "typescript",
    ecosystems: ["npm"],
    builtinGlobals: null, // inherits javascript set cleanly below
    builtinReceivers: null,
    stdlibModules: null,
    stdlibPrefixes: ["node:"],
  },

  python: {
    language: "python",
    ecosystems: ["pypi"],
    builtinGlobals: new Set([
      "abs", "all", "any", "ascii", "bin", "bool", "breakpoint", "bytearray", "bytes",
      "callable", "chr", "classmethod", "compile", "complex", "delattr", "dict", "dir",
      "divmod", "enumerate", "eval", "exec", "filter", "float", "format", "frozenset",
      "getattr", "globals", "hasattr", "hash", "help", "hex", "id", "input", "int",
      "isinstance", "issubclass", "iter", "len", "list", "locals", "map", "max",
      "memoryview", "min", "next", "object", "oct", "open", "ord", "pow", "print",
      "property", "range", "repr", "reversed", "round", "set", "setattr", "slice",
      "sorted", "staticmethod", "str", "sum", "super", "tuple", "type", "vars", "zip",
    ]),
    builtinReceivers: new Set(),
    stdlibModules: new Set([
      "abc", "argparse", "array", "ast", "asyncio", "base64", "bisect", "builtins",
      "calendar", "cmath", "collections", "concurrent", "contextlib", "copy", "csv",
      "ctypes", "dataclasses", "datetime", "decimal", "difflib", "email", "enum",
      "errno", "faulthandler", "fcntl", "fileinput", "fnmatch", "fractions", "functools",
      "gc", "getopt", "getpass", "glob", "gzip", "hashlib", "heapq", "hmac", "html",
      "http", "imaplib", "importlib", "inspect", "io", "ipaddress", "itertools", "json",
      "keyword", "linecache", "locale", "logging", "lzma", "math", "mimetypes",
      "multiprocessing", "netrc", "ntpath", "numbers", "operator", "os", "pathlib",
      "pickle", "platform", "plistlib", "posixpath", "pprint", "profile", "pstats",
      "queue", "random", "re", "secrets", "select", "selectors", "shelve", "shlex",
      "shutil", "signal", "site", "smtplib", "socket", "socketserver", "sqlite3",
      "ssl", "stat", "statistics", "string", "struct", "subprocess", "sys",
      "sysconfig", "tarfile", "tempfile", "textwrap", "threading", "time", "timeit",
      "tkinter", "token", "tokenize", "traceback", "types", "typing", "unicodedata",
      "unittest", "urllib", "uuid", "venv", "warnings", "weakref", "xml", "zipfile",
      "zipimport", "zlib",
    ]),
    stdlibPrefixes: ["os.", "collections.", "concurrent.", "email.", "html.", "http.", "importlib.", "logging.", "urllib.", "xml.", "asyncio."],
  },

  java: {
    language: "java",
    ecosystems: ["maven", "gradle"],
    builtinGlobals: new Set(["String", "Integer", "Long", "Double", "Float", "Boolean", "Object", "Runtime"]),
    builtinReceivers: new Set(["System", "Math", "Integer", "Long", "Double", "String", "Objects", "Collections", "Arrays", "Runtime", "Files", "Paths"]),
    stdlibModules: new Set(["java", "javax"]),
    stdlibPrefixes: ["java.", "javax.", "jdk.", "sun."],
  },

  kotlin: {
    language: "kotlin",
    ecosystems: ["gradle", "maven"],
    builtinGlobals: new Set([
      "println", "print", "readLine", "readln", "readlnOrNull",
      "listOf", "mutableListOf", "mapOf", "mutableMapOf", "setOf", "mutableSetOf",
      "arrayOf", "emptyList", "emptyMap", "require", "check", "error", "TODO",
    ]),
    builtinReceivers: new Set(["System", "Math", "Integer", "Runtime", "Regex", "String"]),
    stdlibModules: new Set(["kotlin", "java", "javax"]),
    stdlibPrefixes: ["kotlin.", "java.", "javax."],
  },

  c: {
    language: "c",
    ecosystems: ["vcpkg", "conan", "cmake"],
    builtinGlobals: new Set([
      "printf", "fprintf", "sprintf", "snprintf", "scanf", "fscanf", "sscanf",
      "fgets", "fputs", "puts", "getchar", "putchar", "fopen", "fclose", "fread", "fwrite",
      "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp",
      "strlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp", "strchr", "strstr",
      "atoi", "atol", "strtol", "strtoul", "strtod", "getenv", "system", "popen", "pclose",
      "exit", "abort", "assert",
    ]),
    builtinReceivers: new Set(),
    stdlibModules: new Set([
      "assert.h", "ctype.h", "errno.h", "float.h", "inttypes.h", "limits.h",
      "locale.h", "math.h", "setjmp.h", "signal.h", "stdarg.h", "stdbool.h",
      "stddef.h", "stdint.h", "stdio.h", "stdlib.h", "string.h", "time.h",
      "unistd.h", "fcntl.h", "pthread.h", "sys/types.h", "sys/stat.h",
    ]),
    stdlibPrefixes: ["sys/"],
  },

  cpp: {
    language: "cpp",
    ecosystems: ["vcpkg", "conan", "cmake"],
    builtinGlobals: null, // inherits C builtins cleanly below
    builtinReceivers: new Set(["std"]),
    stdlibModules: new Set([
      "algorithm", "any", "array", "atomic", "bitset", "cassert", "cctype", "cerrno",
      "chrono", "cmath", "cstdint", "cstdio", "cstdlib", "cstring", "ctime", "deque",
      "exception", "filesystem", "fstream", "functional", "future", "iomanip", "ios",
      "iostream", "istream", "iterator", "limits", "list", "map", "memory", "mutex",
      "numeric", "optional", "ostream", "queue", "random", "ranges", "regex", "set",
      "span", "sstream", "stack", "stdexcept", "string", "string_view", "thread",
      "tuple", "type_traits", "unordered_map", "unordered_set", "utility", "variant", "vector",
    ]),
    stdlibPrefixes: ["sys/"],
  },

  go: {
    language: "go",
    ecosystems: ["go"],
    builtinGlobals: new Set([
      "append", "cap", "clear", "close", "complex", "copy", "delete",
      "imag", "len", "make", "max", "min", "new", "panic", "print", "println", "real", "recover",
    ]),
    builtinReceivers: new Set(),
    stdlibModules: new Set([
      "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto",
      "database/sql", "debug", "embed", "encoding", "encoding/base64", "encoding/csv",
      "encoding/hex", "encoding/json", "encoding/xml", "errors", "expvar", "flag",
      "fmt", "go", "hash", "html", "html/template", "image", "index", "io", "io/fs",
      "io/ioutil", "log", "log/slog", "maps", "math", "math/big", "math/rand",
      "mime", "net", "net/http", "net/mail", "net/url", "os", "os/exec", "os/signal",
      "path", "path/filepath", "reflect", "regexp", "runtime", "slices", "sort",
      "strconv", "strings", "sync", "sync/atomic", "syscall", "testing", "text/template",
      "time", "unicode", "unsafe",
    ]),
    stdlibPrefixes: [
      "archive/", "compress/", "container/", "crypto/", "database/", "debug/",
      "encoding/", "go/", "hash/", "html/", "image/", "index/", "io/", "log/",
      "math/", "mime/", "net/", "os/", "path/", "runtime/", "sync/", "testing/", "text/", "unicode/",
    ],
  },

  c_sharp: {
    language: "c_sharp",
    ecosystems: ["nuget"],
    builtinGlobals: new Set(["nameof", "typeof", "sizeof"]),
    builtinReceivers: new Set(["Console", "Convert", "Math", "Environment", "File", "Path", "Directory", "Task", "Int32", "String", "DateTime", "Guid"]),
    stdlibModules: new Set(["System"]),
    stdlibPrefixes: ["System."],
  },

  rust: {
    language: "rust",
    ecosystems: ["cargo"],
    builtinGlobals: new Set(["Some", "None", "Ok", "Err", "Box", "Vec", "String", "println", "print", "eprintln", "format", "vec", "panic"]),
    builtinReceivers: new Set(["std", "core", "alloc"]),
    stdlibModules: new Set(["std", "core", "alloc", "proc_macro", "test"]),
    stdlibPrefixes: ["std::", "core::", "alloc::", "proc_macro::"],
  },

  php: {
    language: "php",
    ecosystems: ["composer"],
    builtinGlobals: new Set([
      "strlen", "substr", "strpos", "str_replace", "str_contains", "trim", "ltrim", "rtrim",
      "strtolower", "strtoupper", "explode", "implode", "htmlspecialchars", "htmlentities",
      "strip_tags", "urlencode", "urldecode", "rawurlencode", "base64_encode", "base64_decode",
      "json_encode", "json_decode", "intval", "floatval", "boolval", "strval",
      "isset", "empty", "is_array", "is_string", "is_numeric", "count",
      "array_map", "array_filter", "array_merge", "array_keys", "array_values", "in_array",
      "preg_match", "preg_replace", "sprintf", "printf", "basename", "dirname", "realpath",
      "file_get_contents", "file_put_contents", "fopen", "unlink",
      "exec", "shell_exec", "system", "passthru", "proc_open", "header",
    ]),
    builtinReceivers: new Set(["PDO", "DateTime", "Exception", "RuntimeException"]),
    stdlibModules: new Set(["PDO", "mysqli", "DateTime", "DateTimeImmutable", "Exception", "SplFileInfo"]),
    stdlibPrefixes: [],
  },

  swift: {
    language: "swift",
    ecosystems: ["swiftpm"],
    builtinGlobals: new Set(["print", "debugPrint", "fatalError", "precondition", "assert", "abs", "min", "max", "zip", "Int", "Double", "String", "Array", "Dictionary", "Set"]),
    builtinReceivers: new Set(["FileManager", "URLSession", "JSONDecoder", "JSONEncoder", "UserDefaults", "DispatchQueue"]),
    stdlibModules: new Set(["Swift", "Foundation", "Dispatch", "Combine", "CoreFoundation", "Darwin", "Glibc", "UIKit", "SwiftUI", "PackageDescription", "PackagePlugin"]),
    stdlibPrefixes: ["Foundation.", "Dispatch."],
  },
};

// Link shared TS / JS and C++ / C immutable base sets cleanly without mutating JS vs non-JS behavior
LANGUAGE_ECOSYSTEM_PROFILES.typescript.builtinGlobals = LANGUAGE_ECOSYSTEM_PROFILES.javascript.builtinGlobals;
LANGUAGE_ECOSYSTEM_PROFILES.typescript.builtinReceivers = LANGUAGE_ECOSYSTEM_PROFILES.javascript.builtinReceivers;
LANGUAGE_ECOSYSTEM_PROFILES.typescript.stdlibModules = LANGUAGE_ECOSYSTEM_PROFILES.javascript.stdlibModules;

LANGUAGE_ECOSYSTEM_PROFILES.cpp.builtinGlobals = LANGUAGE_ECOSYSTEM_PROFILES.c.builtinGlobals;
for (const h of LANGUAGE_ECOSYSTEM_PROFILES.c.stdlibModules) {
  LANGUAGE_ECOSYSTEM_PROFILES.cpp.stdlibModules.add(h);
}

function normalizeLanguageKey(langOrGrammar = "") {
  const g = String(langOrGrammar || "").trim().toLowerCase();
  if (!g) return "unknown";
  if (g === "tsx" || g === "jsx" || g === "mjs" || g === "cjs" || g === "typescript (tsx)") return "typescript";
  if (g === "js" || g === "javascript") return "javascript";
  if (g === "ts" || g === "typescript") return "typescript";
  if (g === "py" || g === "python") return "python";
  if (g === "cs" || g === "csharp" || g === "c#") return "c_sharp";
  if (g === "c++" || g === "cc" || g === "cxx" || g === "hpp" || g === "cpp") return "cpp";
  if (g === "kt" || g === "kts" || g === "kotlin") return "kotlin";
  if (g === "rs" || g === "rust") return "rust";
  if (g === "golang" || g === "go") return "go";
  return g;
}

function getLanguageProfile(langOrGrammar) {
  const key = normalizeLanguageKey(langOrGrammar);
  return LANGUAGE_ECOSYSTEM_PROFILES[key] || null;
}

function isStdlibModule(langOrGrammar, moduleSpec, importType = null) {
  if (!moduleSpec || typeof moduleSpec !== "string") return false;
  const profile = getLanguageProfile(langOrGrammar);
  if (!profile) return false;

  const trimmed = moduleSpec.trim();
  const key = profile.language;

  // Rust: `std::fs::read` or bare `std`
  if (key === "rust") {
    const rootCrate = trimmed.split("::")[0];
    return profile.stdlibModules.has(rootCrate);
  }

  // C / C++: only angle-bracket / system includes (`importType !== "c_include"` checks non-local too)
  if (key === "c" || key === "cpp") {
    return profile.stdlibModules.has(trimmed) || profile.stdlibPrefixes.some((p) => trimmed.startsWith(p));
  }

  // Python: `from urllib.parse import urljoin` -> root segment `urllib`
  if (key === "python") {
    const rootPkg = trimmed.split(".")[0];
    return profile.stdlibModules.has(trimmed) || profile.stdlibModules.has(rootPkg);
  }

  // PHP: `PDO`, `mysqli`, etc. (`\PDO` normalized)
  if (key === "php") {
    const normalized = trimmed.replace(/^\\+/, "");
    return profile.stdlibModules.has(normalized);
  }

  if (profile.stdlibModules && profile.stdlibModules.has(trimmed)) {
    return true;
  }
  if (Array.isArray(profile.stdlibPrefixes)) {
    for (const prefix of profile.stdlibPrefixes) {
      if (trimmed.startsWith(prefix)) return true;
    }
  }
  return false;
}

function isLanguageBuiltinCallee(langOrGrammar, calleeName) {
  if (!calleeName) return false;
  const profile = getLanguageProfile(langOrGrammar);
  return Boolean(profile && profile.builtinGlobals && profile.builtinGlobals.has(calleeName));
}

function isLanguageBuiltinReceiver(langOrGrammar, receiverName) {
  if (!receiverName) return false;
  const profile = getLanguageProfile(langOrGrammar);
  if (!profile || !profile.builtinReceivers) return false;
  if (profile.builtinReceivers.has(receiverName)) return true;
  // C++ scoped std namespace prefix like `std::env` or `std`
  if (profile.language === "cpp" && (receiverName === "std" || receiverName.startsWith("std::"))) {
    return true;
  }
  // Rust std/core/alloc paths like `std::env` or `std::fs`
  if (profile.language === "rust" && (profile.stdlibModules.has(receiverName.split("::")[0]))) {
    return true;
  }
  return false;
}

/**
 * Extracts canonical package name from a raw module specifier per ecosystem rules
 * (no loose substring matching).
 */
function extractEcosystemPackageName(langOrGrammar, moduleSpec) {
  if (!moduleSpec || typeof moduleSpec !== "string") return null;
  const key = normalizeLanguageKey(langOrGrammar);
  const trimmed = moduleSpec.trim();
  if (!trimmed || trimmed.startsWith(".") || trimmed.startsWith("/")) return null;

  if (key === "javascript" || key === "typescript") {
    if (trimmed.startsWith("node:")) return trimmed;
    if (trimmed.startsWith("@")) {
      const parts = trimmed.split("/");
      return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : trimmed;
    }
    return trimmed.split("/")[0];
  }

  if (key === "python") {
    return trimmed.split(".")[0];
  }

  if (key === "rust") {
    return trimmed.split("::")[0];
  }

  if (key === "go") {
    return trimmed;
  }

  if (key === "php") {
    const parts = trimmed.replace(/^\\+/, "").split("\\").filter(Boolean);
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : parts[0] || null;
  }

  return trimmed;
}

module.exports = {
  LANGUAGE_ECOSYSTEM_PROFILES,
  normalizeLanguageKey,
  getLanguageProfile,
  isStdlibModule,
  isLanguageBuiltinCallee,
  isLanguageBuiltinReceiver,
  extractEcosystemPackageName,
};
