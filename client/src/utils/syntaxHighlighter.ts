export type SyntaxTokenKind = "plain" | "keyword" | "string" | "comment" | "number" | "type";

export interface SyntaxToken {
  kind: SyntaxTokenKind;
  text: string;
}

const CODE_KEYWORDS = new Set([
  "import", "from", "export", "default", "as", "require", "module",
  "function", "async", "await", "return", "yield", "throw", "throws",
  "const", "let", "var", "val", "mut", "final", "readonly", "static",
  "class", "interface", "type", "enum", "struct", "trait", "impl", "protocol",
  "extends", "implements", "public", "private", "protected", "internal",
  "package", "namespace", "using", "use", "mod", "pub", "fn", "func", "def", "fun",
  "if", "else", "elif", "switch", "case", "when", "match", "for", "while", "do", "loop",
  "in", "of", "break", "continue", "try", "catch", "except", "finally", "raise",
  "new", "this", "self", "super", "true", "false", "null", "nil", "none", "None",
  "True", "False", "void", "int", "float", "double", "boolean", "bool", "string", "str",
]);

const TOKEN_REGEX =
  /(\/\/.*$|#.*$|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][\w$]*\b)/g;

/**
 * Splits a single line of source code into safe syntax-highlighted tokens without HTML injection.
 */
export function tokenizeLine(line: string, languageHint = ""): SyntaxToken[] {
  if (!line) return [{ kind: "plain", text: " " }];

  const lowerLang = languageHint.toLowerCase();
  const hashCommentsEnabled =
    lowerLang.includes("python") ||
    lowerLang.includes("yaml") ||
    lowerLang.includes("toml");

  const tokens: SyntaxToken[] = [];
  let lastIndex = 0;

  TOKEN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_REGEX.exec(line)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ kind: "plain", text: line.slice(lastIndex, match.index) });
    }

    const raw = match[0];
    let kind: SyntaxTokenKind = "plain";

    if (raw.startsWith("//") || raw.startsWith("/*")) {
      kind = "comment";
    } else if (raw.startsWith("#")) {
      kind = hashCommentsEnabled || lowerLang.includes("markdown") ? "comment" : "plain";
    } else if (raw.startsWith('"') || raw.startsWith("'") || raw.startsWith("`")) {
      kind = "string";
    } else if (/^\d/.test(raw)) {
      kind = "number";
    } else if (CODE_KEYWORDS.has(raw)) {
      kind = "keyword";
    } else if (/^[A-Z][A-Za-z0-9_]+$/.test(raw)) {
      kind = "type";
    }

    tokens.push({ kind, text: raw });
    lastIndex = match.index + raw.length;
  }

  if (lastIndex < line.length) {
    tokens.push({ kind: "plain", text: line.slice(lastIndex) });
  }

  return tokens.length > 0 ? tokens : [{ kind: "plain", text: line }];
}

export function getTokenClassName(kind: SyntaxTokenKind): string {
  switch (kind) {
    case "keyword":
      return "text-violet-300 font-medium";
    case "string":
      return "text-emerald-300";
    case "comment":
      return "text-zinc-500 italic";
    case "number":
      return "text-amber-300";
    case "type":
      return "text-sky-300";
    default:
      return "text-zinc-100";
  }
}
