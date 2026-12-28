/**
 * lineMetrics.js
 * Independent Line Metrics Engine for AI Code Reviewer & Repository Auditor.
 * 
 * Computes line metrics (total lines, blank lines, comment-only lines, and SLOC)
 * independently of AST parsing.
 * 
 * Heuristic Limitations:
 * - Single-line detection: Lines containing both code and trailing comments
 *   (e.g., code followed by a comment) are classified as code lines, not comment lines.
 * - String literals: Complex multi-line template literals containing comment markers
 *   may be counted as comments by line-based heuristics.
 * - Perfectly accurate SLOC cannot be mathematically guaranteed for arbitrary languages
 *   without executing language-specific lexers, but this provides consistent, fast,
 *   safe, and zero-crash heuristics across the entire repository.
 */

// Language category groupings by comment syntax
const COMMENT_FAMILIES = {
  // C-family / JavaScript / TypeScript / Java / C / C++ / C# / Go / Rust / PHP / Swift / Kotlin
  C_STYLE: new Set([
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp",
    ".cs", ".go", ".rs", ".php", ".swift", ".kt", ".kts",
    ".scala", ".dart"
  ]),

  // Hash-based comments: Python, Ruby, Shell, YAML, TOML, Dockerfile
  HASH_STYLE: new Set([
    ".py", ".pyw", ".rb", ".sh", ".bash", ".zsh",
    ".yaml", ".yml", ".toml", ".r", ".pl", ".pm"
  ]),

  // SQL-style: -- and block comments
  SQL_STYLE: new Set([
    ".sql", ".ddl", ".dml"
  ]),

  // XML / HTML style
  MARKUP_STYLE: new Set([
    ".html", ".htm", ".xml", ".svg", ".xhtml"
  ])
};

/**
 * Normalizes extension string to lowercase with leading dot.
 */
function normalizeExtension(ext) {
  if (!ext) return "";
  const cleaned = ext.trim().toLowerCase();
  return cleaned.startsWith(".") ? cleaned : "." + cleaned;
}

/**
 * Calculates total lines, blank lines, comment-only lines, and SLOC.
 * 
 * @param {string} content - Raw file text content
 * @param {string} extension - File extension (e.g., '.js', '.py', '.sql')
 * @returns {{ totalLines: number, blankLines: number, commentLines: number, codeLines: number }}
 */
function calculateLineMetrics(content, extension) {
  if (!content || typeof content !== "string" || content.length === 0) {
    return {
      totalLines: 0,
      blankLines: 0,
      commentLines: 0,
      codeLines: 0
    };
  }

  const ext = normalizeExtension(extension);
  const lines = content.split("\n");
  const totalLines = lines.length;

  let blankLines = 0;
  let commentLines = 0;

  // Multi-line block comment tracking state
  let inBlockComment = false;
  let blockCommentCloser = null;

  // Determine comment family
  const isCStyle = COMMENT_FAMILIES.C_STYLE.has(ext);
  const isHashStyle = COMMENT_FAMILIES.HASH_STYLE.has(ext);
  const isSqlStyle = COMMENT_FAMILIES.SQL_STYLE.has(ext);
  const isMarkupStyle = COMMENT_FAMILIES.MARKUP_STYLE.has(ext);
  const isPython = ext === ".py" || ext === ".pyw";

  for (let i = 0; i < totalLines; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    // 1. Blank Line Detection
    if (trimmed.length === 0) {
      blankLines++;
      continue;
    }

    // 2. Multi-line Block Comment Active State
    if (inBlockComment) {
      commentLines++;
      if (blockCommentCloser && trimmed.includes(blockCommentCloser)) {
        inBlockComment = false;
        blockCommentCloser = null;
      }
      continue;
    }

    // 3. Language-Aware Comment Detection
    if (isCStyle) {
      // Start of block comment
      if (trimmed.startsWith("/*")) {
        commentLines++;
        if (!trimmed.includes("*/")) {
          inBlockComment = true;
          blockCommentCloser = "*/";
        }
        continue;
      }

      // Single line comments: // or JSDoc middle line continuation *
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) {
        commentLines++;
        continue;
      }
    } else if (isHashStyle) {
      // Python docstring multi-line blocks (""" or ''')
      if (isPython && (trimmed.startsWith('"""') || trimmed.startsWith("'''"))) {
        commentLines++;
        const quote = trimmed.slice(0, 3);
        const remainder = trimmed.slice(3);
        // If closing quote is not on the same line, mark inBlockComment
        if (!remainder.includes(quote)) {
          inBlockComment = true;
          blockCommentCloser = quote;
        }
        continue;
      }

      // Single-line hash comment
      if (trimmed.startsWith("#")) {
        commentLines++;
        continue;
      }
    } else if (isSqlStyle) {
      // SQL block comment
      if (trimmed.startsWith("/*")) {
        commentLines++;
        if (!trimmed.includes("*/")) {
          inBlockComment = true;
          blockCommentCloser = "*/";
        }
        continue;
      }

      // SQL single line comment --
      if (trimmed.startsWith("--")) {
        commentLines++;
        continue;
      }
    } else if (isMarkupStyle) {
      // Markup comment <!-- ... -->
      if (trimmed.startsWith("<!--")) {
        commentLines++;
        if (!trimmed.includes("-->")) {
          inBlockComment = true;
          blockCommentCloser = "-->";
        }
        continue;
      }
    }

    // For plain text / unsupported extensions without recognized comment syntax,
    // lines are treated as code/text lines unless blank.
  }

  // SLOC calculation: non-blank, non-comment lines
  const codeLines = Math.max(0, totalLines - blankLines - commentLines);

  return {
    totalLines,
    blankLines,
    commentLines,
    codeLines
  };
}

module.exports = {
  calculateLineMetrics,
  COMMENT_FAMILIES
};
