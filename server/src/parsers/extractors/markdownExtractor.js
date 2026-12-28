/**
 * @file markdownExtractor.js
 * Specialized AST-like document extractor for Markdown files (.md, .markdown).
 * 
 * Extracts:
 * - Headings with hierarchy levels (h1-h6) and anchor IDs
 * - Document sections grouped by heading
 * - Paragraphs with line ranges
 * - Links ([text](url)) with targets and titles
 * - Code blocks (```language ... ```) with declared language and line locations
 * - 1-based source coordinates for all elements
 */

/**
 * Extracts all links ([text](url)) from a text block with 1-based line positions.
 * @param {string} text 
 * @param {number} startLine 
 * @returns {Array<object>}
 */
function extractLinks(text, startLine) {
  const links = [];
  const linkRegex = /\[([^\]]+)\]\(([^)]+)\)/g;
  const lines = text.split(/\r?\n/);

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    let match;
    while ((match = linkRegex.exec(line)) !== null) {
      links.push({
        text: match[1],
        url: match[2].trim(),
        line: startLine + lineIdx,
        column: match.index,
      });
    }
  }
  return links;
}

/**
 * Parses Markdown document structure into headings, sections, paragraphs, codeblocks, and links.
 * @param {string} content 
 * @returns {object}
 */
function parseMarkdownDocument(content) {
  const lines = content.split(/\r?\n/);
  const headings = [];
  const codeBlocks = [];
  const paragraphs = [];
  const allLinks = [];
  const diagnostics = [];

  let inCodeBlock = false;
  let codeBlockLang = "";
  let codeBlockStartLine = 0;
  let codeBlockContent = [];

  let currentParagraph = [];
  let currentParagraphStart = 0;

  function flushParagraph() {
    if (currentParagraph.length > 0) {
      const pText = currentParagraph.join("\n");
      const pEnd = currentParagraphStart + currentParagraph.length - 1;
      const links = extractLinks(pText, currentParagraphStart);
      allLinks.push(...links);

      paragraphs.push({
        startLine: currentParagraphStart,
        endLine: pEnd,
        preview: pText.length > 120 ? `${pText.slice(0, 117)}...` : pText,
        linksCount: links.length,
      });
      currentParagraph = [];
      currentParagraphStart = 0;
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];
    const trimmed = line.trim();

    // 1. Code blocks (``` or ~~~)
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      if (!inCodeBlock) {
        flushParagraph();
        inCodeBlock = true;
        codeBlockLang = trimmed.slice(3).trim();
        codeBlockStartLine = lineNum;
        codeBlockContent = [];
      } else {
        inCodeBlock = false;
        codeBlocks.push({
          language: codeBlockLang || "text",
          startLine: codeBlockStartLine,
          endLine: lineNum,
          linesCount: codeBlockContent.length,
        });
        codeBlockLang = "";
        codeBlockStartLine = 0;
        codeBlockContent = [];
      }
      continue;
    }

    if (inCodeBlock) {
      codeBlockContent.push(line);
      continue;
    }

    // 2. Headings (# Heading)
    const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      flushParagraph();
      const level = headingMatch[1].length;
      const title = headingMatch[2].trim();
      const slug = title
        .toLowerCase()
        .replace(/[^\w\s-]/g, "")
        .replace(/\s+/g, "-");

      const hLinks = extractLinks(title, lineNum);
      allLinks.push(...hLinks);

      headings.push({
        title,
        level,
        slug,
        line: lineNum,
        location: {
          startLine: lineNum,
          startColumn: 0,
          endLine: lineNum,
          endColumn: line.length,
        },
      });
      continue;
    }

    // 3. Blank line flushes paragraph
    if (trimmed === "") {
      flushParagraph();
      continue;
    }

    // 4. Regular paragraph accumulation
    if (currentParagraph.length === 0) {
      currentParagraphStart = lineNum;
    }
    currentParagraph.push(line);
  }

  flushParagraph();

  if (inCodeBlock) {
    diagnostics.push({
      message: `Unclosed code block opened at line ${codeBlockStartLine}.`,
      severity: "warning",
      line: codeBlockStartLine,
    });
  }

  // Build document sections by grouping items under headings
  const sections = [];
  for (let idx = 0; idx < headings.length; idx++) {
    const currentH = headings[idx];
    const nextH = headings[idx + 1];
    const endLine = nextH ? nextH.line - 1 : lines.length;

    sections.push({
      heading: currentH.title,
      level: currentH.level,
      startLine: currentH.line,
      endLine,
      codeBlocksCount: codeBlocks.filter((cb) => cb.startLine >= currentH.line && cb.endLine <= endLine).length,
      paragraphsCount: paragraphs.filter((p) => p.startLine >= currentH.line && p.endLine <= endLine).length,
    });
  }

  return {
    headings,
    sections,
    codeBlocks,
    paragraphs,
    links: allLinks,
    diagnostics,
  };
}

/**
 * Extracts outline symbols from Markdown headings.
 * @param {Array<object>} headings 
 * @returns {Array<object>}
 */
function extractMarkdownSymbols(headings) {
  return headings.map((h) => ({
    name: `${"#".repeat(h.level)} ${h.title}`,
    kind: `heading-${h.level}`,
    level: h.level,
    line: h.line,
    location: h.location,
  }));
}

/**
 * Extracts structured data from Markdown source.
 * @param {object} params
 * @param {string} params.content
 * @param {string} params.filename
 * @returns {Promise<import("./extractorInterface").ExtractorResult>}
 */
async function extractMarkdown({ content = "", filename = "" }) {
  const trimmed = content.trim();
  if (!trimmed) {
    return {
      language: "Markdown",
      languageSupported: true,
      supportStatus: "full",
      processorId: "custom-markdown-extractor",
      parseSuccess: true,
      parseDiagnostics: [],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: {
        format: "markdown",
        headingsCount: 0,
        sectionsCount: 0,
        codeBlocksCount: 0,
        linksCount: 0,
        headings: [],
        sections: [],
        codeBlocks: [],
        links: [],
      },
    };
  }

  try {
    const { headings, sections, codeBlocks, paragraphs, links, diagnostics } = parseMarkdownDocument(content);
    const symbols = extractMarkdownSymbols(headings);

    return {
      language: "Markdown",
      languageSupported: true,
      supportStatus: "full",
      processorId: "custom-markdown-extractor",
      parseSuccess: diagnostics.length === 0,
      parseDiagnostics: diagnostics,
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols,
      extractedData: {
        format: "markdown",
        headingsCount: headings.length,
        sectionsCount: sections.length,
        codeBlocksCount: codeBlocks.length,
        paragraphsCount: paragraphs.length,
        linksCount: links.length,
        headings,
        sections,
        codeBlocks,
        links,
        diagnosticsCount: diagnostics.length,
      },
    };
  } catch (err) {
    return {
      language: "Markdown",
      languageSupported: true,
      supportStatus: "partial",
      processingFailed: true,
      processorId: "custom-markdown-extractor",
      parseSuccess: false,
      parseDiagnostics: [{ message: `Markdown extraction error: ${err.message}`, severity: "error", line: 1, column: 0 }],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: null,
    };
  }
}

module.exports = {
  extractMarkdown,
};
