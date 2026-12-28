/**
 * @file xmlExtractor.js
 * Specialized lightweight parser for XML files.
 * 
 * Extracts:
 * - Elements, tags, attributes, namespaces, and hierarchy
 * - 1-based source coordinates and character offsets
 * - Error-tolerant parsing with diagnostics for malformed tags/unclosed elements
 */

/**
 * Parses XML attributes from a tag attribute string.
 * @param {string} attrString 
 * @param {number} baseLine 
 * @returns {Array<{name: string, value: string, namespace?: string}>}
 */
function parseAttributes(attrString) {
  const attrs = [];
  const attrRegex = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let match;
  while ((match = attrRegex.exec(attrString)) !== null) {
    const rawName = match[1];
    const value = match[2] !== undefined ? match[2] : match[3];
    let namespace = null;
    let localName = rawName;
    if (rawName.includes(":")) {
      const parts = rawName.split(":");
      namespace = parts[0];
      localName = parts[1];
    }
    attrs.push({
      name: rawName,
      localName,
      namespace,
      value,
    });
  }
  return attrs;
}

/**
 * Tokenizes and builds an XML element tree with source line numbers.
 * @param {string} content 
 * @returns {{root: object | null, elementsCount: number, diagnostics: Array<object>}}
 */
function parseXmlDocument(content) {
  const diagnostics = [];
  const lines = content.split(/\r?\n/);
  
  // Calculate line starts
  const lineStarts = [0];
  for (let i = 0; i < lines.length; i++) {
    lineStarts.push(lineStarts[i] + lines[i].length + 1);
  }

  function getLineCol(offset) {
    let low = 0, high = lines.length - 1;
    let lineIdx = 0;
    while (low <= high) {
      const mid = Math.floor((low + high) / 2);
      if (lineStarts[mid] <= offset) {
        lineIdx = mid;
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
    return {
      line: lineIdx + 1,
      column: offset - lineStarts[lineIdx],
    };
  }

  const stack = [];
  const rootElements = [];
  let elementsCount = 0;

  // Regex matching tags, comments, cdata, processing instructions
  const tagRegex = /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<(\/)?([a-zA-Z0-9_:-]+)([^>]*?)(\/)?>/g;
  let match;

  while ((match = tagRegex.exec(content)) !== null) {
    const fullMatch = match[0];
    const matchOffset = match.index;
    const endOffset = match.index + fullMatch.length;
    const startLoc = getLineCol(matchOffset);
    const endLoc = getLineCol(endOffset);

    // Comments, CDATA, PI
    if (fullMatch.startsWith("<!--") || fullMatch.startsWith("<![CDATA[") || fullMatch.startsWith("<?")) {
      continue;
    }

    const isClose = !!match[1];
    const tagName = match[2];
    const rawAttrs = match[3] || "";
    const isSelfClosing = !!match[4];

    if (isClose) {
      // Closing tag: </tag>
      if (stack.length === 0) {
        diagnostics.push({
          message: `Unexpected closing tag </${tagName}> without matching opening tag.`,
          severity: "error",
          line: startLoc.line,
          column: startLoc.column,
        });
      } else {
        const top = stack[stack.length - 1];
        if (top.tag === tagName) {
          top.location.endLine = endLoc.line;
          top.location.endColumn = endLoc.column;
          top.location.byteOffsetEnd = endOffset;
          stack.pop();
        } else {
          diagnostics.push({
            message: `Mismatched closing tag </${tagName}>; expected </${top.tag}> opened at line ${top.location.startLine}.`,
            severity: "error",
            line: startLoc.line,
            column: startLoc.column,
          });
          // Attempt stack recovery if parent matches
          const parentIdx = stack.findIndex((item) => item.tag === tagName);
          if (parentIdx !== -1) {
            stack.splice(parentIdx);
          }
        }
      }
    } else {
      // Opening or self-closing tag
      elementsCount++;
      let namespace = null;
      let localName = tagName;
      if (tagName.includes(":")) {
        const parts = tagName.split(":");
        namespace = parts[0];
        localName = parts[1];
      }

      const attrs = parseAttributes(rawAttrs);
      const elemNode = {
        tag: tagName,
        localName,
        namespace,
        attributes: attrs,
        attributesCount: attrs.length,
        children: [],
        location: {
          startLine: startLoc.line,
          startColumn: startLoc.column,
          endLine: endLoc.line,
          endColumn: endLoc.column,
          byteOffsetStart: matchOffset,
          byteOffsetEnd: endOffset,
        },
      };

      if (stack.length > 0) {
        stack[stack.length - 1].children.push(elemNode);
      } else {
        rootElements.push(elemNode);
      }

      if (!isSelfClosing) {
        stack.push(elemNode);
      }
    }
  }

  // Check unclosed tags on stack
  while (stack.length > 0) {
    const unclosed = stack.pop();
    diagnostics.push({
      message: `Unclosed XML tag <${unclosed.tag}> opened at line ${unclosed.location.startLine}.`,
      severity: "error",
      line: unclosed.location.startLine,
      column: unclosed.location.startColumn,
    });
  }

  return {
    root: rootElements.length === 1 ? rootElements[0] : { tag: "__root__", children: rootElements },
    rootElements,
    elementsCount,
    diagnostics,
  };
}

/**
 * Extracts outline symbols for XML (top-level elements & major children).
 * @param {Array<object>} rootElements 
 * @returns {Array<object>}
 */
function extractXmlSymbols(rootElements) {
  const symbols = [];
  function addElem(elem, depth = 0) {
    if (!elem || depth > 2) return;
    symbols.push({
      name: `<${elem.tag}>`,
      kind: "element",
      namespace: elem.namespace || null,
      attributesCount: elem.attributesCount,
      line: elem.location.startLine,
      location: elem.location,
    });
    for (const child of elem.children || []) {
      addElem(child, depth + 1);
    }
  }

  for (const root of rootElements) {
    addElem(root, 0);
  }
  return symbols;
}

/**
 * Extracts structured data from XML source.
 * @param {object} params
 * @param {string} params.content
 * @param {string} params.filename
 * @returns {Promise<import("./extractorInterface").ExtractorResult>}
 */
async function extractXml({ content = "", filename = "" }) {
  const trimmed = content.trim();
  if (!trimmed) {
    return {
      language: "XML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "custom-xml-extractor",
      parseSuccess: true,
      parseDiagnostics: [],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: {
        format: "xml",
        elementsCount: 0,
        root: null,
      },
    };
  }

  try {
    const { root, rootElements, elementsCount, diagnostics } = parseXmlDocument(content);
    const symbols = extractXmlSymbols(rootElements);

    return {
      language: "XML",
      languageSupported: true,
      supportStatus: "full",
      processorId: "custom-xml-extractor",
      parseSuccess: diagnostics.length === 0,
      parseDiagnostics: diagnostics,
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols,
      extractedData: {
        format: "xml",
        elementsCount,
        root,
        diagnosticsCount: diagnostics.length,
      },
    };
  } catch (err) {
    return {
      language: "XML",
      languageSupported: true,
      supportStatus: "partial",
      processingFailed: true,
      processorId: "custom-xml-extractor",
      parseSuccess: false,
      parseDiagnostics: [{ message: `XML extraction error: ${err.message}`, severity: "error", line: 1, column: 0 }],
      structure: { imports: [], functions: [], classes: [], exports: [] },
      symbols: [],
      extractedData: null,
    };
  }
}

module.exports = {
  extractXml,
};
