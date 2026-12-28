"use client";

import { useState, useEffect, useRef } from "react";
import { API_ENDPOINTS, buildApiUrl } from "../utils/apiConfig";

export interface UploadedFileMetadata {
  originalName: string;
  relativePath?: string;
  savedAs: string;
  repositoryId?: string;
  batchId?: string;
  size: number;
  mimetype: string;
}

export interface CodeNavigationTarget {
  fileId: string;
  line?: number | null;
  requestKey: number;
}

interface CodeViewerProps {
  files: UploadedFileMetadata[];
  navigationTarget?: CodeNavigationTarget | null;
}

interface ExtractedContent {
  filename: string;
  extension: string;
  size: number;
  bytesRead: number;
  lineCount: number;
  characterCount: number;
  truncated: boolean;
  content: string;
}

interface LineMetrics {
  totalLines: number;
  blankLines: number;
  commentLines: number;
  codeLines: number;
}

interface ImportItem {
  source: string;
  isExternal: boolean;
  line: number;
  type: string;
}

interface FunctionItem {
  name: string;
  line: number;
  isAsync: boolean;
  isExported: boolean;
  kind: string;
}

interface ClassItem {
  name: string;
  line: number;
  isExported: boolean;
  extends: string | null;
}

interface ExportItem {
  name: string;
  line: number;
  isDefault: boolean;
}

interface AnalysisResult {
  schemaVersion?: string;
  identity?: {
    filename: string;
    originalName: string;
    relativePath: string | null;
    repositoryId?: string | null;
    batchId?: string | null;
    extension: string;
    size: number;
    bytesRead: number;
  };
  classification?: {
    language: string;
    languageSupported: boolean;
    fileCategory: string;
    supportStatus: string;
    processingStatus: string;
    processorId: string;
  };
  code?: object | null;
  configuration?: object | null;
  documentation?: object | null;
  data?: object | null;
  filename: string;
  extension: string;
  size: number;
  bytesRead: number;
  truncated: boolean;
  partial: boolean;
  language: string;
  languageSupported: boolean;
  supportStatus?: string;
  metrics: LineMetrics;
  structure: {
    imports: ImportItem[];
    functions: FunctionItem[];
    classes: ClassItem[];
    exports: ExportItem[];
  };
  symbols?: Array<{
    name: string;
    kind: string;
    line: number;
    location?: object;
  }>;
}

export default function CodeViewer({ files, navigationTarget = null }: CodeViewerProps) {
  // Track selected file ID. When files change, default to the first file.
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [prevFirstFileId, setPrevFirstFileId] = useState<string | null>(null);
  const [prevNavKey, setPrevNavKey] = useState<number | null>(null);
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);

  // Active view tab: "code" or "outline"
  const [activeTab, setActiveTab] = useState<"code" | "outline">("code");

  // Sync with new uploads: when a new upload arrives, automatically select its first file
  const currentFirstFileId = files && files.length > 0 ? files[0].savedAs : null;
  if (currentFirstFileId !== prevFirstFileId) {
    setPrevFirstFileId(currentFirstFileId);
    setSelectedFileId(currentFirstFileId);
    setHighlightedLine(null);
  }

  // Sync with external finding navigation requests (select file, switch to code tab, highlight line)
  if (navigationTarget && navigationTarget.requestKey !== prevNavKey) {
    setPrevNavKey(navigationTarget.requestKey);
    if (files.some((f) => f.savedAs === navigationTarget.fileId)) {
      setSelectedFileId(navigationTarget.fileId);
      setActiveTab("code");
      setHighlightedLine(navigationTarget.line ?? null);
    }
  }

  const selectedFile =
    (files && files.find((f) => f.savedAs === selectedFileId)) ||
    (files && files.length > 0 ? files[0] : null);

  const [contentCache, setContentCache] = useState<Record<string, ExtractedContent>>({});
  const [analysisCache, setAnalysisCache] = useState<Record<string, AnalysisResult>>({});

  const [loadingFileId, setLoadingFileId] = useState<string | null>(null);
  const [loadingAnalysisId, setLoadingAnalysisId] = useState<string | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  const [retryTrigger, setRetryTrigger] = useState<number>(0);

  const abortControllerRef = useRef<AbortController | null>(null);
  const analysisAbortRef = useRef<AbortController | null>(null);
  const highlightedLineRef = useRef<HTMLDivElement | null>(null);

  // Fetch content
  useEffect(() => {
    if (!selectedFile) return;

    const fileToFetch = selectedFile;
    if (contentCache[fileToFetch.savedAs]) return;

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }

    const controller = new AbortController();
    abortControllerRef.current = controller;

    let isSubscribed = true;

    const executeFetch = async () => {
      setLoadingFileId(fileToFetch.savedAs);
      setError(null);

      try {
        const res = await fetch(
          buildApiUrl(API_ENDPOINTS.fileContent(fileToFetch.savedAs)),
          { signal: controller.signal }
        );
        const data = await res.json();

        if (!isSubscribed) return;

        if (!res.ok || !data.success) {
          throw new Error(data.error || "Failed to load file content.");
        }

        setContentCache((prev) => ({
          ...prev,
          [fileToFetch.savedAs]: data.file,
        }));
      } catch (err: unknown) {
        if (!isSubscribed) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Error fetching file content.");
      } finally {
        if (isSubscribed) {
          setLoadingFileId((current) => (current === fileToFetch.savedAs ? null : current));
        }
      }
    };

    executeFetch();

    return () => {
      isSubscribed = false;
      controller.abort();
    };
  }, [selectedFile, contentCache, retryTrigger]);

  // Fetch analysis
  useEffect(() => {
    if (!selectedFile) return;

    const fileToFetch = selectedFile;
    if (analysisCache[fileToFetch.savedAs]) return;

    if (analysisAbortRef.current) {
      analysisAbortRef.current.abort();
    }

    const controller = new AbortController();
    analysisAbortRef.current = controller;

    let isSubscribed = true;

    const executeAnalysisFetch = async () => {
      setLoadingAnalysisId(fileToFetch.savedAs);
      setAnalysisError(null);

      try {
        const res = await fetch(
          buildApiUrl(API_ENDPOINTS.fileAnalysis(fileToFetch.savedAs)),
          { signal: controller.signal }
        );
        const data = await res.json();

        if (!isSubscribed) return;

        if (!res.ok || !data.success) {
          throw new Error(data.error || "Failed to analyze file.");
        }

        setAnalysisCache((prev) => ({
          ...prev,
          [fileToFetch.savedAs]: data.analysis,
        }));
      } catch (err: unknown) {
        if (!isSubscribed) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setAnalysisError(err instanceof Error ? err.message : "Error analyzing file.");
      } finally {
        if (isSubscribed) {
          setLoadingAnalysisId((current) => (current === fileToFetch.savedAs ? null : current));
        }
      }
    };

    executeAnalysisFetch();

    return () => {
      isSubscribed = false;
      controller.abort();
    };
  }, [selectedFile, analysisCache, retryTrigger]);

  const handleRetry = () => {
    setError(null);
    setAnalysisError(null);
    setRetryTrigger((prev) => prev + 1);
  };

  const formatSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const currentContent = selectedFile ? contentCache[selectedFile.savedAs] : null;
  const currentAnalysis = selectedFile ? analysisCache[selectedFile.savedAs] : null;

  useEffect(() => {
    if (!files || files.length === 0) return;
    if (
      activeTab === "code" &&
      currentContent &&
      highlightedLine !== null &&
      highlightedLineRef.current
    ) {
      highlightedLineRef.current.scrollIntoView({
        block: "center",
        behavior: "smooth",
      });
    }
  }, [files, activeTab, currentContent, highlightedLine, selectedFileId]);

  if (!files || files.length === 0) {
    return null;
  }
  const isContentLoading = selectedFile ? loadingFileId === selectedFile.savedAs : false;
  const isAnalysisLoading = selectedFile ? loadingAnalysisId === selectedFile.savedAs : false;

  const symbolCount = currentAnalysis?.structure
    ? currentAnalysis.structure.functions.length + currentAnalysis.structure.classes.length
    : 0;

  return (
    <div className="mt-8 rounded-2xl border border-zinc-200 bg-white overflow-hidden shadow-sm dark:border-zinc-800 dark:bg-zinc-900/80">
      {/* Header bar */}
      <div className="border-b border-zinc-200 bg-zinc-50/80 px-6 py-4 dark:border-zinc-800 dark:bg-zinc-950/60 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
            <span>Source Code Explorer</span>
            <span className="text-xs font-normal px-2 py-0.5 rounded-full bg-blue-100 text-blue-700 dark:bg-blue-950 dark:text-blue-300">
              {files.length} file{files.length > 1 ? "s" : ""} available
            </span>
          </h3>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
            Select an uploaded file to inspect its source code, line metrics, imports, and symbols.
          </p>
        </div>

        {/* View Switcher Tabs */}
        <div className="flex items-center gap-1 bg-zinc-200/70 dark:bg-zinc-800/80 p-1 rounded-xl text-xs">
          <button
            type="button"
            onClick={() => setActiveTab("code")}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all flex items-center gap-1.5 ${activeTab === "code"
                ? "bg-white text-zinc-900 shadow-xs dark:bg-zinc-900 dark:text-zinc-100"
                : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
              }`}
          >
            <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
            </svg>
            <span>Source Code</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("outline")}
            className={`px-3 py-1.5 rounded-lg font-medium transition-all flex items-center gap-1.5 ${activeTab === "outline"
                ? "bg-white text-zinc-900 shadow-xs dark:bg-zinc-900 dark:text-zinc-100"
                : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
              }`}
          >
            <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h7" />
            </svg>
            <span>Outline & Metrics</span>
            {currentAnalysis && currentAnalysis.languageSupported && (
              <span className="text-[10px] px-1.5 py-0.2 rounded-full bg-blue-100 text-blue-700 dark:bg-blue-900/60 dark:text-blue-300">
                {symbolCount}
              </span>
            )}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 min-h-[460px]">
        {/* Left Sidebar: Selectable File List */}
        <div className="border-b md:border-b-0 md:border-r border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/30 p-3 overflow-y-auto max-h-[560px]">
          <div className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider px-2 py-1 mb-1">
            Uploaded Files
          </div>
          <ul className="space-y-1">
            {files.map((file) => {
              const isSelected = selectedFile?.savedAs === file.savedAs;
              const hasCachedContent = !!contentCache[file.savedAs];
              const fileAnalysis = analysisCache[file.savedAs];

              return (
                <li key={file.savedAs}>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedFileId(file.savedAs);
                      setHighlightedLine(null);
                    }}
                    className={`w-full text-left px-3 py-2.5 rounded-xl text-xs transition-all flex flex-col gap-1 ${isSelected
                        ? "bg-blue-600 text-white shadow-sm shadow-blue-500/20 font-medium"
                        : "text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60"
                      }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono">{file.originalName}</span>
                      <div className="flex items-center gap-1.5 flex-shrink-0">
                        {fileAnalysis && (
                          <span
                            className={`text-[9px] px-1 rounded font-mono ${isSelected
                                ? "bg-blue-700/80 text-blue-100"
                                : "bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400"
                              }`}
                          >
                            {fileAnalysis.metrics.codeLines} SLOC
                          </span>
                        )}
                        {hasCachedContent && !isSelected && (
                          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 flex-shrink-0" title="Cached" />
                        )}
                      </div>
                    </div>
                    <div
                      className={`text-[10px] ${isSelected ? "text-blue-100" : "text-zinc-400 dark:text-zinc-500"
                        }`}
                    >
                      {formatSize(file.size)}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {/* Right Pane */}
        <div className="md:col-span-3 flex flex-col bg-zinc-950 text-zinc-100">
          {/* Metadata bar */}
          {selectedFile && (
            <div className="flex flex-wrap items-center justify-between border-b border-zinc-800 px-4 py-3 bg-zinc-900/90 text-xs text-zinc-300 gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-white text-sm">
                  {selectedFile.originalName}
                </span>
                {currentAnalysis && (
                  <span className="px-2 py-0.5 rounded bg-blue-950/70 text-blue-300 border border-blue-800/50 text-[11px] font-mono">
                    {currentAnalysis.language}
                  </span>
                )}
                {currentContent && !currentAnalysis && (
                  <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-300 text-[11px] font-mono">
                    {currentContent.extension}
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-400">
                <span>
                  Size:{" "}
                  <strong className="text-zinc-200 font-mono">
                    {currentContent ? formatSize(currentContent.size) : formatSize(selectedFile.size)}
                  </strong>
                </span>
                {currentAnalysis ? (
                  <>
                    <span>
                      SLOC:{" "}
                      <strong className="text-emerald-400 font-mono">
                        {currentAnalysis.metrics.codeLines.toLocaleString()}
                      </strong>
                    </span>
                    <span>
                      Lines:{" "}
                      <strong className="text-zinc-200 font-mono">
                        {currentAnalysis.metrics.totalLines.toLocaleString()}
                      </strong>
                    </span>
                  </>
                ) : currentContent ? (
                  <span>
                    Lines:{" "}
                    <strong className="text-zinc-200 font-mono">
                      {currentContent.lineCount.toLocaleString()}
                    </strong>
                  </span>
                ) : null}
              </div>
            </div>
          )}

          {/* Truncation Notice Warning Banner */}
          {(currentContent?.truncated || currentAnalysis?.truncated) && (
            <div className="bg-amber-950/70 border-b border-amber-800/80 px-4 py-2.5 text-xs text-amber-200 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <svg className="w-4 h-4 text-amber-400 flex-shrink-0" fill="currentColor" viewBox="0 0 20 20">
                  <path
                    fillRule="evenodd"
                    d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z"
                    clipRule="evenodd"
                  />
                </svg>
                <span>
                  <strong>Partial content & analysis notice:</strong> File exceeds 1 MB limit and was truncated at{" "}
                  <span className="font-mono font-semibold">
                    {formatSize(currentAnalysis?.bytesRead || currentContent?.bytesRead || 0)}
                  </span>
                  . Metrics and structural symbols reflect the analyzed portion only.
                </span>
              </div>
            </div>
          )}

          {/* Tab 1: Source Code View */}
          {activeTab === "code" && (
            <div className="flex-1 p-4 overflow-auto max-h-[500px]">
              {isContentLoading ? (
                <div className="flex flex-col items-center justify-center py-20 text-zinc-400 space-y-3">
                  <svg
                    className="animate-spin h-6 w-6 text-blue-500"
                    xmlns="http://www.w3.org/2000/svg"
                    fill="none"
                    viewBox="0 0 24 24"
                  >
                    <circle
                      className="opacity-25"
                      cx="12"
                      cy="12"
                      r="10"
                      stroke="currentColor"
                      strokeWidth="4"
                    />
                    <path
                      className="opacity-75"
                      fill="currentColor"
                      d="M4 12a8 8 0 018-8v8H4z"
                    />
                  </svg>
                  <p className="text-xs">Fetching source code from server...</p>
                </div>
              ) : error ? (
                <div className="flex flex-col items-center justify-center py-16 text-center space-y-4">
                  <div className="p-3 rounded-full bg-rose-950/60 text-rose-400">
                    <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        strokeWidth={2}
                        d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
                      />
                    </svg>
                  </div>
                  <div className="max-w-sm space-y-1">
                    <p className="text-sm font-semibold text-rose-300">Unable to load file content</p>
                    <p className="text-xs text-zinc-400">{error}</p>
                  </div>
                  <button
                    type="button"
                    onClick={handleRetry}
                    className="px-4 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs font-medium text-white transition-colors"
                  >
                    Retry Loading
                  </button>
                </div>
              ) : currentContent ? (
                <div className="font-mono text-xs leading-relaxed text-zinc-100 overflow-x-auto">
                  {currentContent.content.split(/\r?\n/).map((lineText, idx) => {
                    const lineNumber = idx + 1;
                    const isHighlighted = highlightedLine === lineNumber;
                    return (
                      <div
                        key={lineNumber}
                        ref={isHighlighted ? highlightedLineRef : null}
                        className={`flex min-w-max px-2 py-0.5 rounded ${isHighlighted
                            ? "bg-amber-500/20 border-l-2 border-amber-400"
                            : "hover:bg-zinc-900/70"
                          }`}
                      >
                        <span className="w-10 pr-3 text-right select-none text-zinc-500 flex-shrink-0">
                          {lineNumber}
                        </span>
                        <span className="whitespace-pre">{lineText.length > 0 ? lineText : " "}</span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="flex items-center justify-center py-20 text-zinc-500 text-xs">
                  Select a file from the list to view its code.
                </div>
              )}
            </div>
          )}

          {/* Tab 2: Outline & Metrics Panel */}
          {activeTab === "outline" && (
            <div className="flex-1 p-5 overflow-auto max-h-[500px] space-y-5">
              {isAnalysisLoading ? (
                <div className="flex flex-col items-center justify-center py-20 text-zinc-400 space-y-3">
                  <svg
                    className="animate-spin h-6 w-6 text-blue-500"
                    xmlns="http://www.w3.org/2000/svg"
                    fill="none"
                    viewBox="0 0 24 24"
                  >
                    <circle
                      className="opacity-25"
                      cx="12"
                      cy="12"
                      r="10"
                      stroke="currentColor"
                      strokeWidth="4"
                    />
                    <path
                      className="opacity-75"
                      fill="currentColor"
                      d="M4 12a8 8 0 018-8v8H4z"
                    />
                  </svg>
                  <p className="text-xs">Analyzing structure and extracting symbols...</p>
                </div>
              ) : analysisError ? (
                <div className="flex flex-col items-center justify-center py-16 text-center space-y-4">
                  <div className="p-3 rounded-full bg-rose-950/60 text-rose-400">
                    <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        strokeWidth={2}
                        d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
                      />
                    </svg>
                  </div>
                  <div className="max-w-sm space-y-1">
                    <p className="text-sm font-semibold text-rose-300">Analysis Failed</p>
                    <p className="text-xs text-zinc-400">{analysisError}</p>
                  </div>
                  <button
                    type="button"
                    onClick={handleRetry}
                    className="px-4 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs font-medium text-white transition-colors"
                  >
                    Retry Analysis
                  </button>
                </div>
              ) : currentAnalysis ? (
                <>
                  {/* Line Metrics Metric Cards */}
                  <div>
                    <h4 className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider mb-2.5">
                      Line Metrics
                    </h4>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
                        <div className="text-[11px] text-zinc-400">Code (SLOC)</div>
                        <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                          {currentAnalysis.metrics.codeLines.toLocaleString()}
                        </div>
                      </div>
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
                        <div className="text-[11px] text-zinc-400">Comments</div>
                        <div className="text-xl font-bold font-mono text-blue-400 mt-1">
                          {currentAnalysis.metrics.commentLines.toLocaleString()}
                        </div>
                      </div>
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
                        <div className="text-[11px] text-zinc-400">Blank Lines</div>
                        <div className="text-xl font-bold font-mono text-zinc-400 mt-1">
                          {currentAnalysis.metrics.blankLines.toLocaleString()}
                        </div>
                      </div>
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/60 p-3">
                        <div className="text-[11px] text-zinc-400">Total Lines</div>
                        <div className="text-xl font-bold font-mono text-zinc-200 mt-1">
                          {currentAnalysis.metrics.totalLines.toLocaleString()}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Structural Information or Unsupported Notice */}
                  {!currentAnalysis.languageSupported ? (
                    <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/40 p-4 text-xs text-zinc-400 flex items-start gap-3">
                      <svg className="w-5 h-5 text-zinc-500 flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                      </svg>
                      <div>
                        <div className="font-semibold text-zinc-200">Structural extraction not available for this file type</div>
                        <div className="mt-1 text-zinc-400 leading-relaxed">
                          Structural extraction is not available for plain text or unrecognized file types. Generic line metrics are displayed above.
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      {/* Detected Imports */}
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/40 p-3.5 flex flex-col">
                        <div className="flex items-center justify-between mb-2">
                          <h4 className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider">
                            Imports ({currentAnalysis.structure.imports.length})
                          </h4>
                        </div>
                        {currentAnalysis.structure.imports.length === 0 ? (
                          <div className="py-6 text-center text-xs text-zinc-500">
                            No static imports detected.
                          </div>
                        ) : (
                          <ul className="space-y-1.5 overflow-y-auto max-h-[260px] pr-1">
                            {currentAnalysis.structure.imports.map((item, idx) => (
                              <li
                                key={`${item.source}-${item.line}-${idx}`}
                                className="flex items-center justify-between gap-2 p-2 rounded-lg bg-zinc-950/60 border border-zinc-900 text-xs font-mono"
                              >
                                <span className="truncate text-zinc-200" title={item.source}>
                                  {item.source}
                                </span>
                                <div className="flex items-center gap-1.5 flex-shrink-0">
                                  <span
                                    className={`text-[10px] px-1.5 py-0.5 rounded font-sans font-medium ${item.isExternal
                                        ? "bg-blue-950 text-blue-300 border border-blue-900"
                                        : "bg-amber-950/60 text-amber-300 border border-amber-900/60"
                                      }`}
                                  >
                                    {item.isExternal ? "External" : "Local"}
                                  </span>
                                  <span className="text-[10px] text-zinc-500">
                                    L{item.line}
                                  </span>
                                </div>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      {/* Detected Functions & Classes */}
                      <div className="rounded-xl border border-zinc-800/80 bg-zinc-900/40 p-3.5 flex flex-col">
                        <div className="flex items-center justify-between mb-2">
                          <h4 className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider">
                            Symbols ({symbolCount})
                          </h4>
                        </div>
                        {symbolCount === 0 ? (
                          <div className="py-6 text-center text-xs text-zinc-500">
                            No functions or classes detected.
                          </div>
                        ) : (
                          <ul className="space-y-1.5 overflow-y-auto max-h-[260px] pr-1">
                            {/* Classes */}
                            {currentAnalysis.structure.classes.map((cls, idx) => (
                              <li
                                key={`class-${cls.name}-${cls.line}-${idx}`}
                                className="flex items-center justify-between gap-2 p-2 rounded-lg bg-zinc-950/60 border border-zinc-900 text-xs font-mono"
                              >
                                <div className="flex items-center gap-1.5 truncate">
                                  <span className="text-purple-400 font-semibold">class</span>
                                  <span className="text-zinc-200 font-bold truncate">
                                    {cls.name}
                                  </span>
                                  {cls.extends && (
                                    <span className="text-zinc-500 text-[11px] truncate">
                                      extends {cls.extends}
                                    </span>
                                  )}
                                </div>
                                <div className="flex items-center gap-1.5 flex-shrink-0">
                                  {cls.isExported && (
                                    <span className="text-[9px] px-1 py-0.5 rounded bg-zinc-800 text-zinc-400 font-sans">
                                      export
                                    </span>
                                  )}
                                  <span className="text-[10px] text-zinc-500">
                                    L{cls.line}
                                  </span>
                                </div>
                              </li>
                            ))}

                            {/* Functions */}
                            {currentAnalysis.structure.functions.map((fn, idx) => (
                              <li
                                key={`fn-${fn.name}-${fn.line}-${idx}`}
                                className="flex items-center justify-between gap-2 p-2 rounded-lg bg-zinc-950/60 border border-zinc-900 text-xs font-mono"
                              >
                                <div className="flex items-center gap-1.5 truncate">
                                  {fn.isAsync && (
                                    <span className="text-amber-400 text-[11px]">async</span>
                                  )}
                                  <span className="text-blue-400 text-[11px]">
                                    {fn.kind === "arrow" ? "arrow" : "fn"}
                                  </span>
                                  <span className="text-zinc-200 truncate">
                                    {fn.name}()
                                  </span>
                                </div>
                                <div className="flex items-center gap-1.5 flex-shrink-0">
                                  {fn.isExported && (
                                    <span className="text-[9px] px-1 py-0.5 rounded bg-zinc-800 text-zinc-400 font-sans">
                                      export
                                    </span>
                                  )}
                                  <span className="text-[10px] text-zinc-500">
                                    L{fn.line}
                                  </span>
                                </div>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="flex items-center justify-center py-20 text-zinc-500 text-xs">
                  Select a file from the list to view its outline & metrics.
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
