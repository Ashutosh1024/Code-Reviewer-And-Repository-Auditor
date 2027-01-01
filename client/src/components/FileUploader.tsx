"use client";

import { useState, useRef, ChangeEvent, FormEvent } from "react";
import CodeViewer, { CodeNavigationTarget, UploadedFileMetadata } from "./CodeViewer";
import RepositoryAuditPanel, { RepositoryAuditReport } from "./RepositoryAuditPanel";
import { API_ENDPOINTS, buildApiUrl, safeParseJson } from "../utils/apiConfig";

const MAX_UPLOAD_FILES = 20;
const MAX_UPLOAD_FILE_BYTES = 5 * 1024 * 1024;
const ACCEPTED_EXTENSION_SET = new Set([
  ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
  ".py", ".pyw", ".java", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp",
  ".go", ".cs", ".rs", ".php", ".kt", ".kts", ".swift",
  ".json", ".yaml", ".yml", ".toml", ".xml", ".svg", ".md", ".markdown", ".mdown", ".mkdn",
  ".txt", ".mod", ".gradle", ".csproj",
]);

function getSelectedFilePath(file: File): string {
  const fileWithPath = file as File & { webkitRelativePath?: string };
  return fileWithPath.webkitRelativePath && fileWithPath.webkitRelativePath.trim().length > 0
    ? fileWithPath.webkitRelativePath
    : file.name;
}

function getFileExtension(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx >= 0 ? name.slice(idx).toLowerCase() : "";
}

function validateSelectedFiles(files: File[]): string | null {
  if (files.length > MAX_UPLOAD_FILES) {
    return `Too many files selected (${files.length}). Maximum allowed is ${MAX_UPLOAD_FILES} files per upload.`;
  }
  for (const file of files) {
    if (file.size > MAX_UPLOAD_FILE_BYTES) {
      return `File '${getSelectedFilePath(file)}' exceeds the 5 MB per-file size limit.`;
    }
    const ext = getFileExtension(file.name);
    if (!ACCEPTED_EXTENSION_SET.has(ext)) {
      return `Unsupported file type '${ext || "unknown"}' for '${getSelectedFilePath(file)}'.`;
    }
  }
  return null;
}

interface UploadSuccessResponse {
  success: true;
  message: string;
  count: number;
  repositoryId?: string;
  batchId?: string;
  files: UploadedFileMetadata[];
}

interface UploadErrorResponse {
  success: false;
  error: string;
}

interface AuditApiSuccessResponse {
  success: true;
  audit: RepositoryAuditReport;
}

interface AuditApiErrorResponse {
  success: false;
  code?: string;
  error: string;
}

interface FileUploaderProps {
  backendConnected?: boolean;
}

export default function FileUploader({ backendConnected = true }: FileUploaderProps) {
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [successData, setSuccessData] = useState<UploadSuccessResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [isAuditing, setIsAuditing] = useState<boolean>(false);
  const [auditResult, setAuditResult] = useState<RepositoryAuditReport | null>(null);
  const [auditErrorMessage, setAuditErrorMessage] = useState<string | null>(null);
  const [viewerTarget, setViewerTarget] = useState<CodeNavigationTarget | null>(null);
  const auditInFlightRef = useRef<boolean>(false);
  const uploadGenerationRef = useRef<number>(0);
  const codeViewerRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      const filesArray = Array.from(e.target.files);
      uploadGenerationRef.current += 1;
      auditInFlightRef.current = false;
      const validationError = validateSelectedFiles(filesArray);
      setSelectedFiles(filesArray);
      setErrorMessage(validationError);
      setSuccessData(null);
      setIsAuditing(false);
      setAuditResult(null);
      setAuditErrorMessage(null);
      setViewerTarget(null);
    }
  };

  const handleUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (selectedFiles.length === 0 || isUploading) return;

    const validationError = validateSelectedFiles(selectedFiles);
    if (validationError) {
      setErrorMessage(validationError);
      return;
    }

    uploadGenerationRef.current += 1;
    auditInFlightRef.current = false;
    setIsUploading(true);
    setErrorMessage(null);
    setSuccessData(null);
    setIsAuditing(false);
    setAuditResult(null);
    setAuditErrorMessage(null);
    setViewerTarget(null);

    const formData = new FormData();
    selectedFiles.forEach((file) => {
      const relativePath = getSelectedFilePath(file);
      formData.append("files", file);
      formData.append("relativePaths", relativePath);
    });

    try {
      const response = await fetch(buildApiUrl(API_ENDPOINTS.upload), {
        method: "POST",
        body: formData,
      });

      const data = await safeParseJson<UploadSuccessResponse | UploadErrorResponse>(response);

      if (response.ok && data && data.success) {
        setSuccessData(data as UploadSuccessResponse);
        setSelectedFiles([]);
      } else {
        setErrorMessage(
          (data && !data.success && data.error) ||
          `Failed to upload files (status ${response.status}).`
        );
      }
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : "Unable to reach upload server. Ensure backend is running."
      );
    } finally {
      setIsUploading(false);
    }
  };

  const handleAuditRepository = async () => {
    if (
      !successData ||
      successData.files.length === 0 ||
      isAuditing ||
      auditInFlightRef.current
    ) {
      return;
    }

    const batchId = successData.batchId ?? successData.files[0]?.batchId ?? null;
    const repositoryId =
      successData.repositoryId ?? successData.files[0]?.repositoryId ?? null;
    const fileIds = successData.files.map((file) => file.savedAs);
    const requestGeneration = uploadGenerationRef.current;

    auditInFlightRef.current = true;
    setIsAuditing(true);
    setAuditErrorMessage(null);

    try {
      const response = await fetch(buildApiUrl(API_ENDPOINTS.audit), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          batchId,
          repositoryId,
          fileIds,
        }),
      });

      const data = await safeParseJson<AuditApiSuccessResponse | AuditApiErrorResponse>(response);

      if (requestGeneration !== uploadGenerationRef.current) {
        return;
      }

      if (response.ok && data && data.success) {
        setAuditResult(data.audit);
      } else {
        setAuditErrorMessage(
          (data && !data.success && data.error) ||
          `Failed to audit repository (status ${response.status}).`
        );
      }
    } catch (err: unknown) {
      if (requestGeneration !== uploadGenerationRef.current) {
        return;
      }
      setAuditErrorMessage(
        err instanceof Error
          ? err.message
          : "Unable to reach audit server. Ensure backend is running."
      );
    } finally {
      if (requestGeneration === uploadGenerationRef.current) {
        auditInFlightRef.current = false;
        setIsAuditing(false);
      }
    }
  };

  const formatSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <section id="upload-section" className="py-12 px-6 lg:px-8 max-w-4xl mx-auto w-full">
      <div className="rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm dark:border-zinc-800 dark:bg-zinc-900/70">
        <div className="text-center mb-6">
          <h2 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
            Upload Repository Files
          </h2>
          <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
            Select source-code files to begin automated auditing and code review.
          </p>
        </div>

        {!backendConnected && (
          <div
            role="status"
            className="mb-6 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200"
          >
            Backend server appears unreachable. Start the backend API before uploading or auditing files.
          </div>
        )}

        <form onSubmit={handleUpload} className="space-y-6">
          {/* File Input Box */}
          <div className="border-2 border-dashed border-zinc-300 dark:border-zinc-700 rounded-xl p-8 text-center hover:border-blue-500 dark:hover:border-blue-400 transition-colors">
            <input
              ref={fileInputRef}
              id="file-input"
              type="file"
              multiple
              disabled={isUploading}
              onChange={handleFileChange}
              accept=".js,.jsx,.mjs,.cjs,.ts,.tsx,.py,.pyw,.java,.c,.h,.cpp,.cc,.cxx,.hpp,.go,.cs,.rs,.php,.kt,.kts,.swift,.json,.yaml,.yml,.toml,.xml,.svg,.md,.markdown,.mdown,.mkdn,.txt,.mod,.gradle,.csproj"
              className="hidden"
            />
            <label
              htmlFor="file-input"
              className="cursor-pointer flex flex-col items-center justify-center space-y-2"
            >
              <div className="flex h-12 w-12 items-center justify-center rounded-full bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                <svg
                  className="w-6 h-6"
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                  xmlns="http://www.w3.org/2000/svg"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth={2}
                    d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12"
                  />
                </svg>
              </div>
              <span className="text-sm font-semibold text-blue-600 dark:text-blue-400 hover:underline">
                Click to browse files
              </span>
              <span className="text-xs text-zinc-500">
                Supports JS, TS, Python, Java, C, C++, Go, C#, Rust, PHP, Kotlin, Swift, config/docs (.json, .yaml, .toml, .xml, .svg, .md), manifests (.mod, .gradle, .csproj), and .txt (max 5 MB per file, up to 20 files)
              </span>
            </label>
          </div>

          {/* Selected Files Preview */}
          {selectedFiles.length > 0 && (
            <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-950/50">
              <div className="flex items-center justify-between text-xs font-semibold text-zinc-700 dark:text-zinc-300 mb-2">
                <span>Selected Files ({selectedFiles.length})</span>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedFiles([]);
                    if (fileInputRef.current) {
                      fileInputRef.current.value = "";
                    }
                  }}
                  disabled={isUploading}
                  className="text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-50"
                >
                  Clear all
                </button>
              </div>
              <ul className="max-h-40 overflow-y-auto divide-y divide-zinc-200 dark:divide-zinc-800 text-xs">
                {selectedFiles.map((file, idx) => {
                  const displayPath = getSelectedFilePath(file);
                  return (
                    <li key={idx} className="py-1.5 flex justify-between items-center text-zinc-600 dark:text-zinc-400">
                      <span className="truncate max-w-xs font-mono" title={displayPath}>{displayPath}</span>
                      <span className="text-zinc-400 ml-2 font-mono">{formatSize(file.size)}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {/* Action Button */}
          <div className="flex justify-center">
            <button
              type="submit"
              disabled={isUploading || selectedFiles.length === 0}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-sm font-semibold text-white shadow-md shadow-blue-500/20 transition hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isUploading ? (
                <>
                  <svg
                    className="animate-spin -ml-1 mr-2 h-4 w-4 text-white"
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
                    ></circle>
                    <path
                      className="opacity-75"
                      fill="currentColor"
                      d="M4 12a8 8 0 018-8v8H4z"
                    ></path>
                  </svg>
                  Uploading {selectedFiles.length} file(s)...
                </>
              ) : (
                `Upload & Audit Files (${selectedFiles.length})`
              )}
            </button>
          </div>
        </form>

        {/* Error Feedback */}
        {errorMessage && (
          <div className="mt-6 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300">
            <div className="flex items-center gap-2 font-semibold">
              <svg className="w-5 h-5 flex-shrink-0" fill="currentColor" viewBox="0 0 20 20">
                <path
                  fillRule="evenodd"
                  d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z"
                  clipRule="evenodd"
                />
              </svg>
              Upload Error
            </div>
            <p className="mt-1 text-xs">{errorMessage}</p>
          </div>
        )}

        {/* Audit Trigger, Errors, Repository Audit Panel & Source Code Viewer */}
        {successData && successData.files.length > 0 && (
          <>
            <div className="mt-6 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-200 bg-zinc-50 px-5 py-4 dark:border-zinc-800 dark:bg-zinc-950/50">
              <div className="text-xs text-zinc-600 dark:text-zinc-400">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                  {successData.count} file(s) uploaded
                </span>
                {successData.batchId && (
                  <span className="ml-2 font-mono text-zinc-500 dark:text-zinc-400">
                    Batch: {successData.batchId}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={handleAuditRepository}
                disabled={isAuditing}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-500 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {isAuditing ? (
                  <>
                    <svg
                      className="animate-spin -ml-1 mr-1 h-4 w-4 text-white"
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
                      ></circle>
                      <path
                        className="opacity-75"
                        fill="currentColor"
                        d="M4 12a8 8 0 018-8v8H4z"
                      ></path>
                    </svg>
                    Auditing Repository...
                  </>
                ) : auditResult ? (
                  "Audit Repository (Run Again)"
                ) : (
                  "Audit Repository"
                )}
              </button>
            </div>

            {auditErrorMessage && (
              <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300">
                <div className="font-semibold">Audit Error</div>
                <p className="mt-1 text-xs">{auditErrorMessage}</p>
              </div>
            )}

            {auditResult && (
              <RepositoryAuditPanel
                key={auditResult.auditId}
                audit={auditResult}
                uploadedFileIds={successData.files.map((file) => file.savedAs)}
                onNavigateToLocation={(fileId, line) => {
                  if (!successData.files.some((f) => f.savedAs === fileId)) return;
                  setViewerTarget((prev) => ({
                    fileId,
                    line: line ?? null,
                    requestKey: (prev?.requestKey ?? 0) + 1,
                  }));
                  codeViewerRef.current?.scrollIntoView({
                    behavior: "smooth",
                    block: "start",
                  });
                }}
              />
            )}

            <div ref={codeViewerRef}>
              <CodeViewer files={successData.files} navigationTarget={viewerTarget} />
            </div>
          </>
        )}
      </div>
    </section>
  );
}
