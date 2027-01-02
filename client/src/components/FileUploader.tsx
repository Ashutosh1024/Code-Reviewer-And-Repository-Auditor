"use client";

import { useState, useRef, ChangeEvent, FormEvent, useMemo } from "react";
import CodeViewer, { CodeNavigationTarget, UploadedFileMetadata } from "./CodeViewer";
import RepositoryAuditPanel, { RepositoryAuditReport } from "./RepositoryAuditPanel";
import { API_ENDPOINTS, buildApiUrl, safeParseJson } from "../utils/apiConfig";

type IngestionMode = "files" | "zip" | "github";

const MAX_UPLOAD_FILES = 50;
const MAX_UPLOAD_FILE_BYTES = 5 * 1024 * 1024;
const MAX_REPO_TOTAL_BYTES = 50 * 1024 * 1024;
const MAX_ZIP_BYTES = 25 * 1024 * 1024;

const IGNORED_DIRECTORY_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  ".next",
  "build",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
]);

const ACCEPTED_EXTENSION_SET = new Set([
  ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
  ".py", ".pyw", ".java", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp",
  ".go", ".cs", ".rs", ".php", ".kt", ".kts", ".swift",
  ".json", ".yaml", ".yml", ".toml", ".xml", ".svg", ".md", ".markdown", ".mdown", ".mkdn",
  ".txt", ".mod", ".gradle", ".csproj",
]);

interface SkippedFileRecord {
  relativePath: string;
  reason: string;
  directory?: string;
  extension?: string;
}

interface UploadSuccessResponse {
  success: true;
  message: string;
  count: number;
  repositoryId?: string;
  batchId?: string;
  strippedRoot?: string;
  skippedCount?: number;
  skipped?: SkippedFileRecord[];
  github?: {
    owner: string;
    repo: string;
    ref: string;
    repositoryUrl: string;
  };
  files: UploadedFileMetadata[];
}

interface UploadErrorResponse {
  success: false;
  code?: string;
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

interface RepoTreeNode {
  name: string;
  path: string;
  isDir: boolean;
  size?: number;
  children: RepoTreeNode[];
}

function getSelectedFilePath(file: File): string {
  const fileWithPath = file as File & { webkitRelativePath?: string };
  return fileWithPath.webkitRelativePath && fileWithPath.webkitRelativePath.trim().length > 0
    ? fileWithPath.webkitRelativePath.replace(/\\/g, "/")
    : file.name;
}

function getFileExtension(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx >= 0 ? name.slice(idx).toLowerCase() : "";
}

function getIgnoredDirectoryMatch(relativePath: string): string | null {
  const segments = relativePath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (segments.length <= 1) return null;
  for (let i = 0; i < segments.length - 1; i++) {
    if (IGNORED_DIRECTORY_NAMES.has(segments[i])) {
      return segments[i];
    }
  }
  return null;
}

function stripCommonRootForPreview(paths: string[]): string[] {
  if (paths.length === 0) return paths;
  let root: string | null = null;
  const stripped: string[] = [];
  for (const p of paths) {
    const idx = p.indexOf("/");
    if (idx <= 0) return paths;
    const first = p.slice(0, idx);
    const rest = p.slice(idx + 1);
    if (!rest) return paths;
    if (root === null) root = first;
    else if (root !== first) return paths;
    stripped.push(rest);
  }
  if (new Set(stripped).size !== new Set(paths).size) {
    return paths;
  }
  return stripped;
}

function validateSelectedFiles(files: File[]): string | null {
  if (files.length === 0) {
    return null;
  }
  if (files.length > MAX_UPLOAD_FILES) {
    return `Too many files selected (${files.length}). Maximum allowed is ${MAX_UPLOAD_FILES} files per upload.`;
  }
  let totalBytes = 0;
  for (const file of files) {
    if (file.size > MAX_UPLOAD_FILE_BYTES) {
      return `File '${getSelectedFilePath(file)}' exceeds the 5 MB per-file size limit.`;
    }
    const ext = getFileExtension(file.name);
    if (!ACCEPTED_EXTENSION_SET.has(ext)) {
      return `Unsupported file type '${ext || "unknown"}' for '${getSelectedFilePath(file)}'.`;
    }
    totalBytes += file.size;
  }
  if (totalBytes > MAX_REPO_TOTAL_BYTES) {
    return `Total repository size exceeds the 50 MB aggregate upload limit.`;
  }
  return null;
}

function validateGithubRepoInput(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return "Enter a public GitHub repository URL (e.g. https://github.com/owner/repository).";
  }
  if (/\s/.test(trimmed)) {
    return "Repository URL must not contain whitespace.";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "Enter a valid URL starting with https://github.com/.";
  }
  if (parsed.protocol !== "https:") {
    return "Only HTTPS URLs are permitted (https://github.com/owner/repository).";
  }
  if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash) {
    return "GitHub URL must not include credentials, ports, query strings, or fragments.";
  }
  if (parsed.hostname.toLowerCase() !== "github.com") {
    return "Only public github.com repository URLs are supported.";
  }
  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length < 2) {
    return "URL must include both owner and repository name (https://github.com/owner/repository).";
  }
  const cleanRepo = segments[1].endsWith(".git") ? segments[1].slice(0, -4) : segments[1];
  if (!cleanRepo || segments.length > 2 && segments[2] !== "tree") {
    return "Use https://github.com/owner/repository or https://github.com/owner/repository/tree/<branch>.";
  }
  return null;
}

function buildRepoTree(items: Array<{ path: string; size: number }>): RepoTreeNode[] {
  const rootChildren: RepoTreeNode[] = [];

  for (const item of items) {
    const parts = item.path.split("/").filter(Boolean);
    let level = rootChildren;
    let currentPath = "";

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      currentPath = currentPath ? `${currentPath}/${part}` : part;
      const isLast = i === parts.length - 1;

      let existing = level.find((n) => n.name === part && n.isDir === !isLast);
      if (!existing) {
        existing = {
          name: part,
          path: currentPath,
          isDir: !isLast,
          ...(isLast ? { size: item.size } : {}),
          children: [],
        };
        level.push(existing);
      }
      level = existing.children;
    }
  }

  const sortNodes = (nodes: RepoTreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const node of nodes) {
      if (node.isDir) sortNodes(node.children);
    }
  };
  sortNodes(rootChildren);
  return rootChildren;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function TreeBranchView({
  nodes,
  collapsedDirs,
  onToggleDir,
  depth = 0,
}: {
  nodes: RepoTreeNode[];
  collapsedDirs: Set<string>;
  onToggleDir: (dirPath: string) => void;
  depth?: number;
}) {
  return (
    <ul className="space-y-0.5 text-xs">
      {nodes.map((node) => {
        if (node.isDir) {
          const isExpanded = !collapsedDirs.has(node.path);
          return (
            <li key={`dir-${node.path}`}>
              <button
                type="button"
                aria-expanded={isExpanded}
                onClick={() => onToggleDir(node.path)}
                style={{ paddingLeft: `${depth * 14 + 4}px` }}
                className="flex w-full items-center gap-1.5 rounded px-1 py-1 text-left font-mono text-zinc-700 hover:bg-zinc-200/70 dark:text-zinc-300 dark:hover:bg-zinc-800/70"
              >
                <span className="text-[10px] text-zinc-400">{isExpanded ? "▾" : "▸"}</span>
                <span className="font-semibold text-blue-600 dark:text-blue-400">{node.name}/</span>
              </button>
              {isExpanded && node.children.length > 0 && (
                <TreeBranchView
                  nodes={node.children}
                  collapsedDirs={collapsedDirs}
                  onToggleDir={onToggleDir}
                  depth={depth + 1}
                />
              )}
            </li>
          );
        }

        return (
          <li
            key={`file-${node.path}`}
            style={{ paddingLeft: `${depth * 14 + 20}px` }}
            className="flex items-center justify-between gap-2 rounded py-1 pr-2 text-zinc-600 dark:text-zinc-400"
          >
            <span className="truncate font-mono" title={node.path}>
              {node.name}
            </span>
            <span className="shrink-0 font-mono text-[11px] text-zinc-400">
              {formatSize(node.size ?? 0)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export default function FileUploader({ backendConnected = true }: FileUploaderProps) {
  const [mode, setMode] = useState<IngestionMode>("files");

  // Files / Folder state
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [isFolderSelection, setIsFolderSelection] = useState<boolean>(false);
  const [clientSkipped, setClientSkipped] = useState<SkippedFileRecord[]>([]);
  const [collapsedDirs, setCollapsedDirs] = useState<Set<string>>(new Set());

  // ZIP state
  const [selectedZipFile, setSelectedZipFile] = useState<File | null>(null);
  const [zipProgress, setZipProgress] = useState<number>(0);
  const [zipStage, setZipStage] = useState<"idle" | "uploading" | "processing">("idle");

  // GitHub state
  const [githubUrl, setGithubUrl] = useState<string>("");
  const [githubRef, setGithubRef] = useState<string>("");

  // Shared upload + audit state
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [successData, setSuccessData] = useState<UploadSuccessResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [showSkippedDetails, setShowSkippedDetails] = useState<boolean>(false);

  const [isAuditing, setIsAuditing] = useState<boolean>(false);
  const [auditResult, setAuditResult] = useState<RepositoryAuditReport | null>(null);
  const [auditErrorMessage, setAuditErrorMessage] = useState<string | null>(null);
  const [viewerTarget, setViewerTarget] = useState<CodeNavigationTarget | null>(null);

  const auditInFlightRef = useRef<boolean>(false);
  const uploadGenerationRef = useRef<number>(0);
  const codeViewerRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const zipInputRef = useRef<HTMLInputElement | null>(null);

  const resetDownstreamAuditState = () => {
    uploadGenerationRef.current += 1;
    auditInFlightRef.current = false;
    setSuccessData(null);
    setIsAuditing(false);
    setAuditResult(null);
    setAuditErrorMessage(null);
    setViewerTarget(null);
    setShowSkippedDetails(false);
  };

  const resetFileAndFolderInputs = () => {
    setSelectedFiles([]);
    setIsFolderSelection(false);
    setClientSkipped([]);
    setCollapsedDirs(new Set());
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (folderInputRef.current) folderInputRef.current.value = "";
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    if (!e.target.files) return;
    const filesArray = Array.from(e.target.files);
    if (folderInputRef.current) folderInputRef.current.value = "";
    resetDownstreamAuditState();
    setIsFolderSelection(false);
    setClientSkipped([]);
    setCollapsedDirs(new Set());
    const validationError = validateSelectedFiles(filesArray);
    setSelectedFiles(filesArray);
    setErrorMessage(validationError);
  };

  const handleFolderChange = (e: ChangeEvent<HTMLInputElement>) => {
    if (!e.target.files) return;
    const rawFiles = Array.from(e.target.files);
    if (fileInputRef.current) fileInputRef.current.value = "";
    resetDownstreamAuditState();
    setIsFolderSelection(true);
    setCollapsedDirs(new Set());

    const accepted: File[] = [];
    const skipped: SkippedFileRecord[] = [];

    for (const file of rawFiles) {
      const rel = getSelectedFilePath(file);
      const ignoredDir = getIgnoredDirectoryMatch(rel);
      if (ignoredDir) {
        skipped.push({ relativePath: rel, reason: "ignored_directory", directory: ignoredDir });
        continue;
      }
      const ext = getFileExtension(file.name);
      if (!ACCEPTED_EXTENSION_SET.has(ext)) {
        skipped.push({ relativePath: rel, reason: "unsupported_extension", extension: ext || "" });
        continue;
      }
      accepted.push(file);
    }

    setClientSkipped(skipped);
    setSelectedFiles(accepted);

    if (accepted.length === 0) {
      setErrorMessage(
        "No analyzable repository files remained in the selected folder after filtering ignored and unsupported files."
      );
      return;
    }

    const validationError = validateSelectedFiles(accepted);
    setErrorMessage(validationError);
  };

  const previewItems = useMemo(() => {
    const rawPaths = selectedFiles.map((f) => getSelectedFilePath(f));
    const displayPaths = isFolderSelection ? stripCommonRootForPreview(rawPaths) : rawPaths;
    return selectedFiles.map((file, idx) => ({
      path: displayPaths[idx],
      size: file.size,
    }));
  }, [selectedFiles, isFolderSelection]);

  const repoTree = useMemo(() => buildRepoTree(previewItems), [previewItems]);

  const toggleTreeDir = (dirPath: string) => {
    setCollapsedDirs((prev) => {
      const next = new Set(prev);
      if (next.has(dirPath)) next.delete(dirPath);
      else next.add(dirPath);
      return next;
    });
  };

  const handleUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (selectedFiles.length === 0 || isUploading) return;

    const validationError = validateSelectedFiles(selectedFiles);
    if (validationError) {
      setErrorMessage(validationError);
      return;
    }

    resetDownstreamAuditState();
    setIsUploading(true);
    setErrorMessage(null);

    const formData = new FormData();
    selectedFiles.forEach((file) => {
      const relativePath = getSelectedFilePath(file);
      formData.append("files", file);
      formData.append("relativePaths", relativePath);
    });
    if (isFolderSelection) {
      formData.append("stripCommonRoot", "true");
    }

    try {
      const response = await fetch(buildApiUrl(API_ENDPOINTS.upload), {
        method: "POST",
        body: formData,
      });

      const data = await safeParseJson<UploadSuccessResponse | UploadErrorResponse>(response);

      if (response.ok && data && data.success) {
        const mergedSkipped = [...clientSkipped, ...(data.skipped || [])];
        setSuccessData({
          ...data,
          skipped: mergedSkipped,
          skippedCount: mergedSkipped.length,
        });
        resetFileAndFolderInputs();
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

  const handleZipFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    resetDownstreamAuditState();
    setZipProgress(0);
    setZipStage("idle");
    if (!file) {
      setSelectedZipFile(null);
      setErrorMessage(null);
      return;
    }
    const ext = getFileExtension(file.name);
    if (ext !== ".zip") {
      setSelectedZipFile(file);
      setErrorMessage(`Unsupported file '${file.name}'. Select a .zip archive.`);
      return;
    }
    if (file.size === 0) {
      setSelectedZipFile(file);
      setErrorMessage(`Archive '${file.name}' is empty.`);
      return;
    }
    if (file.size > MAX_ZIP_BYTES) {
      setSelectedZipFile(file);
      setErrorMessage(`Archive '${file.name}' exceeds the 25 MB compressed ZIP limit.`);
      return;
    }
    setSelectedZipFile(file);
    setErrorMessage(null);
  };

  const handleZipUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedZipFile || isUploading) return;
    if (getFileExtension(selectedZipFile.name) !== ".zip" || selectedZipFile.size === 0 || selectedZipFile.size > MAX_ZIP_BYTES) {
      setErrorMessage("Please select a valid .zip archive up to 25 MB.");
      return;
    }

    resetDownstreamAuditState();
    setIsUploading(true);
    setErrorMessage(null);
    setZipProgress(0);
    setZipStage("uploading");

    const formData = new FormData();
    formData.append("archive", selectedZipFile);

    try {
      const result = await new Promise<{ status: number; data: UploadSuccessResponse | UploadErrorResponse | null }>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", buildApiUrl(API_ENDPOINTS.uploadZip));

        xhr.upload.onprogress = (evt) => {
          if (evt.lengthComputable && evt.total > 0) {
            const pct = Math.min(100, Math.round((evt.loaded / evt.total) * 100));
            setZipProgress(pct);
            if (pct >= 100) {
              setZipStage("processing");
            }
          }
        };

        xhr.upload.onload = () => {
          setZipProgress(100);
          setZipStage("processing");
        };

        xhr.onload = () => {
          let parsed: UploadSuccessResponse | UploadErrorResponse | null = null;
          try {
            parsed = JSON.parse(xhr.responseText) as UploadSuccessResponse | UploadErrorResponse;
          } catch {
            parsed = null;
          }
          resolve({ status: xhr.status, data: parsed });
        };

        xhr.onerror = () => {
          reject(new Error("Unable to reach ZIP upload server. Ensure backend is running."));
        };

        xhr.send(formData);
      });

      if (result.status >= 200 && result.status < 300 && result.data && result.data.success) {
        setSuccessData(result.data);
        setSelectedZipFile(null);
        if (zipInputRef.current) zipInputRef.current.value = "";
      } else {
        setErrorMessage(
          (result.data && !result.data.success && result.data.error) ||
          `Failed to ingest ZIP archive (status ${result.status}).`
        );
      }
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to upload ZIP archive."
      );
    } finally {
      setIsUploading(false);
      setZipStage("idle");
    }
  };

  const handleGithubImport = async (e: FormEvent) => {
    e.preventDefault();
    if (isUploading) return;

    const urlErr = validateGithubRepoInput(githubUrl);
    if (urlErr) {
      setErrorMessage(urlErr);
      return;
    }

    resetDownstreamAuditState();
    setIsUploading(true);
    setErrorMessage(null);

    try {
      const response = await fetch(buildApiUrl(API_ENDPOINTS.uploadGithub), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          repositoryUrl: githubUrl.trim(),
          ...(githubRef.trim() ? { ref: githubRef.trim() } : {}),
        }),
      });

      const data = await safeParseJson<UploadSuccessResponse | UploadErrorResponse>(response);

      if (response.ok && data && data.success) {
        setSuccessData(data);
      } else {
        setErrorMessage(
          (data && !data.success && data.error) ||
          `Failed to import GitHub repository (status ${response.status}).`
        );
      }
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : "Unable to reach GitHub import endpoint. Ensure backend is running."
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

  const switchMode = (nextMode: IngestionMode) => {
    if (isUploading || isAuditing) return;
    setMode(nextMode);
    setErrorMessage(null);
  };

  const totalSelectedBytes = selectedFiles.reduce((sum, f) => sum + f.size, 0);

  return (
    <section id="upload-section" className="py-12 px-4 sm:px-6 lg:px-8 max-w-4xl mx-auto w-full">
      <div className="rounded-2xl border border-zinc-200 bg-white p-6 sm:p-8 shadow-sm dark:border-zinc-800 dark:bg-zinc-900/70">
        <div className="text-center mb-6">
          <h2 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-100">
            Upload Repository Files
          </h2>
          <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
            Import a repository via local files/folder, ZIP archive, or public GitHub URL.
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

        {/* Ingestion Mode Tabs */}
        <div
          role="tablist"
          aria-label="Repository ingestion method"
          className="mb-6 grid grid-cols-3 gap-2 rounded-xl border border-zinc-200 bg-zinc-100/80 p-1 dark:border-zinc-800 dark:bg-zinc-950/60"
        >
          {[
            { id: "files" as const, label: "Files / Folder" },
            { id: "zip" as const, label: "ZIP Archive" },
            { id: "github" as const, label: "GitHub URL" },
          ].map((tab) => {
            const active = mode === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                disabled={isUploading || isAuditing}
                onClick={() => switchMode(tab.id)}
                className={`rounded-lg px-3 py-2 text-xs sm:text-sm font-semibold transition-all disabled:opacity-50 ${
                  active
                    ? "bg-white text-blue-600 shadow-sm dark:bg-zinc-900 dark:text-blue-400"
                    : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Mode 1: Files / Folder */}
        {mode === "files" && (
          <form onSubmit={handleUpload} className="space-y-6">
            <div className="border-2 border-dashed border-zinc-300 dark:border-zinc-700 rounded-xl p-6 sm:p-8 text-center hover:border-blue-500 dark:hover:border-blue-400 transition-colors">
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
              <input
                ref={folderInputRef}
                id="folder-input"
                type="file"
                multiple
                disabled={isUploading}
                onChange={handleFolderChange}
                {...({ webkitdirectory: "", directory: "" } as Record<string, string>)}
                className="hidden"
              />

              <div className="flex flex-col items-center justify-center space-y-3">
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

                <div className="flex flex-wrap items-center justify-center gap-3">
                  <label
                    htmlFor="file-input"
                    className="cursor-pointer rounded-lg border border-blue-200 bg-blue-50 px-3.5 py-1.5 text-sm font-semibold text-blue-600 transition hover:bg-blue-100 dark:border-blue-800/70 dark:bg-blue-950/50 dark:text-blue-400 dark:hover:bg-blue-900/50"
                  >
                    Click to browse files
                  </label>
                  <label
                    htmlFor="folder-input"
                    className="cursor-pointer rounded-lg border border-zinc-300 bg-white px-3.5 py-1.5 text-sm font-semibold text-zinc-700 transition hover:bg-zinc-100 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700"
                  >
                    Select folder
                  </label>
                </div>

                <span className="text-xs text-zinc-500">
                  Supports JS, TS, Python, Java, C, C++, Go, C#, Rust, PHP, Kotlin, Swift, config/docs (.json, .yaml, .toml, .xml, .svg, .md), manifests (.mod, .gradle, .csproj), and .txt (max 5 MB/file, 50 MB total, up to 50 files). Folder selection automatically skips build/dependency folders (.git, node_modules, dist, .next, build, vendor, target, __pycache__, .venv).
                </span>
              </div>
            </div>

            {(selectedFiles.length > 0 || clientSkipped.length > 0) && (
              <div className="rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-950/50 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      Accepted Files ({selectedFiles.length}) · {formatSize(totalSelectedBytes)}
                    </span>
                    {clientSkipped.length > 0 && (
                      <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                        Skipped ({clientSkipped.length})
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={resetFileAndFolderInputs}
                    disabled={isUploading}
                    className="text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-50"
                  >
                    Clear all
                  </button>
                </div>

                {selectedFiles.length > 0 && (
                  <div className="max-h-52 overflow-y-auto rounded-lg border border-zinc-200/80 bg-white/70 p-2 dark:border-zinc-800 dark:bg-zinc-900/50">
                    <TreeBranchView
                      nodes={repoTree}
                      collapsedDirs={collapsedDirs}
                      onToggleDir={toggleTreeDir}
                    />
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-center">
              <button
                type="submit"
                disabled={isUploading || selectedFiles.length === 0 || Boolean(errorMessage)}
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
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
                    </svg>
                    Uploading {selectedFiles.length} file(s)...
                  </>
                ) : (
                  `Upload & Audit Files (${selectedFiles.length})`
                )}
              </button>
            </div>
          </form>
        )}

        {/* Mode 2: ZIP Archive */}
        {mode === "zip" && (
          <form onSubmit={handleZipUpload} className="space-y-6">
            <div className="border-2 border-dashed border-zinc-300 dark:border-zinc-700 rounded-xl p-6 sm:p-8 text-center hover:border-blue-500 dark:hover:border-blue-400 transition-colors">
              <input
                ref={zipInputRef}
                id="zip-input"
                type="file"
                accept=".zip,application/zip"
                disabled={isUploading}
                onChange={handleZipFileChange}
                className="hidden"
              />
              <label
                htmlFor="zip-input"
                className="cursor-pointer flex flex-col items-center justify-center space-y-2"
              >
                <div className="flex h-12 w-12 items-center justify-center rounded-full bg-blue-50 text-blue-600 dark:bg-blue-950/60 dark:text-blue-400">
                  <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      strokeWidth={2}
                      d="M5 8h14M5 8a2 2 0 110-4h14a2 2 0 110 4M5 8v10a2 2 0 002 2h10a2 2 0 002-2V8m-9 4h4"
                    />
                  </svg>
                </div>
                <span className="text-sm font-semibold text-blue-600 dark:text-blue-400 hover:underline">
                  Select .zip repository archive
                </span>
                <span className="text-xs text-zinc-500">
                  Max 25 MB compressed ZIP · scans up to 500 entries · keeps up to 50 source/config/manifest files (5 MB/file, 50 MB total uncompressed)
                </span>
              </label>
            </div>

            {selectedZipFile && (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-zinc-200 bg-zinc-50 px-4 py-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/50">
                <div className="min-w-0">
                  <span className="font-mono font-semibold text-zinc-800 dark:text-zinc-200 break-all">
                    {selectedZipFile.name}
                  </span>
                  <span className="ml-2 font-mono text-zinc-500">
                    ({formatSize(selectedZipFile.size)})
                  </span>
                </div>
                <button
                  type="button"
                  disabled={isUploading}
                  onClick={() => {
                    setSelectedZipFile(null);
                    setErrorMessage(null);
                    setZipProgress(0);
                    if (zipInputRef.current) zipInputRef.current.value = "";
                  }}
                  className="shrink-0 font-semibold text-rose-600 dark:text-rose-400 hover:underline disabled:opacity-50"
                >
                  Clear
                </button>
              </div>
            )}

            {isUploading && (
              <div className="space-y-2 rounded-xl border border-zinc-200 bg-zinc-50 p-4 text-xs dark:border-zinc-800 dark:bg-zinc-950/50">
                <div className="flex items-center justify-between font-medium text-zinc-700 dark:text-zinc-300">
                  <span>
                    {zipStage === "processing"
                      ? "Extracting & validating archive entries..."
                      : `Uploading archive (${zipProgress}%)`}
                  </span>
                  <span className="font-mono">{zipProgress}%</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
                  <div
                    className="h-full bg-blue-600 transition-all duration-150"
                    style={{ width: `${zipProgress}%` }}
                  />
                </div>
              </div>
            )}

            <div className="flex justify-center">
              <button
                type="submit"
                disabled={isUploading || !selectedZipFile || Boolean(errorMessage)}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-sm font-semibold text-white shadow-md shadow-blue-500/20 transition hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {isUploading ? "Processing ZIP Archive..." : "Upload & Extract ZIP"}
              </button>
            </div>
          </form>
        )}

        {/* Mode 3: GitHub URL */}
        {mode === "github" && (
          <form onSubmit={handleGithubImport} className="space-y-4">
            <div>
              <label
                htmlFor="github-url-input"
                className="block text-xs font-semibold uppercase tracking-wider text-zinc-600 dark:text-zinc-400 mb-1.5"
              >
                Public GitHub Repository URL
              </label>
              <input
                id="github-url-input"
                type="url"
                value={githubUrl}
                disabled={isUploading}
                onChange={(e) => {
                  setGithubUrl(e.target.value);
                  if (errorMessage) setErrorMessage(null);
                }}
                placeholder="https://github.com/owner/repository"
                className="w-full rounded-xl border border-zinc-300 bg-white px-4 py-2.5 text-sm font-mono text-zinc-900 placeholder-zinc-400 focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />
            </div>

            <div>
              <label
                htmlFor="github-ref-input"
                className="block text-xs font-semibold uppercase tracking-wider text-zinc-600 dark:text-zinc-400 mb-1.5"
              >
                Branch, Tag, or Commit Ref (Optional)
              </label>
              <input
                id="github-ref-input"
                type="text"
                value={githubRef}
                disabled={isUploading}
                onChange={(e) => setGithubRef(e.target.value)}
                placeholder="Leave blank to use repository default branch"
                className="w-full rounded-xl border border-zinc-300 bg-white px-4 py-2.5 text-sm font-mono text-zinc-900 placeholder-zinc-400 focus:border-blue-500 focus:outline-none dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />
              <p className="mt-1.5 text-xs text-zinc-500">
                Public GitHub repositories only (`https://github.com/owner/repo`). Max 25 MB download, 20s timeout, up to 50 analyzable files.
              </p>
            </div>

            <div className="flex justify-center pt-2">
              <button
                type="submit"
                disabled={isUploading || githubUrl.trim().length === 0}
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
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
                    </svg>
                    Importing Repository...
                  </>
                ) : (
                  "Import GitHub Repository"
                )}
              </button>
            </div>
          </form>
        )}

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
            <p className="mt-1 text-xs break-words">{errorMessage}</p>
          </div>
        )}

        {/* Audit Trigger, Skipped Summary, Repository Audit Panel & Source Code Viewer */}
        {successData && successData.files.length > 0 && (
          <>
            <div className="mt-6 rounded-xl border border-zinc-200 bg-zinc-50 px-5 py-4 dark:border-zinc-800 dark:bg-zinc-950/50 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="text-xs text-zinc-600 dark:text-zinc-400 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                      {successData.count} file(s) uploaded
                    </span>
                    {successData.batchId && (
                      <span className="font-mono text-zinc-500 dark:text-zinc-400 break-all">
                        Batch: {successData.batchId}
                      </span>
                    )}
                    {successData.github && (
                      <span className="rounded-full border border-indigo-300 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-300">
                        GitHub: {successData.github.owner}/{successData.github.repo}@{successData.github.ref}
                      </span>
                    )}
                  </div>
                  {(successData.skippedCount ?? 0) > 0 && (
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-amber-700 dark:text-amber-300">
                      <span>
                        {successData.skippedCount} ignored/unsupported file(s) skipped during ingestion.
                      </span>
                      <button
                        type="button"
                        aria-expanded={showSkippedDetails}
                        onClick={() => setShowSkippedDetails((v) => !v)}
                        className="font-semibold underline hover:no-underline"
                      >
                        {showSkippedDetails ? "Hide skipped" : "Show skipped"}
                      </button>
                    </div>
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
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z" />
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

              {showSkippedDetails && successData.skipped && successData.skipped.length > 0 && (
                <ul className="max-h-36 overflow-y-auto rounded-lg border border-zinc-200 bg-white p-2.5 text-[11px] font-mono text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400 space-y-1">
                  {successData.skipped.map((item, idx) => (
                    <li key={`${item.relativePath}-${idx}`} className="flex items-center justify-between gap-2">
                      <span className="truncate">{item.relativePath}</span>
                      <span className="shrink-0 text-amber-600 dark:text-amber-400">{item.reason}</span>
                    </li>
                  ))}
                </ul>
              )}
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
