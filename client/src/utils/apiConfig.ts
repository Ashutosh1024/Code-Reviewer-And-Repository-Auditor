export const DEFAULT_API_BASE_URL = "http://localhost:5000";

function normalizeBaseUrl(rawUrl: string | undefined): string {
  const trimmed = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!trimmed) {
    return DEFAULT_API_BASE_URL;
  }
  const withoutTrailingSlashes = trimmed.replace(/\/+$/, "");
  return withoutTrailingSlashes || DEFAULT_API_BASE_URL;
}

/**
 * Returns the configured backend base URL from NEXT_PUBLIC_API_URL,
 * falling back to http://localhost:5000 when unset or blank.
 */
export function getApiBaseUrl(): string {
  return normalizeBaseUrl(process.env.NEXT_PUBLIC_API_URL);
}

/**
 * Builds a complete backend API URL with consistent slash handling.
 */
export function buildApiUrl(endpointPath: string): string {
  const baseUrl = getApiBaseUrl();
  const normalizedPath = endpointPath.startsWith("/")
    ? endpointPath
    : `/${endpointPath}`;
  return `${baseUrl}${normalizedPath}`;
}

export const API_ENDPOINTS = {
  health: "/api/health",
  upload: "/api/upload",
  uploadZip: "/api/upload/zip",
  uploadGithub: "/api/upload/github",
  audit: "/api/audit",
  impact: "/api/audit/impact",
  fileContent: (savedAs: string) =>
    `/api/upload/${encodeURIComponent(savedAs)}/content`,
  fileAnalysis: (savedAs: string) =>
    `/api/upload/${encodeURIComponent(savedAs)}/analysis`,
} as const;

/**
 * Safely parses a JSON HTTP response without throwing uncaught SyntaxError
 * when a server or proxy returns non-JSON error markup (e.g. HTML 502/500).
 */
export async function safeParseJson<T>(res: Response): Promise<T | null> {
  try {
    return (await res.json()) as T;
  } catch {
    return null;
  }
}
