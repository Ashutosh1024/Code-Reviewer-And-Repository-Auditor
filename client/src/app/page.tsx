"use client";

import { useEffect, useState } from "react";
import FileUploader from "@/components/FileUploader";
import { API_ENDPOINTS, buildApiUrl } from "@/utils/apiConfig";

type BackendStatus = "checking" | "connected" | "disconnected";

export default function Home() {
  const [backendStatus, setBackendStatus] = useState<BackendStatus>("checking");

  useEffect(() => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => {
      controller.abort();
    }, 5000);

    fetch(buildApiUrl(API_ENDPOINTS.health), { signal: controller.signal })
      .then((res) => {
        if (res.ok) {
          setBackendStatus("connected");
        } else {
          setBackendStatus("disconnected");
        }
      })
      .catch(() => {
        setBackendStatus("disconnected");
      })
      .finally(() => {
        clearTimeout(timeoutId);
      });

    return () => {
      clearTimeout(timeoutId);
      controller.abort();
    };
  }, []);

  return (
    <div className="min-h-screen bg-zinc-50 text-zinc-900 antialiased dark:bg-zinc-950 dark:text-zinc-100 flex flex-col justify-between">
      {/* Navigation Header */}
      <header className="border-b border-zinc-200 bg-white/80 backdrop-blur-md dark:border-zinc-800 dark:bg-zinc-900/80 sticky top-0 z-50">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-2 px-4 py-3 sm:gap-4 sm:px-6 sm:py-4">
          <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-blue-600 font-mono text-sm font-bold text-white shadow-sm shadow-blue-500/20 sm:h-10 sm:w-10 sm:text-base">
              &lt;/&gt;
            </div>
            <div className="truncate">
              <span className="text-base font-bold tracking-tight sm:text-lg">AuditorAI</span>
              <span className="hidden sm:inline-block ml-2 text-xs px-2 py-0.5 rounded-full bg-blue-50 text-blue-700 dark:bg-blue-950 dark:text-blue-300 font-medium">
                Repo Auditor
              </span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2 sm:gap-4">
            {/* Backend Connection Status Badge */}
            <div className="flex items-center gap-1.5 sm:gap-2 rounded-full border border-zinc-200 bg-white/70 px-2.5 py-1 text-xs font-medium whitespace-nowrap dark:border-zinc-800 dark:bg-zinc-900/70 sm:px-3">
              <span
                className={`h-2 w-2 rounded-full ${
                  backendStatus === "connected"
                    ? "bg-emerald-500"
                    : backendStatus === "disconnected"
                    ? "bg-rose-500"
                    : "bg-amber-500 animate-pulse"
                }`}
              />
              <span className="text-zinc-600 dark:text-zinc-300">
                <span className="hidden sm:inline">Backend: </span>
                <span
                  className={
                    backendStatus === "connected"
                      ? "text-emerald-600 dark:text-emerald-400 font-semibold"
                      : backendStatus === "disconnected"
                      ? "text-rose-600 dark:text-rose-400 font-semibold"
                      : "text-amber-600 dark:text-amber-400 font-semibold"
                  }
                >
                  {backendStatus === "connected"
                    ? "Connected"
                    : backendStatus === "disconnected"
                    ? "Disconnected"
                    : "Checking..."}
                </span>
              </span>
            </div>

            <nav className="flex items-center gap-3 sm:gap-4 text-sm font-medium">
              <a
                href="#features"
                className="hidden sm:inline-block text-zinc-600 transition-colors hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
              >
                Features
              </a>
              <a
                href="#upload-section"
                className="whitespace-nowrap rounded-lg bg-zinc-900 px-3 py-1.5 text-white transition hover:bg-zinc-800 dark:bg-zinc-100 dark:text-zinc-900 dark:hover:bg-zinc-200 sm:px-4 sm:py-2"
              >
                Get Started
              </a>
            </nav>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <main className="flex-1">
        <section className="relative overflow-hidden py-14 px-6 sm:py-20 lg:px-8">
          <div className="mx-auto max-w-4xl text-center">
            <div className="inline-flex items-center gap-2 rounded-full border border-zinc-200 bg-white px-3 py-1 text-xs font-medium text-zinc-700 shadow-xs dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 mb-5">
              <span className="inline-block h-2 w-2 rounded-full bg-emerald-500"></span>
              Deterministic Code Reviewer &amp; Repository Auditor
            </div>
            <h1 className="text-3xl font-extrabold tracking-tight sm:text-5xl text-zinc-900 dark:text-zinc-50 leading-tight">
              Elevate Code Quality &amp; Security with{" "}
              <span className="text-blue-600 dark:text-blue-400">Repository Intelligence</span>
            </h1>
            <p className="mt-5 text-base sm:text-lg leading-7 text-zinc-600 dark:text-zinc-400 max-w-2xl mx-auto">
              Upload multi-file repositories to inspect dependency topology, call/control/data flows,
              security taint paths, architecture health, and change impact in one structured workspace.
            </p>
            <div className="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3.5">
              <a
                href="#upload-section"
                className="w-full sm:w-auto rounded-xl bg-blue-600 px-6 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-500 inline-flex items-center justify-center"
              >
                Upload &amp; Audit Repository
              </a>
              <a
                href="#features"
                className="w-full sm:w-auto rounded-xl border border-zinc-300 bg-white px-6 py-3 text-sm font-semibold text-zinc-800 shadow-xs transition hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:bg-zinc-800"
              >
                Explore Capabilities
              </a>
            </div>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-zinc-500 dark:text-zinc-400">
              <span>1. Upload Files</span>
              <span aria-hidden="true">/</span>
              <span>2. Run Repository Audit</span>
              <span aria-hidden="true">/</span>
              <span>3. Inspect Findings &amp; Graphs</span>
              <span aria-hidden="true">/</span>
              <span>4. Jump to Source Lines</span>
            </div>
          </div>
        </section>

        {/* Upload Repository Files Section */}
        <FileUploader backendConnected={backendStatus !== "disconnected"} />

        {/* Feature Cards Section */}
        <section id="features" className="py-16 px-6 lg:px-8 max-w-7xl mx-auto">
          <div className="text-center mb-12">
            <h2 className="text-2xl font-bold tracking-tight sm:text-3xl">Comprehensive Analysis Suite</h2>
            <p className="mt-2 text-zinc-600 dark:text-zinc-400">
              Engineered to surface actionable insights across your entire development lifecycle.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
            {/* Feature 1: Code Quality */}
            <div className="rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm transition-all hover:shadow-md dark:border-zinc-800 dark:bg-zinc-900/60 flex flex-col justify-between">
              <div>
                <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600 dark:bg-emerald-950/60 dark:text-emerald-400 mb-6">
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
                      d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"
                    />
                  </svg>
                </div>
                <h3 className="text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                  Code Quality
                </h3>
                <p className="mt-3 text-sm leading-6 text-zinc-600 dark:text-zinc-400">
                  Detect anti-patterns, code smells, and cyclomatic complexity hotspots. Receive automated,
                  idiomatic refactoring suggestions to preserve long-term maintainability.
                </p>
              </div>
              <div className="mt-6 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                Automated Linting & Complexity Scoring
              </div>
            </div>

            {/* Feature 2: Security Audits */}
            <div className="rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm transition-all hover:shadow-md dark:border-zinc-800 dark:bg-zinc-900/60 flex flex-col justify-between">
              <div>
                <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-amber-50 text-amber-600 dark:bg-amber-950/60 dark:text-amber-400 mb-6">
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
                      d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"
                    />
                  </svg>
                </div>
                <h3 className="text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                  Security Audits
                </h3>
                <p className="mt-3 text-sm leading-6 text-zinc-600 dark:text-zinc-400">
                  Continuously uncover hardcoded secrets, injection vectors, and dependency vulnerabilities aligned
                  with OWASP Top 10 standards before deployment.
                </p>
              </div>
              <div className="mt-6 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 text-xs font-medium text-amber-600 dark:text-amber-400">
                OWASP Compliance & Secret Scanning
              </div>
            </div>

            {/* Feature 3: Architecture Insights */}
            <div className="rounded-2xl border border-zinc-200 bg-white p-8 shadow-sm transition-all hover:shadow-md dark:border-zinc-800 dark:bg-zinc-900/60 flex flex-col justify-between">
              <div>
                <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-purple-50 text-purple-600 dark:bg-purple-950/60 dark:text-purple-400 mb-6">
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
                      d="M4 5a1 1 0 011-1h14a1 1 0 011 1v2a1 1 0 01-1 1H5a1 1 0 01-1-1V5zM4 13a1 1 0 011-1h6a1 1 0 011 1v6a1 1 0 01-1 1H5a1 1 0 01-1-1v-6zM16 13a1 1 0 011-1h2a1 1 0 011 1v6a1 1 0 01-1 1h-2a1 1 0 01-1-1v-6z"
                    />
                  </svg>
                </div>
                <h3 className="text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
                  Architecture Insights
                </h3>
                <p className="mt-3 text-sm leading-6 text-zinc-600 dark:text-zinc-400">
                  Map dependencies, trace circular imports, and evaluate modular boundaries. Understand the holistic
                  topology and structural health of your codebase.
                </p>
              </div>
              <div className="mt-6 pt-4 border-t border-zinc-100 dark:border-zinc-800/80 text-xs font-medium text-purple-600 dark:text-purple-400">
                Dependency Topology & Modularity
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 py-8 px-6 text-center text-xs text-zinc-500">
        <p>© 2026 AI Code Reviewer & Repository Auditor. All rights reserved.</p>
      </footer>
    </div>
  );
}
