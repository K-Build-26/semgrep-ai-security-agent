"use client";

import React, { useState, useEffect } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  Shield,
  ShieldAlert,
  Search,
  CheckCircle2,
  Loader2,
  ArrowRight,
  Copy,
  Check,
  Terminal,
  FileCode,
  AlertTriangle,
} from "lucide-react";

// Code block with copy button component
function CodeBlock({ children, className }: any) {
  const [copied, setCopied] = useState(false);
  const codeText = String(children).replace(/\n$/, "");

  const handleCopy = () => {
    navigator.clipboard.writeText(codeText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const isInline = !className;

  if (isInline) {
    return (
      <code className="bg-slate-800 text-indigo-300 px-1.5 py-0.5 rounded text-xs font-mono font-medium">
        {children}
      </code>
    );
  }

  return (
    <div className="relative group my-4 rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
      <div className="flex items-center justify-between px-4 py-2 bg-slate-900/80 border-b border-slate-800 text-xs text-slate-400 font-mono">
        <span className="flex items-center space-x-1.5">
          <FileCode className="w-3.5 h-3.5 text-indigo-400" />
          <span>Remediation Snippet</span>
        </span>
        <button
          onClick={handleCopy}
          className="flex items-center space-x-1 text-slate-400 hover:text-slate-200 transition bg-slate-800/60 hover:bg-slate-800 px-2 py-1 rounded"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              <span className="text-emerald-400">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <pre className="p-4 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
        <code>{children}</code>
      </pre>
    </div>
  );
}

// Table Cell renderer with severity badge detection
function TableCell({ children }: any) {
  const text = String(children);

  if (text.includes("High") || text.includes("ERROR")) {
    return (
      <td className="p-3.5 text-sm border-b border-slate-800 align-top">
        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-500/10 text-red-400 border border-red-500/20">
          High
        </span>
      </td>
    );
  }

  if (text.includes("Med") || text.includes("WARNING")) {
    return (
      <td className="p-3.5 text-sm border-b border-slate-800 align-top">
        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/20">
          Medium
        </span>
      </td>
    );
  }

  if (text.includes("Low") || text.includes("INFO")) {
    return (
      <td className="p-3.5 text-sm border-b border-slate-800 align-top">
        <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-500/10 text-blue-400 border border-blue-500/20">
          Low
        </span>
      </td>
    );
  }

  if (text.includes("Confirmed")) {
    return (
      <td className="p-3.5 text-sm border-b border-slate-800 align-top">
        <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-red-500/10 text-red-300">
          <span>●</span>
          <span>Confirmed</span>
        </span>
      </td>
    );
  }

  return (
    <td className="p-3.5 text-sm text-slate-300 border-b border-slate-800 align-top leading-relaxed">
      {children}
    </td>
  );
}

export default function SecurityScannerApp() {
  const [repoUrl, setRepoUrl] = useState("https://github.com/adeyosemanputra/pygoat");
  const [loading, setLoading] = useState(false);
  const [runId, setRunId] = useState<string | null>(null);
  const [scanStep, setScanStep] = useState<string>("");
  const [report, setReport] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!runId || !loading) return;

    const interval = setInterval(async () => {
      try {
        const res = await fetch(`/api/status?runId=${runId}`);
        const data = await res.json();

        if (data.status === "in_progress") {
          setScanStep("Semgrep scanning & Gemini investigating vulnerabilities...");
        } else if (data.status === "completed") {
          setReport(data.report);
          setLoading(false);
          setRunId(null);
          setScanStep("Scan Completed Successfully!");
        }
      } catch (err) {
        console.error("Polling error:", err);
      }
    }, 4000);

    return () => clearInterval(interval);
  }, [runId, loading]);

  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoUrl.trim()) return;

    setLoading(true);
    setError(null);
    setReport(null);
    setScanStep("Initializing GitHub Actions Agent runner...");

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetRepo: repoUrl }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to initialize scan");
      }

      setRunId(data.runId);
    } catch (err: any) {
      setError(err.message);
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-indigo-500/30 selection:text-indigo-200">
      {/* Header */}
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur-xl px-6 py-4 flex items-center justify-between sticky top-0 z-50">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-indigo-500/10 border border-indigo-500/20 rounded-xl text-indigo-400 shadow-inner">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-slate-100">AI Security Agent with Semgrep</h1>
            <p className="text-xs text-slate-400">Powered by Semgrep & Google Gemini</p>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 space-y-8">
        {/* Input Card */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-2xl backdrop-blur-sm space-y-4">
          <div>
            <h2 className="text-xl font-semibold text-slate-100">Audit Any GitHub Repository</h2>
            <p className="text-sm text-slate-400">
              Provide a public Git URL. The agent will clone, scan with Semgrep, investigate data flows with Gemini, and provide verified fixes.
            </p>
          </div>

          <form onSubmit={handleStartScan} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-5 h-5 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="url"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/org/repo"
                required
                className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-11 pr-4 py-3 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 text-slate-200 placeholder-slate-500 shadow-inner"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="bg-indigo-600 hover:bg-indigo-500 disabled:bg-indigo-900/50 disabled:cursor-not-allowed text-white font-medium px-6 py-3 rounded-xl transition flex items-center justify-center space-x-2 text-sm shadow-lg shadow-indigo-600/25"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Auditing...</span>
                </>
              ) : (
                <>
                  <span>Run Security Audit</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          {/* Quick Preset Buttons */}
          <div className="flex items-center space-x-2 text-xs text-slate-400 pt-1">
            <span>Try sample targets:</span>
            <button
              type="button"
              onClick={() => setRepoUrl("https://github.com/adeyosemanputra/pygoat")}
              className="hover:text-indigo-400 underline transition"
            >
              PyGoat
            </button>
            <span>•</span>
            <button
              type="button"
              onClick={() => setRepoUrl("https://github.com/OWASP/NodeGoat")}
              className="hover:text-indigo-400 underline transition"
            >
              NodeGoat
            </button>
          </div>
        </div>

        {/* Live Progress Card */}
        {loading && (
          <div className="bg-slate-900/60 border border-indigo-500/20 rounded-2xl p-6 flex items-center space-x-4 animate-pulse shadow-xl">
            <div className="p-3 bg-indigo-500/10 rounded-xl text-indigo-400">
              <Loader2 className="w-6 h-6 animate-spin" />
            </div>
            <div className="space-y-1">
              <div className="text-sm font-semibold text-slate-200">Security Agent in Progress</div>
              <div className="text-xs text-indigo-400 font-mono">{scanStep}</div>
            </div>
          </div>
        )}

        {/* Error Card */}
        {error && (
          <div className="bg-red-500/10 border border-red-500/20 rounded-2xl p-5 text-red-400 flex items-center space-x-3 text-sm">
            <ShieldAlert className="w-5 h-5 flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Styled Security Report */}
        {report && (
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-8 shadow-2xl space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div className="flex items-center space-x-2 text-emerald-400 text-sm font-semibold">
                <CheckCircle2 className="w-5 h-5" />
                <span>Security Audit Assessment Complete</span>
              </div>
            </div>

            <div className="markdown-content">
              <ReactMarkdown
                remarkPlugins={[remarkGfm]}
                components={{
                  h1: ({ children }) => (
                    <h1 className="text-2xl font-bold text-slate-100 tracking-tight mt-6 mb-4 flex items-center space-x-2 border-b border-slate-800 pb-3">
                      <span>{children}</span>
                    </h1>
                  ),
                  h2: ({ children }) => (
                    <h2 className="text-xl font-semibold text-indigo-300 tracking-tight mt-8 mb-4 flex items-center space-x-2">
                      <span>{children}</span>
                    </h2>
                  ),
                  h3: ({ children }) => (
                    <h3 className="text-base font-semibold text-slate-200 mt-6 mb-2">
                      {children}
                    </h3>
                  ),
                  p: ({ children }) => (
                    <p className="text-slate-300 text-sm leading-relaxed mb-4">
                      {children}
                    </p>
                  ),
                  blockquote: ({ children }) => (
                    <blockquote className="border-l-4 border-indigo-500 bg-indigo-500/5 px-4 py-2.5 rounded-r-lg text-sm text-indigo-200 my-4">
                      {children}
                    </blockquote>
                  ),
                  table: ({ children }) => (
                    <div className="my-6 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/60 shadow-lg">
                      <table className="w-full text-left border-collapse">{children}</table>
                    </div>
                  ),
                  thead: ({ children }) => (
                    <thead className="bg-slate-900 border-b border-slate-800 text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      {children}
                    </thead>
                  ),
                  th: ({ children }) => (
                    <th className="p-3.5 text-xs font-semibold text-slate-300 border-b border-slate-800">
                      {children}
                    </th>
                  ),
                  td: TableCell,
                  ul: ({ children }) => (
                    <ul className="list-disc list-inside space-y-1.5 text-sm text-slate-300 my-3 pl-2">
                      {children}
                    </ul>
                  ),
                  ol: ({ children }) => (
                    <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-300 my-3 pl-2">
                      {children}
                    </ol>
                  ),
                  hr: () => <hr className="border-slate-800 my-8" />,
                  code: CodeBlock,
                }}
              >
                {report}
              </ReactMarkdown>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
