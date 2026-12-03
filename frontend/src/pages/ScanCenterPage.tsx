import React, { useEffect, useState } from "react";
import {
  ArrowUp,
  Bot,
  Folder,
  FolderGit2,
  GitBranch,
  History,
  Play,
  Radar,
  ShieldCheck,
  Square,
} from "lucide-react";
import { api } from "../services/api";
import type { ScanDetail, ScanMode, WorkspaceBrowseResponse } from "../types/api";
import { useToast } from "../hooks/useToast";

interface Props {
  onScanStarted: (scanId: string) => void;
  onScanCompleted: (scan: ScanDetail) => void;
  onOpenFindingsForScan: (scanId: string) => void;
}

const SCAN_MODES: {
  id: ScanMode;
  title: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: "directory",
    title: "Full Directory Scan",
    desc: "Recursively scan files respecting .gitignore and .secretguardignore.",
    icon: Folder,
  },
  {
    id: "git_tracked",
    title: "Git Tracked Files",
    desc: "Scan only files committed or tracked in the Git repository.",
    icon: FolderGit2,
  },
  {
    id: "git_staged",
    title: "Git Staged Changes",
    desc: "Inspect staged index blobs before committing.",
    icon: GitBranch,
  },
  {
    id: "git_history",
    title: "Git Commit History",
    desc: "Audit historical commits to detect past credential leaks.",
    icon: History,
  },
];

export const ScanCenterPage: React.FC<Props> = ({
  onScanStarted,
  onScanCompleted,
  onOpenFindingsForScan,
}) => {
  const { pushToast } = useToast();
  const [browse, setBrowse] = useState<WorkspaceBrowseResponse | null>(null);
  const [selectedPath, setSelectedPath] = useState(".");
  const [scanMode, setScanMode] = useState<ScanMode>("directory");
  const [aiEnabled, setAiEnabled] = useState(false);
  const [maxCommits, setMaxCommits] = useState(100);
  const [launching, setLaunching] = useState(false);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);

  const loadDirectory = async (path: string) => {
    try {
      const res = await api.browseWorkspace(path);
      setBrowse(res);
      setSelectedPath(res.current_path || ".");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Failed to browse workspace",
        "error"
      );
    }
  };

  useEffect(() => {
    loadDirectory(".");
  }, []);

  useEffect(() => {
    if (!activeScan || (activeScan.status !== "running" && activeScan.status !== "pending")) {
      return;
    }
    const timer = setInterval(async () => {
      try {
        const updated = await api.getScan(activeScan.scan_id);
        setActiveScan(updated);
        if (updated.status === "completed" || updated.status === "failed" || updated.status === "cancelled") {
          clearInterval(timer);
          onScanCompleted(updated);
          if (updated.status === "completed") {
            pushToast(
              `Scan completed: ${updated.summary.total_findings} finding(s) detected.`,
              updated.summary.total_findings > 0 ? "info" : "success"
            );
          }
        }
      } catch {
        clearInterval(timer);
      }
    }, 900);
    return () => clearInterval(timer);
  }, [activeScan?.scan_id, activeScan?.status]);

  const handleStart = async () => {
    setLaunching(true);
    try {
      const started = await api.startScan({
        target_path: selectedPath,
        scan_mode: scanMode,
        ai_enabled: aiEnabled,
        max_commits: scanMode === "git_history" ? maxCommits : undefined,
      });
      onScanStarted(started.scan_id);
      const detail = await api.getScan(started.scan_id);
      setActiveScan(detail);
      pushToast(`Scan ${started.scan_id} started.`, "info");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Unable to start scan",
        "error"
      );
    } finally {
      setLaunching(false);
    }
  };

  const handleCancel = async () => {
    if (!activeScan) return;
    try {
      await api.cancelScan(activeScan.scan_id);
      const detail = await api.getScan(activeScan.scan_id);
      setActiveScan(detail);
      pushToast("Scan cancellation requested.", "info");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Failed to cancel scan",
        "error"
      );
    }
  };

  const isRunning =
    activeScan?.status === "running" || activeScan?.status === "pending";

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Left: Safe Workspace Picker */}
      <div className="lg:col-span-1 rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 flex flex-col">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Target Directory</h2>
            <p className="text-[11px] text-slate-400">
              Scoped safely inside workspace root
            </p>
          </div>
          {browse && browse.current_path !== "." && (
            <button
              type="button"
              onClick={() => loadDirectory(browse.parent_path)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
            >
              <ArrowUp className="h-3 w-3" />
              Up
            </button>
          )}
        </div>

        <div className="rounded-xl border border-blue-500/30 bg-blue-950/20 px-3 py-2 font-mono text-xs text-blue-200 mb-3 truncate">
          Selected: {selectedPath}
        </div>

        <div className="flex-1 max-h-80 overflow-y-auto space-y-1.5 pr-1">
          <button
            type="button"
            onClick={() => setSelectedPath(browse?.current_path || ".")}
            className={`flex w-full items-center gap-2 rounded-xl border px-3 py-2 text-left text-xs transition ${
              selectedPath === (browse?.current_path || ".")
                ? "border-blue-500/40 bg-blue-500/10 text-blue-200"
                : "border-slate-800 bg-[#070c17] text-slate-300 hover:border-slate-700"
            }`}
          >
            <Folder className="h-4 w-4 text-blue-400 shrink-0" />
            <span className="truncate font-medium">Current Folder ({browse?.current_path || "."})</span>
          </button>

          {browse?.directories.map((dir) => (
            <div
              key={dir.path}
              className={`flex items-center justify-between rounded-xl border px-3 py-2 text-xs transition ${
                selectedPath === dir.path
                  ? "border-blue-500/40 bg-blue-500/10 text-blue-200"
                  : "border-slate-800/80 bg-[#070c17] text-slate-300 hover:border-slate-700"
              }`}
            >
              <button
                type="button"
                onClick={() => setSelectedPath(dir.path)}
                className="flex flex-1 items-center gap-2 text-left min-w-0"
              >
                {dir.is_git_repo ? (
                  <FolderGit2 className="h-4 w-4 text-violet-400 shrink-0" />
                ) : (
                  <Folder className="h-4 w-4 text-slate-400 shrink-0" />
                )}
                <span className="truncate">{dir.name}</span>
              </button>
              <button
                type="button"
                onClick={() => loadDirectory(dir.path)}
                className="ml-2 rounded-md px-2 py-0.5 text-[11px] text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                Open
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Right: Scan Configuration & Live Progress */}
      <div className="lg:col-span-2 space-y-5">
        <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-5">
          <div>
            <h2 className="text-sm font-semibold text-white">Scan Mode</h2>
            <p className="text-xs text-slate-400">
              Choose filesystem, Git index, or bounded commit history scanning
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {SCAN_MODES.map((mode) => {
              const Icon = mode.icon;
              const selected = scanMode === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => setScanMode(mode.id)}
                  className={`flex items-start gap-3 rounded-xl border p-3.5 text-left transition-all ${
                    selected
                      ? "border-blue-500/50 bg-blue-500/10 shadow-sm"
                      : "border-slate-800 bg-[#070c17] hover:border-slate-700"
                  }`}
                >
                  <div
                    className={`rounded-lg p-2 ${
                      selected ? "bg-blue-500/20 text-blue-300" : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-white">{mode.title}</div>
                    <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                      {mode.desc}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-800/80 pt-4">
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-2 cursor-pointer text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={aiEnabled}
                  onChange={(e) => setAiEnabled(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900 text-blue-500 focus:ring-blue-500"
                />
                <Bot className="h-4 w-4 text-violet-400" />
                <span>Enable AI Analysis (Sanitized Metadata Only)</span>
              </label>

              {scanMode === "git_history" && (
                <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                  <span>Max Commits:</span>
                  <input
                    type="number"
                    min={1}
                    max={2000}
                    value={maxCommits}
                    onChange={(e) => setMaxCommits(Number(e.target.value) || 100)}
                    className="w-20 rounded-lg border border-slate-700 bg-[#050811] px-2 py-1 text-xs text-white"
                  />
                </label>
              )}
            </div>

            <div className="flex items-center gap-2">
              {isRunning && (
                <button
                  type="button"
                  onClick={handleCancel}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 px-4 py-2 text-xs font-semibold text-red-200 transition"
                >
                  <Square className="h-3.5 w-3.5" />
                  Cancel
                </button>
              )}
              <button
                type="button"
                disabled={launching || isRunning}
                onClick={handleStart}
                className="inline-flex items-center gap-2 rounded-xl bg-blue-600 hover:bg-blue-500 px-5 py-2.5 text-xs font-semibold text-white shadow-lg shadow-blue-950/60 disabled:opacity-50 transition"
              >
                <Play className="h-3.5 w-3.5" />
                {isRunning ? "Scanning..." : launching ? "Starting..." : "Start Security Scan"}
              </button>
            </div>
          </div>
        </div>

        {/* Live Execution Card */}
        {activeScan && (
          <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <Radar
                  className={`h-5 w-5 ${
                    isRunning ? "text-blue-400 animate-spin" : "text-emerald-400"
                  }`}
                />
                <div>
                  <div className="text-sm font-semibold text-white">
                    Scan {activeScan.scan_id} ·{" "}
                    <span className="uppercase text-blue-400">{activeScan.status}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    {activeScan.target_path}
                  </div>
                </div>
              </div>

              {activeScan.status === "completed" && (
                <button
                  type="button"
                  onClick={() => onOpenFindingsForScan(activeScan.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-blue-500/40 bg-blue-500/15 hover:bg-blue-500/25 px-3.5 py-1.5 text-xs font-semibold text-blue-200 transition"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Inspect Findings ({activeScan.summary.total_findings})
                </button>
              )}
            </div>

            {isRunning && (
              <div className="space-y-2">
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-blue-500 to-violet-500 scan-pulse transition-all duration-300"
                    style={{
                      width:
                        activeScan.progress && activeScan.progress.files_total > 0
                          ? `${Math.min(
                              100,
                              Math.round(
                                (activeScan.progress.files_scanned /
                                  activeScan.progress.files_total) *
                                  100
                              )
                            )}%`
                          : "35%",
                    }}
                  />
                </div>
                <p className="font-mono text-[11px] text-slate-400 truncate">
                  {activeScan.progress?.current_file
                    ? `Scanning ${activeScan.progress.current_file}...`
                    : "Discovering files..."}
                </p>
              </div>
            )}

            {activeScan.status === "completed" && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3">
                  <div className="text-[11px] text-slate-400">Files Scanned</div>
                  <div className="mt-1 text-lg font-bold text-white">
                    {activeScan.summary.total_files_scanned}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3">
                  <div className="text-[11px] text-slate-400">Findings</div>
                  <div className="mt-1 text-lg font-bold text-white">
                    {activeScan.summary.total_findings}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3">
                  <div className="text-[11px] text-slate-400">Critical / High</div>
                  <div className="mt-1 text-lg font-bold text-red-400">
                    {(activeScan.summary.by_severity.critical || 0) +
                      (activeScan.summary.by_severity.high || 0)}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3">
                  <div className="text-[11px] text-slate-400">Duration</div>
                  <div className="mt-1 text-lg font-bold text-blue-300">
                    {activeScan.summary.duration_ms} ms
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
