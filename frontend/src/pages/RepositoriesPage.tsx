import React, { useEffect, useState } from "react";
import { FolderGit2, GitBranch, RefreshCw } from "lucide-react";
import { api } from "../services/api";
import type { RepositoryItem } from "../types/api";
import { formatRelativeTime } from "../utils/format";
import { EmptyState, ErrorState, LoadingSkeleton } from "../components/States";
import type { NavKey } from "../layouts/DashboardLayout";

interface Props {
  onNavigate: (tab: NavKey) => void;
}

export const RepositoriesPage: React.FC<Props> = ({ onNavigate }) => {
  const [repos, setRepos] = useState<RepositoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getRepositories();
      setRepos(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load repositories");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) return <LoadingSkeleton rows={4} />;
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (repos.length === 0) {
    return (
      <EmptyState
        icon={<FolderGit2 className="h-6 w-6" />}
        title="No Monitored Repositories"
        description="Directories and Git repositories you scan will appear here with branch metadata and finding counts."
        action={
          <button
            type="button"
            onClick={() => onNavigate("scan")}
            className="rounded-xl bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white"
          >
            Go to Scan Center
          </button>
        }
      />
    );
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
      {repos.map((repo) => (
        <div
          key={repo.id}
          className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 hover:border-blue-500/30 transition-all flex flex-col justify-between gap-4"
        >
          <div>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="rounded-xl border border-violet-500/25 bg-violet-500/10 p-2 text-violet-400">
                  <FolderGit2 className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-white truncate">{repo.name}</h3>
                  <p className="font-mono text-[11px] text-slate-400 truncate">{repo.path}</p>
                </div>
              </div>
              {repo.is_git_repo && (
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[10px] text-slate-300 shrink-0">
                  <GitBranch className="h-3 w-3 text-blue-400" />
                  {repo.default_branch || "git"}
                </span>
              )}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2 rounded-xl border border-slate-800/70 bg-[#070c17] p-3 text-center">
            <div>
              <div className="text-[10px] uppercase text-slate-400">Scans</div>
              <div className="mt-0.5 text-sm font-bold text-white">{repo.scan_count}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-400">Findings</div>
              <div className="mt-0.5 text-sm font-bold text-blue-300">{repo.latest_findings}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-slate-400">Critical</div>
              <div className="mt-0.5 text-sm font-bold text-red-400">{repo.latest_critical}</div>
            </div>
          </div>

          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Last scanned {formatRelativeTime(repo.last_scanned_at)}</span>
            <button
              type="button"
              onClick={() => onNavigate("scan")}
              className="inline-flex items-center gap-1 font-medium text-blue-400 hover:text-blue-300"
            >
              <RefreshCw className="h-3 w-3" />
              Rescan
            </button>
          </div>
        </div>
      ))}
    </div>
  );
};
