import React, { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Filter, Search, ShieldCheck } from "lucide-react";
import { api } from "../services/api";
import type { Finding } from "../types/api";
import { ConfidenceLabel, SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingSkeleton } from "../components/States";
import { FindingDetailDrawer } from "../components/FindingDetailDrawer";

interface Props {
  initialScanId?: string;
}

export const FindingsPage: React.FC<Props> = ({ initialScanId }) => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [scanId, setScanId] = useState(initialScanId ?? "");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [confidence, setConfidence] = useState("");
  const [fileExt, setFileExt] = useState("");
  const [sortBy, setSortBy] = useState("risk_score");
  const [includeSuppressed, setIncludeSuppressed] = useState(true);
  const [page, setPage] = useState(0);
  const pageSize = 20;

  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    setScanId(initialScanId ?? "");
    setPage(0);
  }, [initialScanId]);

  const fetchFindings = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listFindings({
        scan_id: scanId || undefined,
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
        confidence: confidence || undefined,
        file_ext: fileExt || undefined,
        include_suppressed: includeSuppressed,
        sort_by: sortBy,
        sort_dir: "desc",
        limit: pageSize,
        offset: page * pageSize,
      });
      setFindings(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to fetch findings");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFindings();
  }, [scanId, severity, category, confidence, fileExt, sortBy, includeSuppressed, page]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(0);
    fetchFindings();
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-5">
      {/* Filter Bar */}
      <form
        onSubmit={handleSearchSubmit}
        className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search path, rule ID, rule name, or category..."
              className="w-full rounded-xl border border-slate-700/80 bg-[#060a14] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white transition"
          >
            <Filter className="h-3.5 w-3.5" />
            Apply
          </button>
          {scanId && (
            <button
              type="button"
              onClick={() => setScanId("")}
              className="rounded-xl border border-blue-500/30 bg-blue-500/10 px-3 py-2 text-xs text-blue-300 hover:bg-blue-500/20"
            >
              Scan: {scanId} ×
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(0);
            }}
            className="rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>

          <select
            aria-label="Filter by confidence"
            value={confidence}
            onChange={(e) => {
              setConfidence(e.target.value);
              setPage(0);
            }}
            className="rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Confidence</option>
            <option value="very_high">Very High</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            aria-label="Filter by category"
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setPage(0);
            }}
            className="rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Categories</option>
            <option value="cloud_credentials">Cloud Credentials</option>
            <option value="private_keys">Private Keys</option>
            <option value="database_credentials">Database Credentials</option>
            <option value="source_control_tokens">Source Control Tokens</option>
            <option value="payment_credentials">Payment Credentials</option>
            <option value="ai_api_keys">AI API Keys</option>
            <option value="high_entropy_strings">High-Entropy Strings</option>
            <option value="hardcoded_passwords">Hardcoded Passwords</option>
          </select>

          <input
            type="text"
            value={fileExt}
            onChange={(e) => {
              setFileExt(e.target.value);
              setPage(0);
            }}
            placeholder="File ext (e.g. .py, .env)"
            className="rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-200 placeholder:text-slate-500"
          />

          <select
            aria-label="Sort findings"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-200"
          >
            <option value="risk_score">Sort: Risk Score</option>
            <option value="confidence_score">Sort: Confidence</option>
            <option value="file_path">Sort: File Path</option>
            <option value="created_at">Sort: Newest</option>
          </select>

          <label className="inline-flex items-center gap-2 rounded-xl border border-slate-700/80 bg-[#060a14] px-3 py-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={includeSuppressed}
              onChange={(e) => {
                setIncludeSuppressed(e.target.checked);
                setPage(0);
              }}
              className="rounded border-slate-600 bg-slate-900 text-blue-500"
            />
            <span>Show Suppressed</span>
          </label>
        </div>
      </form>

      {/* Results */}
      {loading ? (
        <LoadingSkeleton rows={6} />
      ) : error ? (
        <ErrorState message={error} onRetry={fetchFindings} />
      ) : findings.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck className="h-6 w-6" />}
          title="No Matching Findings"
          description="No findings matched your current filter criteria, or the scanned workspace is clean."
        />
      ) : (
        <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#080d1a] text-slate-400 uppercase text-[11px]">
                <tr>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Rule</th>
                  <th className="px-4 py-3 font-medium">Location</th>
                  <th className="px-4 py-3 font-medium">Masked Evidence</th>
                  <th className="px-4 py-3 font-medium">Confidence</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {findings.map((f) => (
                  <tr
                    key={f.finding_id}
                    onClick={() => setSelectedFinding(f)}
                    className="cursor-pointer hover:bg-slate-800/40 transition"
                  >
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="font-medium text-slate-100">{f.rule_name}</div>
                      <div className="font-mono text-[11px] text-blue-400">{f.rule_id}</div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-slate-300">
                      {f.file_path}:{f.line_number}
                    </td>
                    <td className="px-4 py-3.5">
                      <code className="rounded-md bg-rose-950/30 border border-rose-500/20 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                        {f.masked_evidence}
                      </code>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <ConfidenceLabel confidence={f.confidence} score={f.confidence_score} />
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      {f.is_suppressed ? (
                        <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                          Suppressed
                        </span>
                      ) : (
                        <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-[10px] text-blue-300">
                          Active
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex items-center justify-between border-t border-slate-800/80 px-4 py-3 text-xs text-slate-400">
            <span>
              Showing {findings.length} of {total} findings
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded-lg border border-slate-800 p-1.5 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
              <span>
                Page {page + 1} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-lg border border-slate-800 p-1.5 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>
      )}

      <FindingDetailDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onUpdated={(updated) => {
          setFindings((prev) =>
            prev.map((item) => (item.finding_id === updated.finding_id ? updated : item))
          );
          setSelectedFinding(updated);
        }}
      />
    </div>
  );
};
