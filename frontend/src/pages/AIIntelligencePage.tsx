import React, { useEffect, useState } from "react";
import { Bot, Lock, MessageSquare, Sparkles } from "lucide-react";
import { api } from "../services/api";
import type { AIQuestionAnswer, AIScanSummary, ScanListItem } from "../types/api";
import { useToast } from "../hooks/useToast";
import { EmptyState, ErrorState, LoadingSkeleton } from "../components/States";

export const AIIntelligencePage: React.FC = () => {
  const { pushToast } = useToast();
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [summarizing, setSummarizing] = useState(false);
  const [summary, setSummary] = useState<AIScanSummary | null>(null);

  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [qaHistory, setQaHistory] = useState<
    { question: string; response: AIQuestionAnswer }[]
  >([]);

  const loadScans = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listScans(25, 0);
      setScans(res.items);
      if (res.items.length > 0 && !selectedScanId) {
        setSelectedScanId(res.items[0].scan_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  const handleSummarize = async () => {
    if (!selectedScanId) return;
    setSummarizing(true);
    try {
      const res = await api.summarizeScanAI(selectedScanId);
      setSummary(res);
      pushToast("AI executive summary generated from sanitized data.", "success");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "AI summary failed",
        "error"
      );
    } finally {
      setSummarizing(false);
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedScanId || question.trim().length < 3) return;
    const q = question.trim();
    setAsking(true);
    try {
      const res = await api.askScanAI(selectedScanId, q);
      setQaHistory((prev) => [{ question: q, response: res }, ...prev]);
      setQuestion("");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "AI question failed",
        "error"
      );
    } finally {
      setAsking(false);
    }
  };

  if (loading) return <LoadingSkeleton rows={4} />;
  if (error) return <ErrorState message={error} onRetry={loadScans} />;
  if (scans.length === 0) {
    return (
      <EmptyState
        icon={<Bot className="h-6 w-6" />}
        title="No Scans Available for AI Analysis"
        description="Run a scan first. When AI is enabled, SecretGuard sends only strictly masked metadata and never transmits raw secrets or full files."
      />
    );
  }

  return (
    <div className="space-y-6">
      {/* Privacy Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-2xl border border-violet-500/30 bg-violet-950/20 px-5 py-4">
        <div className="flex items-start gap-3">
          <Lock className="h-5 w-5 text-violet-400 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-sm font-semibold text-violet-100">
              Strict Sanitized-Data AI Boundary
            </h2>
            <p className="mt-0.5 text-xs text-violet-200/80">
              Raw credentials, private keys, and complete source or .env files are never sent to AI providers.
              Only masked evidence, rule metadata, and redacted snippets are transmitted.
            </p>
          </div>
        </div>
      </div>

      {/* Controls */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-xs font-medium text-slate-300">Target Scan:</label>
          <select
            value={selectedScanId}
            onChange={(e) => {
              setSelectedScanId(e.target.value);
              setSummary(null);
            }}
            className="rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-xs text-slate-100"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.scan_id} · {s.scan_mode} ({s.total_findings} findings)
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          disabled={summarizing}
          onClick={handleSummarize}
          className="inline-flex items-center gap-2 rounded-xl bg-violet-600 hover:bg-violet-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50 transition"
        >
          <Sparkles className="h-3.5 w-3.5" />
          {summarizing ? "Summarizing..." : "Summarize Scan with AI"}
        </button>
      </div>

      {/* Executive Summary Output */}
      {summary && (
        <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-4 text-xs">
          <div>
            <h3 className="text-sm font-semibold text-white">Executive Summary</h3>
            <p className="mt-1.5 leading-relaxed text-slate-300">
              {summary.executive_summary}
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3.5">
              <div className="font-semibold text-blue-300 mb-2">Grouped Risks</div>
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                {summary.grouped_risks.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3.5">
              <div className="font-semibold text-amber-300 mb-2">Investigation Priority</div>
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                {summary.investigation_priority.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#070c17] p-3.5">
              <div className="font-semibold text-emerald-300 mb-2">Recommended Actions</div>
              <ul className="list-disc pl-4 space-y-1 text-slate-300">
                {summary.recommended_actions.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
          <p className="text-[11px] text-slate-400 italic">{summary.sanitized_data_notice}</p>
        </div>
      )}

      {/* Sanitized Q&A */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <MessageSquare className="h-4 w-4 text-blue-400" />
          Ask Questions About Sanitized Findings
        </div>
        <form onSubmit={handleAsk} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="e.g., Which exposed credential category should we rotate first and why?"
            className="flex-1 rounded-xl border border-slate-700 bg-[#060a14] px-3.5 py-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={asking || question.trim().length < 3}
            className="rounded-xl bg-blue-600 hover:bg-blue-500 px-4 py-2.5 text-xs font-semibold text-white disabled:opacity-50 transition"
          >
            {asking ? "Asking..." : "Ask AI"}
          </button>
        </form>

        {qaHistory.length > 0 && (
          <div className="space-y-3 pt-2">
            {qaHistory.map((item, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-[#070c17] p-4 space-y-2 text-xs"
              >
                <div className="font-semibold text-blue-300">Q: {item.question}</div>
                <p className="leading-relaxed text-slate-200">{item.response.answer}</p>
                <p className="text-[11px] text-slate-500">{item.response.sanitized_data_notice}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
