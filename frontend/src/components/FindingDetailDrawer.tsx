import React, { useState } from "react";
import {
  Bot,
  EyeOff,
  FileCode2,
  GitCommit,
  Lock,
  ShieldAlert,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import { api } from "../services/api";
import type { AIFindingAnalysis, Finding } from "../types/api";
import { useToast } from "../hooks/useToast";
import { ConfidenceLabel, SeverityBadge } from "./SeverityBadge";

interface Props {
  finding: Finding | null;
  onClose: () => void;
  onUpdated: (updated: Finding) => void;
}

export const FindingDetailDrawer: React.FC<Props> = ({
  finding,
  onClose,
  onUpdated,
}) => {
  const { pushToast } = useToast();
  const [suppressReason, setSuppressReason] = useState("");
  const [suppressing, setSuppressing] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState<AIFindingAnalysis | null>(
    finding?.ai_analysis?.result ?? null
  );

  React.useEffect(() => {
    setAiAnalysis(finding?.ai_analysis?.result ?? null);
    setSuppressReason("");
  }, [finding?.finding_id]);

  if (!finding) return null;

  const handleSuppress = async (e: React.FormEvent) => {
    e.preventDefault();
    if (suppressReason.trim().length < 3) {
      pushToast("Provide a justification reason (at least 3 characters).", "error");
      return;
    }
    setSuppressing(true);
    try {
      const updated = await api.suppressFinding(finding.finding_id, suppressReason.trim());
      onUpdated(updated);
      pushToast("Finding suppressed with audit reason recorded.", "success");
      setSuppressReason("");
    } catch (err) {
      pushToast(err instanceof Error ? err.message : "Failed to suppress finding", "error");
    } finally {
      setSuppressing(false);
    }
  };

  const runAI = async (mode: "explain" | "false_positive" | "remediate") => {
    setAiLoading(true);
    try {
      const res = await api.analyzeFinding(finding.finding_id, mode);
      setAiAnalysis(res.analysis);
      pushToast("AI analysis generated from sanitized metadata.", "success");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "AI analysis unavailable",
        "error"
      );
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="relative flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-[#080d1a] shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800/80 px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <span className="rounded-md bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-blue-300">
                {finding.rule_id}
              </span>
              {finding.is_suppressed && (
                <span className="rounded-full border border-slate-600 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                  Suppressed
                </span>
              )}
            </div>
            <h2 className="mt-2 text-base font-semibold text-slate-100 truncate">
              {finding.rule_name}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 transition"
            aria-label="Close finding details"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {/* Metrics Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-xl border border-slate-800/80 bg-[#0d1526] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Risk Score</div>
              <div className="mt-1 text-lg font-bold text-slate-100">{finding.risk_score}/100</div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0d1526] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Confidence</div>
              <div className="mt-1.5">
                <ConfidenceLabel confidence={finding.confidence} score={finding.confidence_score} />
              </div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0d1526] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Method</div>
              <div className="mt-1 text-sm font-semibold uppercase text-violet-300">
                {finding.detection_method}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-[#0d1526] p-3">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">Entropy</div>
              <div className="mt-1 font-mono text-sm font-semibold text-blue-300">
                {finding.entropy !== null ? `${finding.entropy} bits` : "n/a"}
              </div>
            </div>
          </div>

          {/* Location & Git Info */}
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1222] p-4 space-y-2.5 text-xs">
            <div className="flex items-center gap-2 text-slate-300">
              <FileCode2 className="h-4 w-4 text-blue-400 shrink-0" />
              <span className="font-mono break-all">
                {finding.file_path}:{finding.line_number}
              </span>
            </div>
            {finding.commit_hash && (
              <div className="flex items-center gap-2 text-slate-400">
                <GitCommit className="h-4 w-4 text-violet-400 shrink-0" />
                <span>
                  Commit <code className="text-violet-300">{finding.commit_hash}</code>
                  {finding.commit_author ? ` by ${finding.commit_author}` : ""} ·{" "}
                  {finding.still_present ? "Still present in working tree" : "Removed from HEAD"}
                </span>
              </div>
            )}
            {finding.context_tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {finding.context_tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded-md border border-slate-700/70 bg-slate-800/60 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Terminal Evidence Box */}
          <div className="rounded-xl border border-slate-800 bg-[#050811] overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/90 bg-[#0b1120] px-4 py-2 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-mono">
                <Terminal className="h-3.5 w-3.5 text-blue-400" />
                Masked Evidence Preview
              </span>
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <Lock className="h-3 w-3" />
                Raw Secret Redacted
              </span>
            </div>
            <div className="p-4 space-y-2 font-mono text-xs">
              <div className="text-rose-300 break-all">Token: {finding.masked_evidence}</div>
              {finding.masked_line && (
                <div className="rounded-lg bg-slate-900/70 p-2.5 text-slate-300 break-all border border-slate-800/70">
                  {finding.line_number} | {finding.masked_line}
                </div>
              )}
            </div>
          </div>

          {/* Deterministic Remediation */}
          <div className="rounded-xl border border-blue-500/20 bg-blue-950/15 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-blue-300">
              <ShieldAlert className="h-4 w-4" />
              Recommended Remediation
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
              {finding.remediation || "Rotate the credential and move it into a secure environment secret store."}
            </p>
          </div>

          {/* AI Intelligence Panel */}
          <div className="rounded-xl border border-violet-500/25 bg-[#0f1326] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-violet-400" />
                <span className="text-xs font-semibold text-slate-100">
                  AI Contextual Analysis
                </span>
              </div>
              <span className="rounded-full border border-violet-500/30 bg-violet-500/10 px-2.5 py-0.5 text-[10px] text-violet-300">
                Sanitized Data Only
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={aiLoading}
                onClick={() => runAI("explain")}
                className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600/80 hover:bg-violet-500 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50 transition"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {aiLoading ? "Analyzing..." : "Explain Finding"}
              </button>
              <button
                type="button"
                disabled={aiLoading}
                onClick={() => runAI("false_positive")}
                className="rounded-lg border border-slate-700 bg-slate-800/80 hover:bg-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 disabled:opacity-50 transition"
              >
                False-Positive Check
              </button>
              <button
                type="button"
                disabled={aiLoading}
                onClick={() => runAI("remediate")}
                className="rounded-lg border border-slate-700 bg-slate-800/80 hover:bg-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 disabled:opacity-50 transition"
              >
                Secure Fix Guide
              </button>
            </div>

            {aiAnalysis && (
              <div className="space-y-3 pt-2 border-t border-slate-800 text-xs">
                <div>
                  <span className="font-semibold text-slate-200">Explanation: </span>
                  <span className="text-slate-300">{aiAnalysis.explanation}</span>
                </div>
                <div>
                  <span className="font-semibold text-slate-200">False Positive Risk: </span>
                  <span className="uppercase font-semibold text-violet-300">
                    {aiAnalysis.false_positive_likelihood}
                  </span>
                  <p className="mt-1 text-slate-400">{aiAnalysis.false_positive_reasoning}</p>
                </div>
                {aiAnalysis.remediation_steps.length > 0 && (
                  <div>
                    <div className="font-semibold text-slate-200 mb-1">Remediation Steps:</div>
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {aiAnalysis.remediation_steps.map((s, idx) => (
                        <li key={idx}>{s}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {aiAnalysis.secure_coding_alternative && (
                  <pre className="overflow-x-auto rounded-lg bg-[#050811] border border-slate-800 p-3 font-mono text-[11px] text-blue-200">
                    {aiAnalysis.secure_coding_alternative}
                  </pre>
                )}
                <p className="text-[11px] text-slate-400 italic">
                  {aiAnalysis.sanitized_data_notice} {aiAnalysis.verification_disclaimer}
                </p>
              </div>
            )}
          </div>

          {/* Suppression Form */}
          <form
            onSubmit={handleSuppress}
            className="rounded-xl border border-slate-800 bg-[#0b1222] p-4 space-y-3"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <EyeOff className="h-4 w-4 text-slate-400" />
              {finding.is_suppressed ? "Update Suppression Reason" : "Suppress Finding"}
            </div>
            {finding.suppression_reason && (
              <p className="text-xs text-amber-300">
                Current reason: {finding.suppression_reason}
              </p>
            )}
            <textarea
              rows={2}
              value={suppressReason}
              onChange={(e) => setSuppressReason(e.target.value)}
              placeholder="Required audit reason (e.g., Synthetic test token rotated; tracked in vault)..."
              className="w-full rounded-lg border border-slate-700 bg-[#050811] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={suppressing}
              className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-100 disabled:opacity-50 transition"
            >
              {suppressing ? "Saving..." : "Record Suppression"}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
