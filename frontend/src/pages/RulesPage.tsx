import React, { useEffect, useState } from "react";
import { Search, SlidersHorizontal } from "lucide-react";
import { api } from "../services/api";
import type { DetectionRule } from "../types/api";
import { SeverityBadge } from "../components/SeverityBadge";
import { ErrorState, LoadingSkeleton } from "../components/States";
import { useToast } from "../hooks/useToast";

export const RulesPage: React.FC = () => {
  const { pushToast } = useToast();
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadRules = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getRules();
      setRules(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load rules");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const handleToggle = async (rule: DetectionRule) => {
    try {
      const updated = await api.toggleRule(rule.rule_id, !rule.enabled);
      setRules((prev) =>
        prev.map((r) => (r.rule_id === updated.rule_id ? updated : r))
      );
      pushToast(
        `${updated.rule_id} ${updated.enabled ? "enabled" : "disabled"}.`,
        "success"
      );
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Failed to update rule",
        "error"
      );
    }
  };

  const filtered = rules.filter((r) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      r.rule_id.toLowerCase().includes(q) ||
      r.name.toLowerCase().includes(q) ||
      r.category.toLowerCase().includes(q)
    );
  });

  if (loading) return <LoadingSkeleton rows={6} />;
  if (error) return <ErrorState message={error} onRetry={loadRules} />;

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-slate-300">
          <SlidersHorizontal className="h-4 w-4 text-blue-400" />
          <span>{rules.filter((r) => r.enabled).length} of {rules.length} rules active</span>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter rules by ID, name, or category..."
            className="w-full rounded-xl border border-slate-700 bg-[#060a14] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {filtered.map((rule) => (
          <div
            key={rule.rule_id}
            className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-4 flex flex-col justify-between gap-3"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-blue-400">
                    {rule.rule_id}
                  </span>
                  <SeverityBadge severity={rule.severity} />
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">{rule.name}</h3>
                <p className="mt-1 text-xs text-slate-400">{rule.description}</p>
              </div>
              <button
                type="button"
                onClick={() => handleToggle(rule)}
                aria-label={`Toggle ${rule.rule_id}`}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors ${
                  rule.enabled
                    ? "bg-blue-600 border-blue-500"
                    : "bg-slate-800 border-slate-700"
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                    rule.enabled ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
            <div className="flex items-center justify-between text-[11px] text-slate-400 border-t border-slate-800/60 pt-2.5">
              <span>Category: {rule.category}</span>
              <span>Confidence: {rule.default_confidence.replace("_", " ")}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
