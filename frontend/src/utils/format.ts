import type { Confidence, Severity } from "../types/api";

export const SEVERITY_META: Record<
  Severity,
  { label: string; badge: string; dot: string; color: string }
> = {
  critical: {
    label: "Critical",
    badge: "bg-red-500/15 text-red-400 border-red-500/30",
    dot: "bg-red-500",
    color: "#ef4444",
  },
  high: {
    label: "High",
    badge: "bg-orange-500/15 text-orange-400 border-orange-500/30",
    dot: "bg-orange-500",
    color: "#f97316",
  },
  medium: {
    label: "Medium",
    badge: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    dot: "bg-amber-400",
    color: "#eab308",
  },
  low: {
    label: "Low",
    badge: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    dot: "bg-sky-400",
    color: "#38bdf8",
  },
  informational: {
    label: "Info",
    badge: "bg-slate-500/15 text-slate-300 border-slate-500/30",
    dot: "bg-slate-400",
    color: "#94a3b8",
  },
};

export const CONFIDENCE_META: Record<Confidence, { label: string; tone: string }> = {
  very_high: { label: "Very High", tone: "text-emerald-400" },
  high: { label: "High", tone: "text-blue-400" },
  medium: { label: "Medium", tone: "text-amber-300" },
  low: { label: "Low", tone: "text-slate-400" },
};

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return "Just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return date.toLocaleDateString();
}

export function shortPath(path: string): string {
  const normalized = path.replace(/\\/g, "/");
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length <= 3) return normalized;
  return `…/${parts.slice(-2).join("/")}`;
}
