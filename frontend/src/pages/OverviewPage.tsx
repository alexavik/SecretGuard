import React from "react";
import {
  Activity,
  AlertOctagon,
  FolderGit2,
  Radar,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OverviewMetrics } from "../types/api";
import { formatRelativeTime, shortPath } from "../utils/format";
import { EmptyState, ErrorState, LoadingSkeleton } from "../components/States";
import type { NavKey } from "../layouts/DashboardLayout";

interface Props {
  data: OverviewMetrics | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onNavigate: (tab: NavKey) => void;
  onSelectScan: (scanId: string) => void;
}

const CHART_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#38bdf8",
  Info: "#64748b",
};

export const OverviewPage: React.FC<Props> = ({
  data,
  loading,
  error,
  onRetry,
  onNavigate,
  onSelectScan,
}) => {
  if (loading) return <LoadingSkeleton rows={5} />;
  if (error) return <ErrorState message={error} onRetry={onRetry} />;
  if (!data || data.total_scans === 0) {
    return (
      <EmptyState
        icon={<ScanSearch className="h-6 w-6" />}
        title="No Security Scans Recorded Yet"
        description="Run your first local-first scan from the Scan Center or CLI (`secretguard scan .`) to inspect findings, risk distribution, and repository posture."
        action={
          <button
            type="button"
            onClick={() => onNavigate("scan")}
            className="inline-flex items-center gap-2 rounded-xl bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white transition"
          >
            <Radar className="h-4 w-4" />
            Launch First Scan
          </button>
        }
      />
    );
  }

  const trendData = [...data.recent_scans]
    .reverse()
    .map((s, idx) => ({
      label: `#${idx + 1}`,
      findings: s.total_findings,
      critical: s.critical_count,
      high: s.high_count,
    }));

  const cards = [
    {
      label: "Total Scans",
      value: data.total_scans,
      sub: "Recorded executions",
      icon: Activity,
      tone: "text-blue-400 bg-blue-500/10 border-blue-500/20",
    },
    {
      label: "Total Findings",
      value: data.total_findings,
      sub: "Sanitized detections",
      icon: ShieldAlert,
      tone: "text-violet-400 bg-violet-500/10 border-violet-500/20",
    },
    {
      label: "Critical & High",
      value: data.critical_findings + data.high_findings,
      sub: `${data.critical_findings} critical · ${data.high_findings} high`,
      icon: AlertOctagon,
      tone: "text-red-400 bg-red-500/10 border-red-500/20",
    },
    {
      label: "Monitored Repos",
      value: data.monitored_repositories,
      sub: "Tracked targets",
      icon: FolderGit2,
      tone: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="group rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 hover:border-blue-500/30 transition-all"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{card.label}</span>
                <div className={`rounded-xl border p-2 ${card.tone}`}>
                  <Icon className="h-4 w-4" />
                </div>
              </div>
              <div className="mt-3 text-2xl sm:text-3xl font-bold tracking-tight text-white">
                {card.value}
              </div>
              <div className="mt-1 text-[11px] text-slate-400">{card.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Severity Distribution</h2>
              <p className="text-xs text-slate-400">Deterministic findings by impact level</p>
            </div>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={12} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b1222",
                    borderColor: "#1e293b",
                    borderRadius: "10px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="value" radius={[8, 8, 0, 0]}>
                  {data.severity_distribution.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={CHART_COLORS[entry.name] ?? "#3b82f6"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Finding Trends</h2>
              <p className="text-xs text-slate-400">Findings detected across recent scans</p>
            </div>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendData}>
                <defs>
                  <linearGradient id="sgTrend" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={12} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b1222",
                    borderColor: "#1e293b",
                    borderRadius: "10px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  stroke="#3b82f6"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#sgTrend)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Scans Table */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-white">Recent Scan History</h2>
            <p className="text-xs text-slate-400">Select a scan to inspect findings or export reports</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("findings")}
            className="text-xs font-medium text-blue-400 hover:text-blue-300"
          >
            View All Findings →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#080d1a] text-slate-400 uppercase text-[11px]">
              <tr>
                <th className="px-5 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Mode</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Findings</th>
                <th className="px-4 py-3 font-medium">Critical</th>
                <th className="px-4 py-3 font-medium">Duration</th>
                <th className="px-5 py-3 font-medium text-right">When</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {data.recent_scans.map((scan) => (
                <tr
                  key={scan.scan_id}
                  onClick={() => onSelectScan(scan.scan_id)}
                  className="cursor-pointer hover:bg-slate-800/35 transition"
                >
                  <td className="px-5 py-3.5 font-mono text-slate-200">
                    {shortPath(scan.target_path)}
                  </td>
                  <td className="px-4 py-3.5 text-slate-300">{scan.scan_mode}</td>
                  <td className="px-4 py-3.5">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        scan.status === "completed"
                          ? "bg-emerald-500/15 text-emerald-300"
                          : scan.status === "cancelled"
                          ? "bg-amber-500/15 text-amber-300"
                          : "bg-blue-500/15 text-blue-300"
                      }`}
                    >
                      {scan.status}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 font-semibold text-white">{scan.total_findings}</td>
                  <td className="px-4 py-3.5 font-semibold text-red-400">{scan.critical_count}</td>
                  <td className="px-4 py-3.5 text-slate-400">{scan.duration_ms} ms</td>
                  <td className="px-5 py-3.5 text-right text-slate-400">
                    {formatRelativeTime(scan.started_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
