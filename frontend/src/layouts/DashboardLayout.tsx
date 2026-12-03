import React, { useState } from "react";
import {
  Activity,
  Bell,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileSpreadsheet,
  FolderGit2,
  LayoutDashboard,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from "lucide-react";
import type { HealthResponse } from "../types/api";

export type NavKey =
  | "overview"
  | "scan"
  | "findings"
  | "repositories"
  | "ai"
  | "reports"
  | "rules"
  | "settings";

interface NavItem {
  key: NavKey;
  label: string;
  shortLabel: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const NAV_ITEMS: NavItem[] = [
  { key: "overview", label: "Overview", shortLabel: "Home", icon: LayoutDashboard },
  { key: "scan", label: "Scan Center", shortLabel: "Scan", icon: Radar },
  { key: "findings", label: "Findings", shortLabel: "Findings", icon: ShieldAlert },
  { key: "repositories", label: "Repositories", shortLabel: "Repos", icon: FolderGit2 },
  { key: "ai", label: "AI Intelligence", shortLabel: "AI", icon: Bot },
  { key: "reports", label: "Reports", shortLabel: "Reports", icon: FileSpreadsheet },
  { key: "rules", label: "Detection Rules", shortLabel: "Rules", icon: SlidersHorizontal },
  { key: "settings", label: "Settings", shortLabel: "Settings", icon: Settings },
];

interface Props {
  activeTab: NavKey;
  onSelectTab: (tab: NavKey) => void;
  health: HealthResponse | null;
  activeScanRunning: boolean;
  notifications: string[];
  children: React.ReactNode;
}

export const DashboardLayout: React.FC<Props> = ({
  activeTab,
  onSelectTab,
  health,
  activeScanRunning,
  notifications,
  children,
}) => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);

  const renderNavButtons = (isMobile = false) =>
    NAV_ITEMS.map((item) => {
      const Icon = item.icon;
      const active = activeTab === item.key;
      return (
        <button
          key={item.key}
          type="button"
          onClick={() => {
            onSelectTab(item.key);
            if (isMobile) setMobileMenuOpen(false);
          }}
          className={`group flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-all ${
            active
              ? "bg-blue-600/15 text-blue-300 border border-blue-500/30 shadow-sm"
              : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-100 border border-transparent"
          }`}
        >
          <Icon
            className={`h-4 w-4 shrink-0 ${
              active ? "text-blue-400" : "text-slate-400 group-hover:text-slate-200"
            }`}
          />
          {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
        </button>
      );
    });

  return (
    <div className="min-h-screen bg-[#050811] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden md:flex flex-col border-r border-slate-800/80 bg-[#080d1a] transition-all duration-200 shrink-0 ${
          collapsed ? "w-[74px]" : "w-64"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500 to-violet-600 shadow-lg shadow-blue-950/50">
              <Shield className="h-5 w-5 text-white" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="text-sm font-bold tracking-tight text-white">SecretGuard</div>
                <div className="text-[10px] font-medium uppercase tracking-widest text-blue-400">
                  Security Platform
                </div>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Toggle sidebar"
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3 overflow-y-auto">{renderNavButtons(false)}</nav>

        {!collapsed && (
          <div className="m-3 rounded-xl border border-slate-800/80 bg-[#0b1222] p-3 text-xs">
            <div className="flex items-center justify-between text-slate-300 font-medium">
              <span>Local-First Engine</span>
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              {health?.platform
                ? `${health.platform.os_family} · ${health.platform.machine}`
                : "Offline-ready scanner"}
            </p>
          </div>
        )}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden bg-black/70 backdrop-blur-sm">
          <div className="w-72 bg-[#080d1a] border-r border-slate-800 flex flex-col h-full">
            <div className="flex h-14 items-center justify-between border-b border-slate-800 px-4">
              <div className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-blue-400" />
                <span className="font-bold text-white">SecretGuard</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">{renderNavButtons(true)}</nav>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Topbar */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-slate-800/80 bg-[#070c17]/90 px-4 sm:px-6 backdrop-blur-md">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="md:hidden rounded-lg border border-slate-800 p-2 text-slate-300"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-sm sm:text-base font-semibold text-white truncate">
                {NAV_ITEMS.find((i) => i.key === activeTab)?.label ?? "SecretGuard"}
              </h1>
              {health?.workspace_root && (
                <p className="hidden sm:block text-[11px] font-mono text-slate-400 truncate max-w-md">
                  Workspace: {health.workspace_root}
                </p>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {/* Scan status pill */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                activeScanRunning
                  ? "border-blue-500/40 bg-blue-500/15 text-blue-300"
                  : "border-slate-800 bg-[#0c1426] text-slate-300"
              }`}
            >
              <Activity
                className={`h-3.5 w-3.5 ${
                  activeScanRunning ? "text-blue-400 animate-spin" : "text-emerald-400"
                }`}
              />
              <span className="hidden sm:inline">
                {activeScanRunning ? "Scan Running" : "Engine Ready"}
              </span>
            </div>

            {/* AI Pill */}
            <div className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-slate-800 bg-[#0c1426] px-3 py-1 text-xs text-slate-300">
              <Bot className={`h-3.5 w-3.5 ${health?.ai_enabled ? "text-violet-400" : "text-slate-500"}`} />
              <span>{health?.ai_enabled ? "AI Enabled" : "AI Offline"}</span>
            </div>

            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                className="relative rounded-xl border border-slate-800 bg-[#0c1426] p-2 text-slate-300 hover:border-slate-700 hover:text-white transition"
                aria-label="Notifications"
              >
                <Bell className="h-4 w-4" />
                {notifications.length > 0 && (
                  <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-blue-500" />
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-72 rounded-xl border border-slate-800 bg-[#0b1222] p-3 shadow-2xl z-40">
                  <div className="text-xs font-semibold text-slate-200 mb-2">
                    Recent Activity
                  </div>
                  {notifications.length === 0 ? (
                    <p className="text-xs text-slate-400">No recent notifications.</p>
                  ) : (
                    <ul className="space-y-2 max-h-56 overflow-y-auto">
                      {notifications.map((n, i) => (
                        <li
                          key={i}
                          className="rounded-lg border border-slate-800/80 bg-[#070b16] p-2 text-[11px] text-slate-300"
                        >
                          {n}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => onSelectTab("scan")}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 hover:bg-blue-500 px-3 py-1.5 text-xs font-semibold text-white shadow-md shadow-blue-950/60 transition"
            >
              <Radar className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">New Scan</span>
            </button>
          </div>
        </header>

        {/* Page Container */}
        <main className="flex-1 p-4 sm:p-6 pb-24 md:pb-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>

        {/* Mobile Bottom Quick Nav */}
        <nav className="fixed bottom-0 inset-x-0 z-30 flex md:hidden items-center justify-around border-t border-slate-800/90 bg-[#080d1a]/95 backdrop-blur-md py-1.5 px-1">
          {NAV_ITEMS.slice(0, 5).map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.key;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onSelectTab(item.key)}
                className={`flex flex-col items-center gap-0.5 rounded-lg px-2.5 py-1 text-[10px] font-medium ${
                  active ? "text-blue-400" : "text-slate-400"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{item.shortLabel}</span>
              </button>
            );
          })}
        </nav>
      </div>
    </div>
  );
};
