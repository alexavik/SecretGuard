import React, { useEffect, useState } from "react";
import { DashboardLayout, type NavKey } from "./layouts/DashboardLayout";
import { OverviewPage } from "./pages/OverviewPage";
import { ScanCenterPage } from "./pages/ScanCenterPage";
import { FindingsPage } from "./pages/FindingsPage";
import { RepositoriesPage } from "./pages/RepositoriesPage";
import { AIIntelligencePage } from "./pages/AIIntelligencePage";
import { ReportsPage } from "./pages/ReportsPage";
import { RulesPage } from "./pages/RulesPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ToastProvider } from "./hooks/useToast";
import { api } from "./services/api";
import type { HealthResponse, OverviewMetrics, ScanDetail } from "./types/api";

const DashboardApp: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavKey>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewMetrics | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [selectedScanId, setSelectedScanId] = useState<string | undefined>(undefined);
  const [activeScanRunning, setActiveScanRunning] = useState(false);
  const [notifications, setNotifications] = useState<string[]>([]);

  const refreshCore = async () => {
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const [h, ov] = await Promise.all([api.getHealth(), api.getOverview()]);
      setHealth(h);
      setOverview(ov);
    } catch (err) {
      setOverviewError(
        err instanceof Error ? err.message : "Unable to connect to SecretGuard API"
      );
    } finally {
      setOverviewLoading(false);
    }
  };

  useEffect(() => {
    refreshCore();
  }, []);

  const handleScanStarted = (scanId: string) => {
    setActiveScanRunning(true);
    setNotifications((prev) => [`Scan ${scanId} started.`, ...prev].slice(0, 10));
  };

  const handleScanCompleted = (scan: ScanDetail) => {
    setActiveScanRunning(false);
    setNotifications((prev) =>
      [
        `Scan ${scan.scan_id} ${scan.status}: ${scan.summary.total_findings} finding(s).`,
        ...prev,
      ].slice(0, 10)
    );
    refreshCore();
  };

  return (
    <DashboardLayout
      activeTab={activeTab}
      onSelectTab={(tab) => {
        if (tab !== "findings") setSelectedScanId(undefined);
        setActiveTab(tab);
      }}
      health={health}
      activeScanRunning={activeScanRunning}
      notifications={notifications}
    >
      {activeTab === "overview" && (
        <OverviewPage
          data={overview}
          loading={overviewLoading}
          error={overviewError}
          onRetry={refreshCore}
          onNavigate={setActiveTab}
          onSelectScan={(id) => {
            setSelectedScanId(id);
            setActiveTab("findings");
          }}
        />
      )}
      {activeTab === "scan" && (
        <ScanCenterPage
          onScanStarted={handleScanStarted}
          onScanCompleted={handleScanCompleted}
          onOpenFindingsForScan={(id) => {
            setSelectedScanId(id);
            setActiveTab("findings");
          }}
        />
      )}
      {activeTab === "findings" && <FindingsPage initialScanId={selectedScanId} />}
      {activeTab === "repositories" && <RepositoriesPage onNavigate={setActiveTab} />}
      {activeTab === "ai" && <AIIntelligencePage />}
      {activeTab === "reports" && <ReportsPage />}
      {activeTab === "rules" && <RulesPage />}
      {activeTab === "settings" && <SettingsPage onSettingsSaved={refreshCore} />}
    </DashboardLayout>
  );
};

export function App() {
  return (
    <ToastProvider>
      <DashboardApp />
    </ToastProvider>
  );
}

export default App;
