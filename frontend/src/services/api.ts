import type {
  AIFindingAnalysis,
  AIQuestionAnswer,
  AIScanSummary,
  DetectionRule,
  Finding,
  HealthResponse,
  OverviewMetrics,
  RepositoryItem,
  SafeSettings,
  ScanDetail,
  ScanListItem,
  ScanMode,
  WorkspaceBrowseResponse,
} from "../types/api";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body?.detail) {
        detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }

  return response.json() as Promise<T>;
}

export const api = {
  getHealth: () => request<HealthResponse>("/api/health"),
  getOverview: () => request<OverviewMetrics>("/api/overview"),
  getRepositories: () =>
    request<{ items: RepositoryItem[]; total: number }>("/api/repositories"),
  browseWorkspace: (path = ".") =>
    request<WorkspaceBrowseResponse>(
      `/api/workspace/browse?path=${encodeURIComponent(path)}`
    ),
  startScan: (payload: {
    target_path: string;
    scan_mode: ScanMode;
    ai_enabled?: boolean;
    max_commits?: number;
  }) =>
    request<{ scan_id: string; target_path: string; scan_mode: string; status: string }>(
      "/api/scans",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  listScans: (limit = 30, offset = 0) =>
    request<{ items: ScanListItem[]; total: number }>(
      `/api/scans?limit=${limit}&offset=${offset}`
    ),
  getScan: (scanId: string) => request<ScanDetail>(`/api/scans/${scanId}`),
  cancelScan: (scanId: string) =>
    request<{ scan_id: string; status: string; cancelled: boolean }>(
      `/api/scans/${scanId}/cancel`,
      { method: "POST" }
    ),
  listFindings: (params: Record<string, string | number | boolean | undefined>) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, val]) => {
      if (val !== undefined && val !== "") {
        query.set(key, String(val));
      }
    });
    return request<{ items: Finding[]; total: number; limit: number; offset: number }>(
      `/api/findings?${query.toString()}`
    );
  },
  getFinding: (findingId: string) =>
    request<Finding>(`/api/findings/${findingId}`),
  analyzeFinding: (
    findingId: string,
    mode: "explain" | "false_positive" | "remediate"
  ) =>
    request<{ finding_id: string; mode: string; analysis: AIFindingAnalysis }>(
      `/api/findings/${findingId}/analyze`,
      { method: "POST", body: JSON.stringify({ mode }) }
    ),
  suppressFinding: (findingId: string, reason: string) =>
    request<Finding>(`/api/findings/${findingId}/suppress`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  summarizeScanAI: (scanId: string) =>
    request<AIScanSummary>(`/api/scans/${scanId}/summarize`, {
      method: "POST",
    }),
  askScanAI: (scanId: string, question: string) =>
    request<AIQuestionAnswer>(`/api/scans/${scanId}/ask`, {
      method: "POST",
      body: JSON.stringify({ question }),
    }),
  previewReport: async (scanId: string, format: "json" | "html" | "sarif") => {
    const res = await fetch(`/api/reports/${scanId}?format=${format}`);
    if (!res.ok) throw new Error(`Failed to load ${format.toUpperCase()} report`);
    return res.text();
  },
  downloadReportUrl: (scanId: string, format: "json" | "html" | "sarif") =>
    `/api/reports/${scanId}?format=${format}&download=true`,
  getRules: () =>
    request<{ items: DetectionRule[]; total: number }>("/api/rules"),
  toggleRule: (ruleId: string, enabled: boolean) =>
    request<DetectionRule>(`/api/rules/${ruleId}`, {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    }),
  getSettings: () => request<SafeSettings>("/api/settings"),
  updateSettings: (payload: Partial<SafeSettings>) =>
    request<SafeSettings>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
};
