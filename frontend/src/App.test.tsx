import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";

const mockHealth = {
  status: "healthy",
  service: "SecretGuard",
  version: "1.0.0",
  platform: {
    os_family: "termux",
    system: "Android",
    machine: "aarch64",
    python_version: "3.14.10",
  },
  ai_enabled: false,
  ai_configured: false,
  total_scans: 1,
  workspace_root: "/workspace/SecretGuard",
};

const mockOverviewPopulated = {
  total_scans: 1,
  total_findings: 1,
  critical_findings: 1,
  high_findings: 0,
  monitored_repositories: 1,
  severity_distribution: [
    { name: "Critical", value: 1 },
    { name: "High", value: 0 },
    { name: "Medium", value: 0 },
    { name: "Low", value: 0 },
    { name: "Info", value: 0 },
  ],
  recent_scans: [
    {
      scan_id: "scan123",
      target_path: "/workspace/demo-app",
      scan_mode: "directory",
      status: "completed",
      total_findings: 1,
      critical_count: 1,
      high_count: 0,
      duration_ms: 42,
      started_at: new Date().toISOString(),
    },
  ],
};

const mockFinding = {
  finding_id: "fnd001",
  scan_id: "scan123",
  rule_id: "SG-CLOUD-001",
  rule_name: "AWS Access Key ID",
  category: "cloud_credentials",
  file_path: "src/config.py",
  line_number: 12,
  column_start: 10,
  column_end: 30,
  masked_evidence: "AKIA********MPLE",
  masked_line: 'AWS_KEY = "AKIA********MPLE"',
  fingerprint: "a".repeat(64),
  severity: "critical",
  confidence: "very_high",
  risk_score: 95,
  confidence_score: 95,
  entropy: 4.1,
  detection_method: "pattern",
  remediation: "Rotate IAM key immediately.",
  doc_ref: "https://docs.aws.amazon.com/",
  context_tags: ["ACCESS_KEY", "ASSIGNMENT"],
  commit_hash: null,
  commit_author: null,
  commit_date: null,
  first_seen: new Date().toISOString(),
  still_present: true,
  ai_status: "not_analyzed",
  is_suppressed: false,
  suppression_reason: null,
};

const mockSettings = {
  env: "development",
  log_level: "INFO",
  host: "127.0.0.1",
  port: 8000,
  workspace_root: "",
  max_file_size_bytes: 1048576,
  entropy_threshold: 4.5,
  min_entropy_length: 20,
  max_workers: 4,
  max_git_commits: 200,
  default_report_format: "json",
  custom_exclusions: [],
  disabled_rules: [],
  pre_commit_enabled: false,
  ai_enabled: false,
  ai_provider: "openai_compatible",
  ai_base_url: "https://openrouter.ai/api/v1",
  ai_model: "openai/gpt-4o-mini",
  ai_timeout: 30,
  ai_max_tokens: 1200,
  privacy_redact_lines: true,
  privacy_disclose_ai: true,
  ai_api_key_configured: false,
  api_token_configured: false,
};

function installStandardFetchMock() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";

    if (url.includes("/api/health")) {
      return new Response(JSON.stringify(mockHealth), { status: 200 });
    }
    if (url.includes("/api/overview")) {
      return new Response(JSON.stringify(mockOverviewPopulated), { status: 200 });
    }
    if (url.includes("/api/workspace/browse")) {
      return new Response(
        JSON.stringify({
          workspace_root: "/workspace",
          current_path: ".",
          parent_path: ".",
          directories: [{ name: "demo-app", path: "demo-app", is_git_repo: true }],
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/findings/fnd001/suppress") && method === "POST") {
      return new Response(
        JSON.stringify({
          ...mockFinding,
          is_suppressed: true,
          suppression_reason: "Rotated synthetic test fixture",
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/findings")) {
      return new Response(
        JSON.stringify({ items: [mockFinding], total: 1, limit: 20, offset: 0 }),
        { status: 200 }
      );
    }
    if (url.includes("/api/repositories")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: 1,
              name: "demo-app",
              path: "/workspace/demo-app",
              is_git_repo: true,
              default_branch: "main",
              scan_count: 1,
              latest_findings: 1,
              latest_critical: 1,
              last_scanned_at: new Date().toISOString(),
            },
          ],
          total: 1,
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/scans")) {
      return new Response(
        JSON.stringify({ items: mockOverviewPopulated.recent_scans, total: 1 }),
        { status: 200 }
      );
    }
    if (url.includes("/api/reports/scan123")) {
      return new Response('{"tool":{"name":"SecretGuard"}}', { status: 200 });
    }
    if (url.includes("/api/rules/SG-CLOUD-001") && method === "PUT") {
      return new Response(
        JSON.stringify({
          rule_id: "SG-CLOUD-001",
          name: "AWS Access Key ID",
          description: "Detects AWS keys",
          severity: "high",
          default_confidence: "very_high",
          category: "cloud_credentials",
          remediation: "Rotate",
          doc_ref: "",
          enabled: false,
          has_strong_prefix: true,
          tags: ["aws"],
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/rules")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              rule_id: "SG-CLOUD-001",
              name: "AWS Access Key ID",
              description: "Detects AWS keys",
              severity: "high",
              default_confidence: "very_high",
              category: "cloud_credentials",
              remediation: "Rotate",
              doc_ref: "",
              enabled: true,
              has_strong_prefix: true,
              tags: ["aws"],
            },
          ],
          total: 1,
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/settings")) {
      return new Response(JSON.stringify(mockSettings), { status: 200 });
    }
    return new Response("{}", { status: 200 });
  });
}

describe("SecretGuard Dashboard", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state when no scans exist", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/api/health")) {
        return new Response(JSON.stringify({ ...mockHealth, total_scans: 0 }), {
          status: 200,
        });
      }
      if (url.includes("/api/overview")) {
        return new Response(
          JSON.stringify({
            total_scans: 0,
            total_findings: 0,
            critical_findings: 0,
            high_findings: 0,
            monitored_repositories: 0,
            severity_distribution: [],
            recent_scans: [],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    });

    render(<App />);
    await waitFor(() =>
      expect(screen.getByText(/No Security Scans Recorded Yet/i)).toBeInTheDocument()
    );
  });

  it("renders error state when backend fails", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Backend unreachable"));
    render(<App />);
    await waitFor(() =>
      expect(screen.getByText(/Backend unreachable/i)).toBeInTheDocument()
    );
  });

  it("navigates all dashboard views, opens finding drawer, suppresses, and saves settings", async () => {
    const fetchSpy = installStandardFetchMock();
    render(<App />);

    await waitFor(() =>
      expect(screen.getByText("Severity Distribution")).toBeInTheDocument()
    );

    // Scan Center
    fireEvent.click(screen.getByText("Scan Center"));
    await waitFor(() =>
      expect(screen.getByText("Target Directory")).toBeInTheDocument()
    );
    expect(screen.getByText("demo-app")).toBeInTheDocument();

    // Findings Explorer + Detail Drawer + Suppression
    fireEvent.click(screen.getAllByText("Findings")[0]);
    await waitFor(() =>
      expect(screen.getByText("AWS Access Key ID")).toBeInTheDocument()
    );
    fireEvent.click(screen.getByText("AKIA********MPLE"));
    await waitFor(() =>
      expect(screen.getByText(/Masked Evidence Preview/i)).toBeInTheDocument()
    );
    const reasonBox = screen.getByPlaceholderText(/Required audit reason/i);
    fireEvent.change(reasonBox, { target: { value: "Rotated synthetic test fixture" } });
    fireEvent.click(screen.getByText("Record Suppression"));
    await waitFor(() =>
      expect(screen.getByText(/Finding suppressed with audit reason recorded/i)).toBeInTheDocument()
    );

    // Repositories
    fireEvent.click(screen.getByText("Repositories"));
    await waitFor(() => expect(screen.getByText("demo-app")).toBeInTheDocument());

    // AI Intelligence
    fireEvent.click(screen.getByText("AI Intelligence"));
    await waitFor(() =>
      expect(screen.getByText(/Strict Sanitized-Data AI Boundary/i)).toBeInTheDocument()
    );

    // Reports
    fireEvent.click(screen.getAllByText("Reports")[0]);
    await waitFor(() =>
      expect(screen.getByText(/Download JSON Report/i)).toBeInTheDocument()
    );

    // Detection Rules + Toggle
    fireEvent.click(screen.getByText("Detection Rules"));
    await waitFor(() =>
      expect(screen.getByText("SG-CLOUD-001")).toBeInTheDocument()
    );
    fireEvent.click(screen.getByLabelText("Toggle SG-CLOUD-001"));
    await waitFor(() =>
      expect(screen.getByText(/SG-CLOUD-001 disabled/i)).toBeInTheDocument()
    );

    // Settings + Save
    fireEvent.click(screen.getByText("Settings"));
    await waitFor(() =>
      expect(screen.getByText(/AI_API_KEY Not Set in .env/i)).toBeInTheDocument()
    );
    fireEvent.click(screen.getByText("Save Configuration"));
    await waitFor(() =>
      expect(fetchSpy).toHaveBeenCalledWith(
        "/api/settings",
        expect.objectContaining({ method: "PUT" })
      )
    );
  });
});
