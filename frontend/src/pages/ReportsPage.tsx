import React, { useEffect, useState } from "react";
import { Download, FileCode2, FileSpreadsheet, Globe } from "lucide-react";
import { api } from "../services/api";
import type { ScanListItem } from "../types/api";
import { EmptyState, ErrorState, LoadingSkeleton } from "../components/States";
import { useToast } from "../hooks/useToast";

export const ReportsPage: React.FC = () => {
  const { pushToast } = useToast();
  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [format, setFormat] = useState<"json" | "html" | "sarif">("json");
  const [preview, setPreview] = useState("");
  const [loading, setLoading] = useState(true);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScans = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listScans(30, 0);
      setScans(res.items);
      if (res.items.length > 0) {
        setSelectedScanId(res.items[0].scan_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan list");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  useEffect(() => {
    if (!selectedScanId) return;
    let active = true;
    setPreviewLoading(true);
    api
      .previewReport(selectedScanId, format)
      .then((text) => {
        if (active) setPreview(text);
      })
      .catch((err) => {
        if (active) {
          pushToast(
            err instanceof Error ? err.message : "Failed to render report",
            "error"
          );
        }
      })
      .finally(() => {
        if (active) setPreviewLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedScanId, format]);

  if (loading) return <LoadingSkeleton rows={4} />;
  if (error) return <ErrorState message={error} onRetry={loadScans} />;
  if (scans.length === 0) {
    return (
      <EmptyState
        icon={<FileSpreadsheet className="h-6 w-6" />}
        title="No Reports Available Yet"
        description="Complete a scan to generate sanitized JSON, HTML, and SARIF 2.1.0 security reports."
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Select scan for report"
            value={selectedScanId}
            onChange={(e) => setSelectedScanId(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-xs text-slate-100"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.scan_id} · {s.scan_mode} ({s.total_findings} findings)
              </option>
            ))}
          </select>

          <div className="inline-flex rounded-xl border border-slate-800 bg-[#060a14] p-1">
            {(
              [
                { id: "json", label: "JSON", icon: FileCode2 },
                { id: "html", label: "HTML", icon: Globe },
                { id: "sarif", label: "SARIF", icon: FileSpreadsheet },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFormat(tab.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    format === tab.id
                      ? "bg-blue-600 text-white"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        <a
          href={api.downloadReportUrl(selectedScanId, format)}
          download
          className="inline-flex items-center gap-2 rounded-xl bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white transition"
        >
          <Download className="h-3.5 w-3.5" />
          Download {format.toUpperCase()} Report
        </a>
      </div>

      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3 flex items-center justify-between text-xs text-slate-400">
          <span>Sanitized Report Preview ({format.toUpperCase()})</span>
          <span>Masked evidence only</span>
        </div>
        {previewLoading ? (
          <div className="p-5">
            <LoadingSkeleton rows={5} />
          </div>
        ) : format === "html" ? (
          <iframe
            title="HTML Security Report Preview"
            sandbox=""
            srcDoc={preview}
            className="w-full h-[540px] bg-[#070b14]"
          />
        ) : (
          <pre className="max-h-[540px] overflow-auto p-5 font-mono text-[11px] leading-relaxed text-blue-100 bg-[#050811]">
            {preview}
          </pre>
        )}
      </div>
    </div>
  );
};
