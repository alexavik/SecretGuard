import React, { useEffect, useState } from "react";
import { Bot, Lock, Save, Sliders } from "lucide-react";
import { api } from "../services/api";
import type { SafeSettings } from "../types/api";
import { ErrorState, LoadingSkeleton } from "../components/States";
import { useToast } from "../hooks/useToast";

interface Props {
  onSettingsSaved: () => void;
}

export const SettingsPage: React.FC<Props> = ({ onSettingsSaved }) => {
  const { pushToast } = useToast();
  const [settings, setSettings] = useState<SafeSettings | null>(null);
  const [exclusionsText, setExclusionsText] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getSettings();
      setSettings(res);
      setExclusionsText(res.custom_exclusions.join(", "));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load settings");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setSaving(true);
    try {
      const updated = await api.updateSettings({
        ai_enabled: settings.ai_enabled,
        ai_provider: settings.ai_provider,
        ai_base_url: settings.ai_base_url,
        ai_model: settings.ai_model,
        ai_timeout: settings.ai_timeout,
        ai_max_tokens: settings.ai_max_tokens,
        max_file_size_bytes: settings.max_file_size_bytes,
        entropy_threshold: settings.entropy_threshold,
        min_entropy_length: settings.min_entropy_length,
        default_report_format: settings.default_report_format,
        custom_exclusions: exclusionsText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        privacy_redact_lines: settings.privacy_redact_lines,
        privacy_disclose_ai: settings.privacy_disclose_ai,
      });
      setSettings(updated);
      onSettingsSaved();
      pushToast("Settings saved securely (API keys remain server-side only).", "success");
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : "Failed to save settings",
        "error"
      );
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <LoadingSkeleton rows={5} />;
  if (error || !settings) return <ErrorState message={error || "Unavailable"} onRetry={load} />;

  return (
    <form onSubmit={handleSave} className="space-y-6 max-w-4xl">
      {/* AI Configuration */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bot className="h-4 w-4 text-violet-400" />
            <h2 className="text-sm font-semibold text-white">AI Intelligence Provider</h2>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
              settings.ai_api_key_configured
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : "border-slate-700 bg-slate-800 text-slate-300"
            }`}
          >
            {settings.ai_api_key_configured
              ? "Server AI_API_KEY Configured"
              : "AI_API_KEY Not Set in .env"}
          </span>
        </div>

        <label className="inline-flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={settings.ai_enabled}
            onChange={(e) =>
              setSettings({ ...settings, ai_enabled: e.target.checked })
            }
            className="rounded border-slate-600 bg-slate-900 text-violet-500"
          />
          <span>Enable optional AI contextual analysis</span>
        </label>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Provider Type</label>
            <select
              value={settings.ai_provider}
              onChange={(e) =>
                setSettings({ ...settings, ai_provider: e.target.value })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            >
              <option value="openai_compatible">OpenAI-Compatible</option>
              <option value="openrouter">OpenRouter</option>
              <option value="self_hosted">Self-Hosted (Ollama / vLLM)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Model Identifier</label>
            <input
              type="text"
              value={settings.ai_model}
              onChange={(e) =>
                setSettings({ ...settings, ai_model: e.target.value })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block text-slate-400 mb-1">API Base URL</label>
            <input
              type="url"
              value={settings.ai_base_url}
              onChange={(e) =>
                setSettings({ ...settings, ai_base_url: e.target.value })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100 font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Request Timeout (sec)</label>
            <input
              type="number"
              min={5}
              max={180}
              value={settings.ai_timeout}
              onChange={(e) =>
                setSettings({ ...settings, ai_timeout: Number(e.target.value) || 30 })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Max Response Tokens</label>
            <input
              type="number"
              min={100}
              max={8000}
              value={settings.ai_max_tokens}
              onChange={(e) =>
                setSettings({ ...settings, ai_max_tokens: Number(e.target.value) || 1200 })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
        </div>
        <p className="text-[11px] text-slate-400">
          For security, <code>AI_API_KEY</code> is configured solely via environment variables or <code>.env</code> and is never stored in SQLite or returned to the browser.
        </p>
      </div>

      {/* Scanner Thresholds */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Sliders className="h-4 w-4 text-blue-400" />
          <h2 className="text-sm font-semibold text-white">Scanner & Entropy Configuration</h2>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Entropy Threshold</label>
            <input
              type="number"
              step="0.1"
              min={2.0}
              max={7.0}
              value={settings.entropy_threshold}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  entropy_threshold: Number(e.target.value) || 4.5,
                })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Min Token Length</label>
            <input
              type="number"
              min={8}
              max={128}
              value={settings.min_entropy_length}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  min_entropy_length: Number(e.target.value) || 20,
                })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Max File Size (bytes)</label>
            <input
              type="number"
              min={1024}
              max={52428800}
              value={settings.max_file_size_bytes}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  max_file_size_bytes: Number(e.target.value) || 1048576,
                })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Default Report Format</label>
            <select
              value={settings.default_report_format}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  default_report_format: e.target.value as "json" | "html" | "sarif",
                })
              }
              className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100"
            >
              <option value="json">JSON</option>
              <option value="html">HTML</option>
              <option value="sarif">SARIF</option>
            </select>
          </div>
        </div>

        <div className="text-xs">
          <label className="block text-slate-400 mb-1">
            Custom Scan Exclusions (comma-separated globs)
          </label>
          <input
            type="text"
            value={exclusionsText}
            onChange={(e) => setExclusionsText(e.target.value)}
            placeholder="e.g., *.snap, fixtures/, legacy_assets/"
            className="w-full rounded-xl border border-slate-700 bg-[#060a14] px-3 py-2 text-slate-100 font-mono"
          />
        </div>
      </div>

      {/* Privacy Controls */}
      <div className="rounded-2xl border border-slate-800/80 bg-[#0a101f] p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">Privacy Hardening</h2>
        </div>
        <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={settings.privacy_redact_lines}
            onChange={(e) =>
              setSettings({ ...settings, privacy_redact_lines: e.target.checked })
            }
            className="rounded border-slate-600 bg-slate-900 text-emerald-500"
          />
          <span>Always redact inline credentials in code previews and AI payloads</span>
        </label>
        <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
          <input
            type="checkbox"
            checked={settings.privacy_disclose_ai}
            onChange={(e) =>
              setSettings({ ...settings, privacy_disclose_ai: e.target.checked })
            }
            className="rounded border-slate-600 bg-slate-900 text-emerald-500"
          />
          <span>Show explicit sanitized-data notice on AI analysis outputs</span>
        </label>
      </div>

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 rounded-xl bg-blue-600 hover:bg-blue-500 px-5 py-2.5 text-xs font-semibold text-white shadow-lg shadow-blue-950/60 disabled:opacity-50 transition"
        >
          <Save className="h-4 w-4" />
          {saving ? "Saving..." : "Save Configuration"}
        </button>
      </div>
    </form>
  );
};
