"""Standalone dark-themed HTML security report generator with strict XSS escaping."""

from __future__ import annotations

import html

from secretguard import __app_name__, __version__
from secretguard.core.models import ScanResult, Severity


_SEV_COLORS = {
    Severity.CRITICAL.value: ("#ef4444", "rgba(239,68,68,0.14)"),
    Severity.HIGH.value: ("#f97316", "rgba(249,115,22,0.14)"),
    Severity.MEDIUM.value: ("#eab308", "rgba(234,179,8,0.14)"),
    Severity.LOW.value: ("#38bdf8", "rgba(56,189,248,0.14)"),
    Severity.INFORMATIONAL.value: ("#94a3b8", "rgba(148,163,184,0.14)"),
}


def generate_html_report(scan_result: ScanResult) -> str:
    """Generate a self-contained HTML security report with masked evidence only."""
    esc = html.escape
    summary = scan_result.summary

    severity_bars = []
    total = max(1, summary.total_findings)
    for sev_key in ("critical", "high", "medium", "low", "informational"):
        count = summary.by_severity.get(sev_key, 0)
        pct = round((count / total) * 100, 1) if summary.total_findings > 0 else 0
        fg, _ = _SEV_COLORS[sev_key]
        severity_bars.append(
            f"""
            <div class="sev-row">
              <span class="sev-label">{esc(sev_key.upper())}</span>
              <div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{fg}"></div></div>
              <span class="sev-count">{count}</span>
            </div>
            """
        )

    finding_rows = []
    for f in scan_result.findings:
        fg, bg = _SEV_COLORS.get(f.severity.value, ("#94a3b8", "rgba(148,163,184,0.14)"))
        status_badge = '<span class="badge suppressed">SUPPRESSED</span>' if f.is_suppressed else ""
        commit_info = (
            f"<div><strong>Commit:</strong> <code>{esc(f.commit_hash)}</code> ({esc(f.commit_author or '')})</div>"
            if f.commit_hash
            else ""
        )
        finding_rows.append(
            f"""
            <tr>
              <td><span class="badge" style="color:{fg};background:{bg};border-color:{fg}40">{esc(f.severity.value.upper())}</span> {status_badge}</td>
              <td><code>{esc(f.rule_id)}</code><div class="muted">{esc(f.rule_name)}</div></td>
              <td><code>{esc(f.file_path)}:{f.line_number}</code>{commit_info}</td>
              <td><code class="evidence">{esc(f.masked_evidence)}</code><div class="code-line">{esc(f.masked_line)}</div></td>
              <td>{esc(f.confidence.value.replace("_", " ").title())} ({f.confidence_score}%)</td>
              <td>{esc(f.remediation)}</td>
            </tr>
            """
        )

    findings_table = (
        f"""
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Rule</th>
              <th>Location</th>
              <th>Masked Evidence</th>
              <th>Confidence</th>
              <th>Remediation</th>
            </tr>
          </thead>
          <tbody>
            {"".join(finding_rows)}
          </tbody>
        </table>
        """
        if finding_rows
        else '<div class="empty-state">No exposed secrets were detected in this scan.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{esc(__app_name__)} Security Report — {esc(scan_result.scan_id)}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #070b14;
      --panel: #0d1424;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #3b82f6;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 24px;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 16px;
      padding: 24px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 24px; }}
    .subtitle {{ color: var(--muted); font-size: 14px; }}
    .meta {{ font-size: 13px; color: var(--muted); text-align: right; }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .card-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
    .card-value {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 24px;
    }}
    .panel h2 {{ margin: 0 0 16px 0; font-size: 16px; }}
    .sev-row {{ display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }}
    .sev-label {{ width: 120px; font-size: 12px; color: var(--muted); }}
    .bar-track {{ flex: 1; height: 10px; background: #162033; border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .sev-count {{ width: 40px; text-align: right; font-weight: 600; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 12px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #93c5fd; }}
    .evidence {{ color: #fca5a5; }}
    .code-line {{ margin-top: 4px; font-family: ui-monospace, monospace; font-size: 11px; color: var(--muted); word-break: break-all; }}
    .muted {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid transparent;
      font-size: 11px;
      font-weight: 600;
    }}
    .badge.suppressed {{ color: #94a3b8; background: rgba(148,163,184,0.12); border-color: #475569; margin-top: 4px; }}
    .empty-state {{ padding: 32px; text-align: center; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>{esc(__app_name__)} Security Report</h1>
        <div class="subtitle">Target: <code>{esc(scan_result.target_path)}</code> · Mode: {esc(scan_result.scan_mode)}</div>
      </div>
      <div class="meta">
        <div>Scan ID: <code>{esc(scan_result.scan_id)}</code></div>
        <div>Status: {esc(scan_result.status.value.upper())}</div>
        <div>Completed: {esc(scan_result.completed_at or scan_result.started_at)}</div>
        <div>Generator: {esc(__app_name__)} v{esc(__version__)}</div>
      </div>
    </div>

    <div class="cards">
      <div class="card"><div class="card-label">Total Findings</div><div class="card-value">{summary.total_findings}</div></div>
      <div class="card"><div class="card-label">Critical</div><div class="card-value" style="color:#ef4444">{summary.by_severity.get("critical", 0)}</div></div>
      <div class="card"><div class="card-label">High</div><div class="card-value" style="color:#f97316">{summary.by_severity.get("high", 0)}</div></div>
      <div class="card"><div class="card-label">Files Scanned</div><div class="card-value">{summary.total_files_scanned}</div></div>
      <div class="card"><div class="card-label">Duration</div><div class="card-value">{summary.duration_ms} ms</div></div>
    </div>

    <div class="panel">
      <h2>Severity Distribution</h2>
      {"".join(severity_bars)}
    </div>

    <div class="panel">
      <h2>Sanitized Findings (Masked Evidence Only)</h2>
      {findings_table}
    </div>
  </div>
</body>
</html>
"""
