"""
report_generator.py
-------------------
Generates HTML and JSON analysis reports from alerts and IOC matches.
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f39c12",
    "LOW":      "#27ae60",
}

SEVERITY_BG = {
    "CRITICAL": "#fdecea",
    "HIGH":     "#fef3e2",
    "MEDIUM":   "#fefce2",
    "LOW":      "#eafaf1",
}


def _fmt_ts(ts) -> str:
    if isinstance(ts, datetime):
        return ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(ts) if ts else "—"


def generate_html(
    alerts: list[dict],
    ioc_matches: list[dict],
    meta: dict,
    output_path: str,
) -> str:
    """Generate an HTML report and write it to output_path."""

    total_events = meta.get("total_events", 0)
    filename = meta.get("filename", "unknown")
    log_type = meta.get("log_type", "unknown")
    duration = meta.get("duration_seconds", 0)
    generated_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    alert_rows = ""
    for a in alerts:
        color = SEVERITY_COLORS.get(a.get("severity", "LOW"), "#888")
        bg = SEVERITY_BG.get(a.get("severity", "LOW"), "#fff")
        samples_html = "".join(
            f'<li><code>{s[:200]}</code></li>'
            for s in (a.get("sample_events") or [])
        )
        alert_rows += f"""
        <div class="alert-card" style="border-left: 5px solid {color}; background: {bg};">
            <div class="alert-header">
                <span class="badge" style="background:{color};">{a.get('severity','?')}</span>
                <strong>{a.get('rule','Unknown Rule')}</strong>
                <span class="mitre-tag">
                    <a href="{a.get('mitre_url','#')}" target="_blank">
                        {a.get('mitre_technique','')} — {a.get('mitre_name','')}
                    </a>
                </span>
            </div>
            <p class="alert-desc">{a.get('description','')}</p>
            <table class="detail-table">
                <tr><td>Tactic</td><td>{a.get('mitre_tactic','—')}</td></tr>
                <tr><td>Event Count</td><td>{a.get('event_count','—')}</td></tr>
                <tr><td>First Seen</td><td>{_fmt_ts(a.get('first_seen'))}</td></tr>
                <tr><td>Last Seen</td><td>{_fmt_ts(a.get('last_seen'))}</td></tr>
                <tr><td>Source IPs</td><td>{', '.join(a.get('source_ips') or []) or '—'}</td></tr>
                <tr><td>Users</td><td>{', '.join(a.get('users') or []) or '—'}</td></tr>
                <tr><td>Hosts</td><td>{', '.join(a.get('hostnames') or []) or '—'}</td></tr>
            </table>
            <details><summary>Sample Events</summary><ul>{samples_html}</ul></details>
        </div>"""

    ioc_rows = ""
    for m in ioc_matches:
        ioc = m.get("ioc", {})
        color = SEVERITY_COLORS.get(ioc.get("severity", "HIGH"), "#e67e22")
        ioc_rows += f"""
        <tr>
            <td><span class="badge" style="background:{color};">{ioc.get('severity','?')}</span></td>
            <td><code>{m.get('matched_value','')}</code></td>
            <td>{ioc.get('type','').upper()}</td>
            <td>{ioc.get('description','')}</td>
            <td>{ioc.get('source','')}</td>
            <td>{_fmt_ts(m.get('event_timestamp'))}</td>
        </tr>"""

    ioc_section = ""
    if ioc_matches:
        ioc_section = f"""
        <h2>🎯 IOC Matches ({len(ioc_matches)})</h2>
        <table class="ioc-table">
            <thead><tr>
                <th>Severity</th><th>Matched Value</th><th>Type</th>
                <th>Description</th><th>Source</th><th>Timestamp</th>
            </tr></thead>
            <tbody>{ioc_rows}</tbody>
        </table>"""

    no_alerts_msg = ""
    if not alerts:
        no_alerts_msg = '<p class="no-alerts">✅ No threats detected in this log file.</p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SIEM Log Analysis Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 0; background: #f5f6fa; color: #333; }}
  .header {{ background: #1F3864; color: white; padding: 28px 40px; }}
  .header h1 {{ margin: 0 0 6px; font-size: 26px; }}
  .header p {{ margin: 0; opacity: 0.8; font-size: 14px; }}
  .container {{ max-width: 1100px; margin: 30px auto; padding: 0 20px; }}
  .summary-grid {{ display: grid; grid-template-columns: repeat(4,1fr); gap: 16px; margin-bottom: 30px; }}
  .stat-card {{ background: white; border-radius: 8px; padding: 20px; text-align: center;
               box-shadow: 0 2px 6px rgba(0,0,0,.08); }}
  .stat-card .num {{ font-size: 36px; font-weight: bold; color: #1F3864; }}
  .stat-card .label {{ font-size: 13px; color: #888; margin-top: 4px; }}
  h2 {{ color: #1F3864; border-bottom: 2px solid #C0C8D8; padding-bottom: 8px; }}
  .alert-card {{ background: white; border-radius: 8px; padding: 20px; margin-bottom: 16px;
                box-shadow: 0 2px 6px rgba(0,0,0,.07); }}
  .alert-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }}
  .badge {{ color: white; border-radius: 4px; padding: 2px 10px; font-size: 12px; font-weight: bold; }}
  .mitre-tag a {{ color: #2E5FA3; font-size: 13px; text-decoration: none; }}
  .mitre-tag a:hover {{ text-decoration: underline; }}
  .alert-desc {{ color: #555; margin: 8px 0; font-size: 14px; }}
  .detail-table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }}
  .detail-table td {{ padding: 5px 10px; border-bottom: 1px solid #f0f0f0; }}
  .detail-table td:first-child {{ font-weight: bold; color: #555; width: 130px; }}
  details summary {{ cursor: pointer; color: #2E5FA3; font-size: 13px; margin-top: 10px; }}
  details ul {{ font-size: 12px; color: #555; }}
  .ioc-table {{ width: 100%; border-collapse: collapse; background: white;
               border-radius: 8px; overflow: hidden; box-shadow: 0 2px 6px rgba(0,0,0,.07); }}
  .ioc-table th {{ background: #1F3864; color: white; padding: 10px 14px; font-size: 13px; text-align: left; }}
  .ioc-table td {{ padding: 9px 14px; font-size: 13px; border-bottom: 1px solid #f0f0f0; }}
  .no-alerts {{ background: #eafaf1; color: #1e8449; padding: 16px 20px; border-radius: 8px;
               border-left: 5px solid #27ae60; font-weight: bold; }}
  .footer {{ text-align: center; color: #aaa; font-size: 12px; margin: 40px 0 20px; }}
</style>
</head>
<body>
<div class="header">
  <h1>🔍 SIEM Log Analysis Report</h1>
  <p>Generated: {generated_at} &nbsp;|&nbsp; File: {filename} &nbsp;|&nbsp; Type: {log_type.upper()}</p>
</div>
<div class="container">
  <div class="summary-grid">
    <div class="stat-card"><div class="num">{total_events:,}</div><div class="label">Events Analyzed</div></div>
    <div class="stat-card"><div class="num" style="color:#c0392b;">{len(alerts)}</div><div class="label">Threats Detected</div></div>
    <div class="stat-card"><div class="num" style="color:#e67e22;">{len(ioc_matches)}</div><div class="label">IOC Matches</div></div>
    <div class="stat-card"><div class="num">{duration:.2f}s</div><div class="label">Analysis Duration</div></div>
  </div>

  <h2>🚨 Threat Detections ({len(alerts)})</h2>
  {no_alerts_msg}
  {alert_rows}

  {ioc_section}

  <div class="footer">
    SIEM Log Analyzer &nbsp;·&nbsp; github.com/TinotendaMwadziwana/siem-log-analyzer
  </div>
</div>
</body>
</html>"""

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    logger.info(f"HTML report written to {output_path}")
    return output_path


def generate_json(
    alerts: list[dict],
    ioc_matches: list[dict],
    meta: dict,
    output_path: str,
) -> str:
    """Generate a JSON report."""
    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "meta": meta,
        "summary": {
            "total_events": meta.get("total_events", 0),
            "threats_detected": len(alerts),
            "ioc_matches": len(ioc_matches),
        },
        "alerts": [
            {k: str(v) if isinstance(v, datetime) else v
             for k, v in alert.items()}
            for alert in alerts
        ],
        "ioc_matches": [
            {k: str(v) if isinstance(v, datetime) else v
             for k, v in match.items()}
            for match in ioc_matches
        ],
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info(f"JSON report written to {output_path}")
    return output_path


def generate_reports(
    alerts: list[dict],
    ioc_matches: list[dict],
    meta: dict,
    output_dir: str = "reports",
    formats: list[str] = None,
) -> list[str]:
    """Generate reports in all requested formats. Returns list of output paths."""
    if formats is None:
        formats = ["html", "json"]

    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    stem = Path(meta.get("filename", "report")).stem
    output_paths = []

    for fmt in formats:
        out = os.path.join(output_dir, f"{stem}_{ts}.{fmt}")
        if fmt == "html":
            generate_html(alerts, ioc_matches, meta, out)
        elif fmt == "json":
            generate_json(alerts, ioc_matches, meta, out)
        else:
            logger.warning(f"Unknown report format: {fmt}")
            continue
        output_paths.append(out)

    return output_paths
