"""
Technieum Recon Workflow — Report Generator (Phase 7)
Generates JSON + HTML scan reports from validated findings.
"""
import os
import json
from datetime import datetime
from config import REPORTS_DIR
from modules.jsonutil import load_json_flexible, as_list


def generate_report(target_domain: str, scan_id: int, findings: list, log_callback=None):
    """
    Generate JSON and HTML reports for a completed scan.
    Returns the path to the HTML report.
    """
    def _log(msg):
        if log_callback:
            log_callback(msg)

    domain_dir = os.path.join(REPORTS_DIR, target_domain)
    os.makedirs(domain_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    # ── Gather scan data ──────────────────────────────────────────────
    phase1_dir = os.path.join(domain_dir, "phase1")
    phase2_dir = os.path.join(domain_dir, "phase2")

    # Load enrichment data
    subdomains = _read_lines(os.path.join(phase1_dir, "all_subdomains.txt"))
    live_hosts = _read_lines(os.path.join(phase1_dir, "live_hosts.txt"))
    endpoints_raw = load_json_flexible(os.path.join(phase2_dir, "endpoints.json"))
    endpoints = endpoints_raw if isinstance(endpoints_raw, list) else as_list(endpoints_raw)
    technologies = as_list(load_json_flexible(os.path.join(phase2_dir, "technologies.json")))
    naabu_open_ports = _read_lines(os.path.join(phase2_dir, "naabu.txt"))
    nmap_services = _read_lines(os.path.join(phase2_dir, "nmap_services.txt"))

    # ── Severity breakdown ────────────────────────────────────────────
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["info"] += 1

    # ── JSON Report ───────────────────────────────────────────────────
    json_report = {
        "meta": {
            "generated_at": datetime.now().isoformat(),
            "target": target_domain,
            "scan_id": scan_id,
            "tool": "TECHNIEUM Recon Framework v2.0",
        },
        "summary": {
            "total_subdomains": len(subdomains),
            "live_hosts": len(live_hosts),
            "endpoints_discovered": len(endpoints) if isinstance(endpoints, list) else 0,
            "open_ports_discovered": len(naabu_open_ports),
            "nmap_service_lines": len(nmap_services),
            "total_findings": len(findings),
            "severity": severity_counts,
        },
        "findings": findings,
        "subdomains": subdomains[:200],
        "live_hosts": live_hosts[:100],
    }

    json_path = os.path.join(domain_dir, f"report_{timestamp}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(json_report, f, indent=2, default=str, ensure_ascii=False)
    _log(f"[PHASE 7]   Report: report_{timestamp}.json")

    # Also save as latest
    latest_json = os.path.join(domain_dir, "report_latest.json")
    with open(latest_json, "w", encoding="utf-8") as f:
        json.dump(json_report, f, indent=2, default=str, ensure_ascii=False)

    # ── HTML Report ───────────────────────────────────────────────────
    html_path = os.path.join(domain_dir, f"report_{timestamp}.html")
    html_content = _build_html_report(json_report, target_domain, scan_id, timestamp)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    _log(f"[PHASE 7]   ✔ HTML report: report_{timestamp}.html")

    # Also save as latest
    latest_html = os.path.join(domain_dir, "report_latest.html")
    with open(latest_html, "w", encoding="utf-8") as f:
        f.write(html_content)

    _log(f"[PHASE 7] ✔ Reports generated in reports/{target_domain}/")

    return html_path


def _build_html_report(data: dict, target: str, scan_id: int, timestamp: str) -> str:
    """Build a full HTML report with Technieum branding."""
    meta = data["meta"]
    summary = data["summary"]
    findings = data["findings"]
    severity = summary["severity"]

    # Build findings table rows
    finding_rows = ""
    for i, f in enumerate(findings, 1):
        sev = str(f.get("severity", "info")).lower()
        sev_class = {
            "critical": "#DC143C",
            "high": "#FF8C00",
            "medium": "#FFD700",
            "low": "#4CAF50",
            "info": "#2196F3",
        }.get(sev, "#888")

        validated = "✔ AI Validated" if f.get("ai_validated") else "— Manual Review"
        confidence = f.get("ai_confidence", 0.0)

        finding_rows += f"""
        <tr>
            <td>{i}</td>
            <td style="color:{sev_class};font-weight:bold">{sev.upper()}</td>
            <td>{f.get('name', f.get('template_id', 'Unknown'))}</td>
            <td style="word-break:break-all">{f.get('host', '')}</td>
            <td style="word-break:break-all;max-width:300px">{f.get('matched_at', f.get('url', ''))}</td>
            <td>{validated} ({confidence:.0%})</td>
        </tr>"""

    if not finding_rows:
        finding_rows = '<tr><td colspan="6" style="text-align:center;color:#888">No findings detected</td></tr>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TECHNIEUM Report — {target}</title>
    <style>
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{
            background: #0a0a0a; color: #e0e0e0;
            font-family: 'Segoe UI', 'Inter', sans-serif;
            padding: 40px;
        }}
        .header {{
            text-align: center; margin-bottom: 40px;
            border-bottom: 2px solid #222; padding-bottom: 30px;
        }}
        .header h1 {{
            font-size: 2.5em;
            background: linear-gradient(135deg, #FFD700, #FF8C00, #DC143C);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }}
        .header p {{ color: #888; margin-top: 8px; }}
        .meta-grid {{
            display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px; margin-bottom: 30px;
        }}
        .meta-card {{
            background: #1a1a1a; border: 1px solid #333;
            border-radius: 12px; padding: 20px; text-align: center;
        }}
        .meta-card .num {{
            font-size: 2em; font-weight: bold;
        }}
        .meta-card .label {{ color: #888; font-size: 0.85em; margin-top: 4px; }}
        .critical {{ color: #DC143C; }}
        .high {{ color: #FF8C00; }}
        .medium {{ color: #FFD700; }}
        .low {{ color: #4CAF50; }}
        .info {{ color: #2196F3; }}
        table {{
            width: 100%; border-collapse: collapse; margin-top: 20px;
            background: #1a1a1a; border-radius: 12px; overflow: hidden;
        }}
        th {{ background: #222; color: #FFD700; padding: 14px 12px; text-align: left; font-size: 0.85em; }}
        td {{ padding: 12px; border-bottom: 1px solid #222; font-size: 0.9em; }}
        tr:hover {{ background: #252525; }}
        h2 {{
            margin: 30px 0 15px;
            color: #FF8C00; font-size: 1.4em;
            border-left: 4px solid #FFD700; padding-left: 12px;
        }}
        .footer {{
            text-align: center; margin-top: 50px; padding-top: 20px;
            border-top: 1px solid #222; color: #555; font-size: 0.8em;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>⚡ TECHNIEUM — Recon Report</h1>
        <p>Target: <strong>{target}</strong> | Scan #{scan_id} | {meta['generated_at']}</p>
    </div>

    <div class="meta-grid">
        <div class="meta-card">
            <div class="num" style="color:#2196F3">{summary['total_subdomains']}</div>
            <div class="label">SUBDOMAINS</div>
        </div>
        <div class="meta-card">
            <div class="num" style="color:#4CAF50">{summary['live_hosts']}</div>
            <div class="label">LIVE HOSTS</div>
        </div>
        <div class="meta-card">
            <div class="num" style="color:#FF8C00">{summary['endpoints_discovered']}</div>
            <div class="label">ENDPOINTS</div>
        </div>
        <div class="meta-card">
            <div class="num" style="color:#FFD700">{summary['total_findings']}</div>
            <div class="label">TOTAL FINDINGS</div>
        </div>
        <div class="meta-card">
            <div class="num critical">{severity['critical']}</div>
            <div class="label">CRITICAL</div>
        </div>
        <div class="meta-card">
            <div class="num high">{severity['high']}</div>
            <div class="label">HIGH</div>
        </div>
        <div class="meta-card">
            <div class="num medium">{severity['medium']}</div>
            <div class="label">MEDIUM</div>
        </div>
        <div class="meta-card">
            <div class="num low">{severity['low']}</div>
            <div class="label">LOW</div>
        </div>
    </div>

    <h2>Vulnerability Findings</h2>
    <table>
        <thead>
            <tr>
                <th>#</th>
                <th>SEVERITY</th>
                <th>NAME</th>
                <th>HOST</th>
                <th>MATCHED AT</th>
                <th>AI VALIDATION</th>
            </tr>
        </thead>
        <tbody>
            {finding_rows}
        </tbody>
    </table>

    <div class="footer">
        <p>Generated by TECHNIEUM — AI-Driven Recon Framework v2.0 | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
</body>
</html>"""

    return html


def _read_lines(path: str) -> list:
    """Read a file and return non-empty lines."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [line.strip() for line in f if line.strip()]
    except Exception:
        return []
