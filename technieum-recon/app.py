"""
Technieum Recon Workflow — Flask Application
Routes: UI pages, scan API, SSE log streaming, dashboard data,
        findings viewer, attack graph, settings, exports
"""
import os
import io
import csv
import json
import re
import html as html_module
import threading
from datetime import datetime, timezone
from queue import Empty
from flask import (
    Flask, render_template, request, jsonify,
    Response, stream_with_context, send_file,
)
try:
    from weasyprint import HTML as WeasyHTML
    # Test it actually works by importing a core module
    import weasyprint
    WEASYPRINT_AVAILABLE = True
except (ImportError, OSError, Exception):
    WEASYPRINT_AVAILABLE = False
    WeasyHTML = None

try:
    from fpdf import FPDF
    FPDF2_AVAILABLE = True
except ImportError:
    FPDF2_AVAILABLE = False

import config as app_config
from config import SECRET_KEY, DEBUG, REPORTS_DIR, TEMPLATES_DIR
from modules.db import (
    init_db, create_scan, get_scan, get_all_scans, delete_scan,
    get_vulnerabilities, get_all_vulnerabilities, get_dashboard_stats,
    delete_vulnerability, vulnerability_belongs_to_scan,
    update_scan,
)
from modules.scanner import run_full_scan, get_log_queue, get_scan_logs_after, is_scan_active
from modules.ai_integration import probe_ai_providers
from modules.kill_chain_builder import build_kill_chain_payload

app = Flask(__name__)
app.secret_key = SECRET_KEY
RUNNING_SCAN_GRACE_SECONDS = int(os.getenv("RUNNING_SCAN_GRACE_SECONDS", "90"))


# ── Initialize DB on startup ──────────────────────────────────────────
with app.app_context():
    init_db()


# ═══════════════════════════════════════════════════════════════════════
#  UI Routes
# ═══════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    """Serve the scan launcher page."""
    return render_template("index.html")


@app.route("/dashboard")
def dashboard_page():
    """Serve the reports dashboard."""
    return render_template("dashboard.html")


@app.route("/findings")
def findings_page():
    """Serve the findings viewer with triage table and evidence drawer."""
    return render_template("findings.html")


@app.route("/attack-graph")
def attack_graph_page():
    """Serve the kill-chain attack surface map."""
    return render_template("attack_graph.html")


@app.route("/settings")
def settings_page():
    """Serve the settings & configuration page."""
    return render_template("settings.html", config=app_config)


# ═══════════════════════════════════════════════════════════════════════
#  Scan API
# ═══════════════════════════════════════════════════════════════════════


def _scan_age_seconds(scan: dict) -> float:
    started_at = (scan or {}).get("started_at")
    if not started_at:
        return 0.0
    try:
        ts = str(started_at).replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds())
    except Exception:
        return 0.0


def _reconcile_scan_runtime(scan: dict | None) -> dict | None:
    """
    Mark stale 'running' scans as failed when no active worker exists past a grace window.
    This prevents black-screen states where UI keeps waiting for logs from a dead worker.
    """
    if not scan:
        return scan

    sid = scan.get("id")
    if sid is None:
        return scan

    active = is_scan_active(int(sid))
    scan["scan_active"] = active

    if scan.get("status") != "running" or active:
        return scan

    age_seconds = _scan_age_seconds(scan)
    if age_seconds < RUNNING_SCAN_GRACE_SECONDS:
        return scan

    msg = "Scan marked failed: worker is no longer active and log stream stopped."
    update_scan(
        int(sid),
        status="failed",
        error_msg=msg,
        completed_at=datetime.now().isoformat(),
    )
    refreshed = get_scan(int(sid)) or scan
    refreshed["scan_active"] = False
    return refreshed

@app.route("/api/scan", methods=["POST"])
def start_scan():
    """Start a new reconnaissance scan for the given target domain."""
    data = request.get_json(force=True)
    target = data.get("target", "").strip().lower()

    if not target:
        return jsonify({"error": "Target domain is required."}), 400

    # Sanitize: remove protocol, trailing slashes
    for prefix in ("https://", "http://", "www."):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.rstrip("/")

    if not target or " " in target:
        return jsonify({"error": "Invalid domain format."}), 400

    # Create scan record
    scan_id = create_scan(target)

    # Create report directory
    os.makedirs(os.path.join(REPORTS_DIR, target), exist_ok=True)

    # Launch scan in background thread
    thread = threading.Thread(
        target=run_full_scan,
        args=(target, scan_id),
        daemon=True,
    )
    thread.start()

    return jsonify({"scan_id": scan_id, "target": target, "status": "running"}), 202


@app.route("/api/scan/<int:scan_id>/logs")
def api_scan_logs(scan_id):
    """Return buffered pipeline log lines after a sequence cursor (tab switch / SSE catch-up)."""
    scan = _reconcile_scan_runtime(get_scan(scan_id))
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    after = request.args.get("after", default=-1, type=int)
    data = get_scan_logs_after(scan_id, after)
    data["scan_status"] = scan.get("status")
    return jsonify(data)


@app.route("/api/stream/<int:scan_id>")
def stream_logs(scan_id):
    """SSE endpoint — streams real-time logs from the running scan."""
    def generate():
        q = get_log_queue(scan_id)
        complete_payload = json.dumps({"type": "complete", "message": "Scan finished."})
        while True:
            try:
                item = q.get(timeout=25)
            except Empty:
                yield f"data: {json.dumps({'type': 'heartbeat'})}\n\n"
                continue

            if isinstance(item, tuple) and len(item) >= 1:
                kind = item[0]
                if kind == "line" and len(item) == 3:
                    _, seq, msg = item
                    yield f"data: {json.dumps({'type': 'log', 'message': msg, 'seq': seq})}\n\n"
                elif kind == "done":
                    yield f"data: {complete_payload}\n\n"
                    break
                continue

            if item == "__SCAN_COMPLETE__":
                yield f"data: {complete_payload}\n\n"
                break

            yield f"data: {json.dumps({'type': 'log', 'message': str(item)})}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ═══════════════════════════════════════════════════════════════════════
#  Dashboard API
# ═══════════════════════════════════════════════════════════════════════

@app.route("/api/scans")
def api_scans():
    """Return all scan records."""
    scans = get_all_scans()
    return jsonify([_reconcile_scan_runtime(s) for s in scans])


@app.route("/api/scan/<int:scan_id>", methods=["GET", "DELETE"])
def api_scan_detail(scan_id):
    """Return a single scan record (GET) or delete it and its findings (DELETE)."""
    if request.method == "DELETE":
        if delete_scan(scan_id):
            return jsonify({"ok": True})
        return jsonify({"error": "Scan not found"}), 404
    scan = _reconcile_scan_runtime(get_scan(scan_id))
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)


@app.route("/api/vulnerabilities")
def api_all_vulns():
    """Return all vulnerabilities across all scans."""
    return jsonify(get_all_vulnerabilities())


@app.route("/api/vulnerabilities/<int:scan_id>")
def api_vulns_by_scan(scan_id):
    """Return vulnerabilities for a specific scan."""
    return jsonify(get_vulnerabilities(scan_id))


@app.route("/api/vulnerability/<int:vuln_id>", methods=["DELETE"])
def api_delete_vulnerability(vuln_id):
    """Remove a finding by row id (distinct from /api/vulnerabilities/<scan_id> list). Optional ?scan_id= check."""
    scan_q = request.args.get("scan_id", type=int)
    if scan_q is not None and not vulnerability_belongs_to_scan(vuln_id, scan_q):
        return jsonify({"error": "Finding does not belong to this scan"}), 400
    if delete_vulnerability(vuln_id):
        return jsonify({"ok": True})
    return jsonify({"error": "Finding not found"}), 404


@app.route("/api/dashboard/stats")
def api_dashboard_stats():
    """Return aggregated dashboard statistics."""
    return jsonify(get_dashboard_stats())


# ═══════════════════════════════════════════════════════════════════════
#  Report Routes
# ═══════════════════════════════════════════════════════════════════════

@app.route("/report/<path:target>")
def view_report(target):
    """Serve the latest HTML report for a target domain."""
    report_path = os.path.join(REPORTS_DIR, target, "report_latest.html")
    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>No report found for this target.</h1>", 404


@app.route("/api/report/<path:target>")
def api_report(target):
    """Serve the latest JSON report for a target domain."""
    report_path = os.path.join(REPORTS_DIR, target, "report_latest.json")
    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as f:
            return jsonify(json.load(f))
    return jsonify({"error": "No report found"}), 404


# ═══════════════════════════════════════════════════════════════════════
#  Attack Surface Map API (kill-chain phases; replaces force-directed graph)
# ═══════════════════════════════════════════════════════════════════════


@app.route("/api/attack-graph/<int:scan_id>")
def api_attack_graph(scan_id):
    """Return phased recon + findings for the Attack Surface Map UI."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"meta": {}, "stats": {}, "phases": {}, "technologies_panel": []}), 404
    vulns = get_vulnerabilities(scan_id)
    return jsonify(build_kill_chain_payload(scan, scan_id, vulns, REPORTS_DIR))


def _pdf_ascii(text, max_len: int = 4000) -> str:
    if text is None:
        return ""
    t = str(text).replace("\r", " ").replace("\n", " ")
    return t.encode("latin-1", "replace").decode("latin-1")[:max_len]


def _pdf_bytes_fpdf2(
    target: str,
    scan_id: int,
    timestamp: str,
    vulns: list,
    sev_counts: dict,
) -> bytes | None:
    """Build a real PDF without native libs (Windows-friendly)."""
    if not FPDF2_AVAILABLE:
        return None
    from fpdf import FPDF

    class ReportPDF(FPDF):
        def footer(self):
            self.set_y(-12)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(100, 100, 100)
            self.cell(0, 8, _pdf_ascii(f"Page {self.page_no()} | TECHNIEUM"), align="C")

    pdf = ReportPDF()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(255, 140, 0)
    pdf.cell(0, 8, "TECHNIEUM - Security Recon Report", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(60, 60, 60)
    pdf.cell(0, 6, _pdf_ascii(f"Target: {target}  |  Scan #{scan_id}  |  {timestamp}"), ln=True)
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 5, _pdf_ascii(
        f"Summary: {len(vulns)} findings | "
        f"Crit {sev_counts.get('critical', 0)} | High {sev_counts.get('high', 0)} | "
        f"Med {sev_counts.get('medium', 0)} | Low {sev_counts.get('low', 0)} | "
        f"Info {sev_counts.get('info', 0)}"
    ), ln=True)
    pdf.ln(3)

    if not vulns:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 8, "No findings for this scan.", ln=True)
        out0 = pdf.output(dest="S")
        return out0.encode("latin-1") if isinstance(out0, str) else out0

    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(240, 240, 240)
    pdf.cell(8, 7, "#", border=1, fill=True)
    pdf.cell(22, 7, "Severity", border=1, fill=True)
    pdf.cell(52, 7, "Name", border=1, fill=True)
    pdf.cell(38, 7, "Host", border=1, fill=True)
    pdf.cell(0, 7, "AI", border=1, ln=True, fill=True)

    pdf.set_font("Helvetica", "", 7)
    for i, v in enumerate(vulns, 1):
        sev = str(v.get("severity", "info")).upper()[:10]
        name = _pdf_ascii(v.get("name") or v.get("template_id") or "Unknown", 120)
        host = _pdf_ascii(v.get("host", ""), 80)
        conf = float(v.get("ai_confidence") or 0)
        val = "Y" if v.get("ai_validated") else "N"
        ai_s = f"{val} {conf:.0%}"
        if pdf.get_y() > 275:
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 8)
            pdf.cell(8, 7, "#", border=1, fill=True)
            pdf.cell(22, 7, "Severity", border=1, fill=True)
            pdf.cell(52, 7, "Name", border=1, fill=True)
            pdf.cell(38, 7, "Host", border=1, fill=True)
            pdf.cell(0, 7, "AI", border=1, ln=True, fill=True)
            pdf.set_font("Helvetica", "", 7)
        pdf.cell(8, 6, str(i), border=1)
        pdf.cell(22, 6, sev, border=1)
        pdf.cell(52, 6, name, border=1)
        pdf.cell(38, 6, host, border=1)
        pdf.cell(0, 6, ai_s, border=1, ln=True)

    pdf.ln(4)
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(90, 90, 90)
    for i, v in enumerate(vulns, 1):
        loc = v.get("matched_at") or v.get("url") or ""
        if not loc:
            continue
        line = _pdf_ascii(f"{i}. {loc}", 500)
        if pdf.get_y() > 280:
            pdf.add_page()
        pdf.multi_cell(0, 4, line)

    out = pdf.output(dest="S")
    if isinstance(out, str):
        return out.encode("latin-1")
    return out


# ===============================================================
#  PDF Export
# ===============================================================

@app.route("/api/export/pdf/<int:scan_id>")
def export_pdf(scan_id):
    """Generate and download a PDF (WeasyPrint, else fpdf2, else HTML attachment)."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    vulns = get_vulnerabilities(scan_id)
    target = scan.get("target", "unknown")
    safe_target = "".join(c if c.isalnum() or c in "-._" else "_" for c in target)[:80]

    # Build severity counts
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        s = str(v.get("severity", "info")).lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    sev_colors = {
        "critical": "#DC143C", "high": "#FF8C00",
        "medium": "#FFD700", "low": "#4CAF50",
        "info": "#2196F3", "unknown": "#888"
    }

    # Build findings rows (escape for HTML)
    rows = ""
    for i, v in enumerate(vulns, 1):
        sev = str(v.get("severity", "info")).lower()
        color = sev_colors.get(sev, "#888")
        validated = "AI Validated" if v.get("ai_validated") else "Review"
        confidence = float(v.get("ai_confidence") or 0)
        nm = html_module.escape(str(v.get("name", v.get("template_id", "Unknown"))))
        ho = html_module.escape(str(v.get("host", "")))
        loc = html_module.escape(str(v.get("matched_at", v.get("url", ""))))
        rows += f"""
        <tr>
            <td>{i}</td>
            <td style="color:{color};font-weight:bold">{html_module.escape(sev.upper())}</td>
            <td>{nm}</td>
            <td>{ho}</td>
            <td style="word-break:break-all">{loc}</td>
            <td>{html_module.escape(validated)} ({confidence:.0%})</td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="6" style="text-align:center;color:#888">No findings detected</td></tr>'

    from datetime import datetime
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ht = html_module.escape(target)
    hts = html_module.escape(timestamp)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>TECHNIEUM Report - {ht}</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ background:#0a0a0a; color:#e0e0e0; font-family:Arial,sans-serif; padding:30px; }}
  .header {{ text-align:center; margin-bottom:30px; border-bottom:2px solid #333; padding-bottom:20px; }}
  .header h1 {{ font-size:2em; color:#FF8C00; }}
  .header p {{ color:#888; margin-top:6px; font-size:0.9em; }}
  .stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:25px; }}
  .stat {{ background:#1a1a1a; border:1px solid #333; border-radius:8px; padding:15px; text-align:center; }}
  .stat .num {{ font-size:1.8em; font-weight:bold; }}
  .stat .lbl {{ color:#666; font-size:0.78em; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; background:#1a1a1a; border-radius:8px; overflow:hidden; }}
  th {{ background:#222; color:#FFD700; padding:10px 8px; text-align:left; font-size:0.82em; }}
  td {{ padding:9px 8px; border-bottom:1px solid #222; font-size:0.85em; }}
  h2 {{ color:#FF8C00; font-size:1.2em; margin:20px 0 12px; border-left:3px solid #FFD700; padding-left:10px; }}
  .footer {{ text-align:center; margin-top:40px; padding-top:15px; border-top:1px solid #222; color:#555; font-size:0.78em; }}
</style>
</head>
<body>
<div class="header">
  <h1>TECHNIEUM - Security Recon Report</h1>
  <p>Target: <strong style="color:#fff">{ht}</strong> | Scan #{scan_id} | {hts}</p>
</div>
<div class="stats">
  <div class="stat"><div class="num" style="color:#FFD700">{len(vulns)}</div><div class="lbl">TOTAL FINDINGS</div></div>
  <div class="stat"><div class="num" style="color:#DC143C">{sev_counts.get('critical',0)}</div><div class="lbl">CRITICAL</div></div>
  <div class="stat"><div class="num" style="color:#FF8C00">{sev_counts.get('high',0)}</div><div class="lbl">HIGH</div></div>
  <div class="stat"><div class="num" style="color:#FFD700">{sev_counts.get('medium',0)}</div><div class="lbl">MEDIUM</div></div>
</div>
<h2>Vulnerability Findings</h2>
<table>
  <thead>
    <tr>
      <th>#</th><th>SEVERITY</th><th>NAME</th><th>HOST</th><th>MATCHED AT</th><th>AI STATUS</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>
<div class="footer">Generated by TECHNIEUM - AI-Driven Recon Framework v2.0 | {hts}</div>
</body>
</html>"""

    if WEASYPRINT_AVAILABLE and WeasyHTML:
        try:
            pdf_bytes = WeasyHTML(string=html_content).write_pdf()
            return send_file(
                io.BytesIO(pdf_bytes),
                mimetype="application/pdf",
                as_attachment=True,
                download_name=f"technieum_{safe_target}_report.pdf",
            )
        except Exception as e:
            pass  # fall through to fpdf2 / HTML

    fpdf_bytes = _pdf_bytes_fpdf2(target, scan_id, timestamp, vulns, sev_counts)
    if fpdf_bytes:
        return send_file(
            io.BytesIO(fpdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"technieum_{safe_target}_report.pdf",
        )

    # Last resort: HTML file (browser may open as page — filename makes format clear)
    return Response(
        html_content,
        mimetype="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="technieum_{safe_target}_report.html"',
            "X-Technieum-Export": "html-only-install-fpdf2-or-weasyprint",
        },
    )


# ===============================================================
#  CSV Export
# ===============================================================

@app.route("/api/export/csv/<int:scan_id>")
def export_csv(scan_id):
    """Export scan findings as CSV download."""
    vulns = get_vulnerabilities(scan_id)
    scan = get_scan(scan_id)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Severity", "Name", "Template ID", "Host", "URL", "AI Validated", "Confidence", "Description"])

    for v in vulns:
        writer.writerow([
            v.get("severity", ""),
            v.get("name", ""),
            v.get("template_id", ""),
            v.get("host", ""),
            v.get("url", v.get("matched_at", "")),
            v.get("ai_validated", ""),
            v.get("ai_confidence", ""),
            v.get("description", ""),
        ])

    output.seek(0)
    target = scan.get("target", "scan") if scan else "scan"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=technieum_{target}_findings.csv"},
    )


# ═══════════════════════════════════════════════════════════════════════
#  Settings API
# ═══════════════════════════════════════════════════════════════════════

@app.route("/api/settings", methods=["POST"])
def save_settings():
    """Save settings to .env file."""
    data = request.get_json(force=True)
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")

    # Read existing .env with UTF-8 encoding
    existing = {}
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    existing[key.strip()] = val.strip()

    # Update with new values (skip blank/placeholder values)
    for key, val in data.items():
        val = str(val).strip()
        if val and not val.endswith("..."):
            existing[key] = val

    # Write back with UTF-8 to handle special chars in API keys
    try:
        with open(env_path, "w", encoding="utf-8") as f:
            f.write("# Technieum Recon Workflow - Environment Variables\n")
            for key, val in existing.items():
                f.write(f"{key}={val}\n")
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/ai-probe", methods=["GET"])
def api_ai_probe():
    """Verify OpenAI key with a minimal request."""
    try:
        return jsonify(probe_ai_providers())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/system-status")
def system_status():
    """Return system status for the settings page."""
    # Use cached count (computed once, stored on app)
    if not hasattr(app, '_template_count'):
        app._template_count = 0
        if os.path.isdir(TEMPLATES_DIR):
            try:
                # Count .yaml files recursively to reflect full vault size.
                count = 0
                for root, _dirs, files in os.walk(TEMPLATES_DIR):
                    count += sum(1 for name in files if name.endswith(".yaml"))
                app._template_count = count
            except Exception:
                pass

    pdf_engine = "none"
    if WEASYPRINT_AVAILABLE:
        pdf_engine = "weasyprint"
    elif FPDF2_AVAILABLE:
        pdf_engine = "fpdf2"

    return jsonify({
        "wsl_distro": getattr(app_config, "DETECTED_DISTRO", ""),
        "template_count": app._template_count,
        "openai_configured": bool(
            app_config.OPENAI_API_KEY
            and not app_config.OPENAI_API_KEY.startswith("sk-your")
        ),
        "openai_model": getattr(app_config, "OPENAI_MODEL", ""),
        "templates_dir": TEMPLATES_DIR,
        "pdf_engine": pdf_engine,
        "weasyprint_available": WEASYPRINT_AVAILABLE,
        "fpdf2_available": FPDF2_AVAILABLE,
    })


# ═══════════════════════════════════════════════════════════════════════
#  Entry Point
# ═══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=DEBUG, threaded=True)
