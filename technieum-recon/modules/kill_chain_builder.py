"""
Kill-chain / attack surface payload for the dashboard (replaces flat graph blobs).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.parse import urlparse

from modules.ai_integration import _harvest_tech_from_httpx_row


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return []


def _load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except Exception:
        return None


def _extract_host(value: str) -> str:
    s = (value or "").strip()
    if not s:
        return ""
    try:
        if "://" in s:
            p = urlparse(s)
            if p.hostname:
                return p.hostname.lower()
    except Exception:
        pass
    if ":" in s and "/" not in s:
        return s.split(":", 1)[0].strip().lower()
    return s.split("/", 1)[0].strip().lower()


def _graph_host_from_vuln(vuln: dict, scan_target: str) -> str:
    h = (vuln.get("host") or "").strip()
    if h:
        return h.lower()[:200]
    u = (vuln.get("matched_at") or vuln.get("url") or "").strip()
    hu = _extract_host(u)
    if hu:
        return hu[:200]
    return (scan_target or "unknown").lower()[:200]


def _vuln_blob(v: dict) -> str:
    return (
        f"{v.get('name', '')} {v.get('template_id', '')} "
        f"{v.get('description', '')} {v.get('url', '')}"
    ).lower()


def _vuln_matches_tech(v: dict, tech: str) -> bool:
    blob = _vuln_blob(v)
    t = tech.lower().strip()
    if not t or len(t) < 2:
        return False
    if t in blob:
        return True
    for tok in re.split(r"[\s/._-]+", t):
        if len(tok) > 2 and tok in blob:
            return True
    return False


def _slim_vuln(v: dict) -> dict:
    raw_paths = v.get("affected_paths")
    if isinstance(raw_paths, str):
        try:
            import json as _json
            raw_paths = _json.loads(raw_paths)
        except Exception:
            raw_paths = []
    return {
        "id": v.get("id"),
        "name": v.get("name") or v.get("template_id") or "Finding",
        "severity": str(v.get("severity", "info")).lower(),
        "host": v.get("host", ""),
        "url": v.get("url", v.get("matched_at", "")),
        "matched_at": v.get("matched_at", ""),
        "template_id": v.get("template_id", ""),
        "description": v.get("description", ""),
        "ai_validated": bool(v.get("ai_validated")),
        "ai_reason": v.get("ai_reason", "") or v.get("reason", ""),
        "ai_remediation": v.get("ai_remediation", ""),
        "ai_confidence": v.get("ai_confidence", 0),
        "occurrences": v.get("occurrences", 1) or 1,
        "affected_paths": raw_paths or [],
    }


def _collect_tech_names(phase2_dir: str, phase1_dir: str) -> list[str]:
    tech_names: set[str] = set()
    tech_rows = _load_json(os.path.join(phase2_dir, "technologies.json"))
    if isinstance(tech_rows, list):
        for row in tech_rows:
            if isinstance(row, dict):
                for k, v in row.items():
                    if k.lower() in {"plugins", "plugin"} and isinstance(v, dict):
                        for kk in v.keys():
                            tech_names.add(str(kk).strip().lower())
                    elif isinstance(v, str) and k.lower() in {"name", "app", "server", "title"}:
                        vv = v.strip().lower()
                        if vv:
                            tech_names.add(vv)
            elif isinstance(row, str) and row.strip():
                tech_names.add(row.strip().lower())

    live_rows = _load_json(os.path.join(phase1_dir, "live_hosts.json"))
    if isinstance(live_rows, list):
        for row in live_rows:
            if isinstance(row, dict):
                _harvest_tech_from_httpx_row(row, tech_names)
    return sorted(tech_names)


def build_kill_chain_payload(scan: dict, scan_id: int, vulns: list[dict], reports_dir: str) -> dict:
    target = scan.get("target", "unknown")
    domain_dir = os.path.join(reports_dir, target)
    phase1_dir = os.path.join(domain_dir, "phase1")
    phase2_dir = os.path.join(domain_dir, "phase2")

    cap = {
        "subdomains": 150,
        "live_hosts": 100,
        "final_targets": 80,
        "ports": 150,
        "services": 100,
        "endpoints": 120,
        "parameters": 80,
        "technologies": 80,
        "vulnerabilities": 150,
    }

    subdomains = _read_lines(os.path.join(phase1_dir, "all_subdomains.txt"))
    live_hosts = _read_lines(os.path.join(phase1_dir, "live_hosts.txt"))
    final_targets = _read_lines(os.path.join(domain_dir, "final_targets.txt"))
    naabu_ports = _read_lines(os.path.join(phase2_dir, "naabu.txt"))
    nmap_lines = _read_lines(os.path.join(phase2_dir, "nmap_services.txt"))

    endpoints = _read_lines(os.path.join(phase2_dir, "all_endpoints.txt"))
    if not endpoints:
        ej = _load_json(os.path.join(phase2_dir, "endpoints.json"))
        if isinstance(ej, list):
            endpoints = [str(x).strip() for x in ej if str(x).strip()]

    params_json = _load_json(os.path.join(phase2_dir, "parameters.json"))
    param_items: list[dict] = []
    if isinstance(params_json, dict):
        for raw_url, raw_params in list(params_json.items())[:400]:
            url = str(raw_url).strip()
            if not url:
                continue
            for p in (raw_params if isinstance(raw_params, list) else []):
                pname = str(p).strip()
                if pname:
                    param_items.append({"url": url, "parameter": pname})

    services: list[dict] = []
    current_host = ""
    for line in nmap_lines:
        l = line.strip()
        m = re.search(r"^Nmap scan report for\s+(.+)$", l)
        if m:
            current_host = _extract_host(m.group(1)) or current_host
            continue
        if re.match(r"^\d+/(tcp|udp)\s+open", l, re.IGNORECASE):
            services.append({"host": current_host, "line": l[:200]})

    tech_names = _collect_tech_names(phase2_dir, phase1_dir)

    def slice_items(items: list, key: str) -> tuple[list, int]:
        n = cap[key]
        return items[:n], max(0, len(items) - n)

    sub_shown, sub_more = slice_items(subdomains, "subdomains")
    live_shown, live_more = slice_items(live_hosts, "live_hosts")
    ft_shown, ft_more = slice_items(final_targets, "final_targets")
    port_shown, port_more = slice_items(naabu_ports, "ports")
    svc_shown, svc_more = slice_items(services, "services")
    ep_shown, ep_more = slice_items(endpoints, "endpoints")
    par_shown, par_more = slice_items(param_items, "parameters")
    tech_shown, tech_more = slice_items(tech_names, "technologies")

    vuln_items = [_slim_vuln(v) for v in vulns]
    vuln_shown, vuln_more = slice_items(vuln_items, "vulnerabilities")

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for v in vulns:
        s = str(v.get("severity", "info")).lower()
        if s not in sev_counts:
            s = "unknown"
        sev_counts[s] = sev_counts.get(s, 0) + 1

    root_digest = hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest()[:12]

    technologies_panel = []
    for t in tech_names[:50]:
        related = [_slim_vuln(v) for v in vulns if _vuln_matches_tech(v, t)][:30]
        technologies_panel.append(
            {
                "technology": t,
                "vulnerability_count": len(related),
                "vulnerabilities": related,
            }
        )

    phases = {
        "target": {
            "title": "Target",
            "key": "target",
            "total": 1,
            "truncated": 0,
            "items": [{"id": f"target_{root_digest}", "label": target[:120], "type": "target"}],
        },
        "discovery": {
            "title": "Subdomains",
            "key": "discovery",
            "total": len(subdomains),
            "truncated": sub_more,
            "items": [{"id": f"sub_{i}", "label": s[:100], "type": "subdomain"} for i, s in enumerate(sub_shown)],
        },
        "live_hosts": {
            "title": "Live hosts",
            "key": "live_hosts",
            "total": len(live_hosts),
            "truncated": live_more,
            "items": [
                {"id": f"live_{i}", "label": (u[:96] + "…") if len(u) > 96 else u, "url": u, "type": "live"}
                for i, u in enumerate(live_shown)
            ],
        },
        "ports": {
            "title": "Open ports",
            "key": "ports",
            "total": len(naabu_ports),
            "truncated": port_more,
            "items": [
                {"id": f"port_{i}", "label": p[:96], "type": "port", "detail": p}
                for i, p in enumerate(port_shown)
            ],
        },
        "services": {
            "title": "Services (nmap)",
            "key": "services",
            "total": len(services),
            "truncated": svc_more,
            "items": [
                {
                    "id": f"svc_{i}",
                    "label": (s["line"][:80] + "…") if len(s["line"]) > 80 else s["line"],
                    "host": s.get("host", ""),
                    "type": "service",
                }
                for i, s in enumerate(svc_shown)
            ],
        },
        "technologies": {
            "title": "Technologies",
            "key": "technologies",
            "total": len(tech_names),
            "truncated": tech_more,
            "items": [{"id": f"tech_{i}", "label": t[:80], "type": "technology"} for i, t in enumerate(tech_shown)],
        },
        "endpoints": {
            "title": "Endpoints",
            "key": "endpoints",
            "total": len(endpoints),
            "truncated": ep_more,
            "items": [
                {"id": f"ep_{i}", "label": (e[:96] + "…") if len(e) > 96 else e, "url": e, "type": "endpoint"}
                for i, e in enumerate(ep_shown)
            ],
        },
        "parameters": {
            "title": "Parameters (sample)",
            "key": "parameters",
            "total": len(param_items),
            "truncated": par_more,
            "items": [
                {
                    "id": f"par_{i}",
                    "label": f"{p['parameter']} @ {(p['url'][:60] + '…') if len(p['url']) > 60 else p['url']}",
                    "url": p["url"],
                    "parameter": p["parameter"],
                    "type": "parameter",
                }
                for i, p in enumerate(par_shown)
            ],
        },
        "final_targets": {
            "title": "Scan targets",
            "key": "final_targets",
            "total": len(final_targets),
            "truncated": ft_more,
            "items": [
                {"id": f"ft_{i}", "label": (u[:96] + "…") if len(u) > 96 else u, "url": u, "type": "final_target"}
                for i, u in enumerate(ft_shown)
            ],
        },
        "vulnerabilities": {
            "title": "Vulnerabilities",
            "key": "vulnerabilities",
            "total": len(vulns),
            "truncated": vuln_more,
            "items": vuln_shown,
        },
    }

    kill_chain_order = [
        "target",
        "discovery",
        "live_hosts",
        "ports",
        "services",
        "technologies",
        "endpoints",
        "parameters",
        "final_targets",
        "vulnerabilities",
    ]

    meta = {
        "scan_id": scan_id,
        "target": target,
        "status": scan.get("status", ""),
        "finding_count": len(vulns),
        "kill_chain_order": kill_chain_order,
        "counts": {
            "subdomains": len(subdomains),
            "live_hosts": len(live_hosts),
            "open_ports": len(naabu_ports),
            "services": len(services),
            "technologies": len(tech_names),
            "endpoints": len(endpoints),
            "parameters": len(param_items),
            "final_targets": len(final_targets),
            "vulnerabilities": len(vulns),
        },
    }

    return {
        "meta": meta,
        "stats": {"severity": sev_counts, "total_findings": len(vulns)},
        "phases": phases,
        "technologies_panel": technologies_panel,
    }
