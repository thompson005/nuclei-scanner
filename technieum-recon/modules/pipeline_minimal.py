"""Minimal Python recon pipeline used when WSL/full bash recon is unavailable."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import concurrent.futures
from html import unescape
from urllib.parse import urljoin, urlparse

import requests

from config import REPORTS_DIR

# Common ports to probe when running in minimal mode (no naabu/nmap available)
_PROBE_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445,
    465, 587, 636, 993, 995, 1433, 1521, 2375, 2376,
    3000, 3306, 5000, 5432, 5601, 6379, 7474, 8000,
    8080, 8161, 8443, 8888, 9000, 9200, 9300, 11211,
    27017, 27018,
]

# Port → service name (for minimal nmap-style output)
_PORT_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 636: "ldaps",
    993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    2375: "docker", 2376: "docker-s", 3000: "ppp", 3306: "mysql",
    5000: "upnp", 5432: "postgresql", 5601: "kibana", 6379: "redis",
    7474: "neo4j", 8000: "http-alt", 8080: "http-proxy", 8161: "activemq",
    8443: "https-alt", 8888: "sun-answerbook", 9000: "cslistener",
    9200: "elasticsearch", 9300: "elasticsearch-c", 11211: "memcache",
    27017: "mongod", 27018: "mongod",
}


def _log(log_callback, msg: str) -> None:
    if log_callback:
        log_callback(msg)


def _write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _write_lines(path: str, rows: list[str]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(rows) + ("\n" if rows else ""))


def _title_from_html(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", unescape(match.group(1))).strip()[:180]


def _hrefs_from_html(base_url: str, body: str, limit: int = 250) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for match in re.finditer(r"""href=["']([^"'#\s]+)["']""", body or "", re.IGNORECASE):
        href = match.group(1).strip()
        if href.startswith(("mailto:", "tel:", "javascript:")):
            continue
        url = urljoin(base_url, href)
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            continue
        normalized = parsed._replace(fragment="").geturl()
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
        if len(out) >= limit:
            break
    return out


def _probe_ports(host: str, ports: list[int], timeout: float = 2.0) -> list[int]:
    """Try socket connections to discover open ports. Returns list of open port numbers."""
    open_ports: list[int] = []

    def _check(port: int) -> int | None:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port
        except (OSError, socket.timeout, ConnectionRefusedError):
            return None

    # Probe in parallel (max 30 concurrent workers to avoid fd exhaustion)
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        futures = {pool.submit(_check, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures, timeout=timeout * 3 + 5):
            result = future.result()
            if result is not None:
                open_ports.append(result)

    return sorted(open_ports)


def _fingerprints(headers: dict, title: str, body: str, final_url: str) -> list[str]:
    blob = " ".join(
        str(x).lower()
        for x in [
            title,
            final_url,
            headers.get("server", ""),
            headers.get("x-powered-by", ""),
            headers.get("x-generator", ""),
            headers.get("set-cookie", ""),
            body[:8000],
        ]
    )
    checks = {
        "cloudflare": ["cloudflare", "__cf_bm", "cf-cache-status"],
        "nginx": ["nginx"],
        "apache": ["apache"],
        "iis": ["microsoft-iis", "iis"],
        "php": ["php", "x-powered-by: php", ".php"],
        "aspnet": ["asp.net", "aspnet", "aspx"],
        "nodejs": ["node.js", "nodejs", "express"],
        "express": ["express"],
        "nextjs": ["next.js", "__next", "nextjs"],
        "react": ["react", "react-dom"],
        "vuejs": ["vue", "vuejs"],
        "angular": ["angular"],
        "wordpress": ["wp-content", "wp-json", "wordpress"],
        "graphql": ["graphql"],
        "api": ["/api/", "openapi", "swagger"],
    }
    found = []
    for tech, needles in checks.items():
        if any(n in blob for n in needles):
            found.append(tech)
    return sorted(set(found))


def _probe_extra_hosts(
    base_host: str,
    endpoints: list[str],
    session: requests.Session,
    log_callback=None,
    max_hosts: int = 8,
    timeout: int = 8,
) -> list[dict]:
    """
    Plan B: probe each unique hostname found in discovered endpoints.
    Returns a list of live_host rows with tech fingerprints.
    Only probes hosts that share the root domain (subdomains) or are in the
    same IP space — avoids crawling entirely unrelated third-party domains.
    """
    seen_hosts: set[str] = {base_host}
    extra_rows: list[dict] = []

    # Extract unique hostnames from endpoint URLs
    candidate_hosts: list[str] = []
    root_parts = base_host.lower().split(".")
    root_apex = ".".join(root_parts[-2:]) if len(root_parts) >= 2 else base_host

    for url in endpoints:
        try:
            h = urlparse(url).hostname or ""
        except Exception:
            continue
        if not h or h in seen_hosts:
            continue
        # Only include subdomains of the same apex domain
        if not h.lower().endswith(root_apex):
            continue
        seen_hosts.add(h)
        candidate_hosts.append(h)
        if len(candidate_hosts) >= max_hosts:
            break

    if not candidate_hosts:
        return []

    _log(log_callback, f"[FALLBACK] Plan B: probing {len(candidate_hosts)} subdomains for tech fingerprints…")

    for h in candidate_hosts:
        for scheme in ("https", "http"):
            url = f"{scheme}://{h}"
            try:
                r = session.get(url, timeout=timeout, allow_redirects=True)
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                body = r.text
                title = _title_from_html(body)
                sub_tech = _fingerprints(hdrs, title, body, r.url)
                row = {
                    "url": r.url,
                    "host": h,
                    "title": title,
                    "status_code": r.status_code,
                    "webserver": hdrs.get("server", ""),
                    "server": hdrs.get("server", ""),
                    "tech": sub_tech,
                    "pipeline": "minimal_python_subdomain",
                }
                extra_rows.append(row)
                if sub_tech:
                    _log(log_callback, f"[FALLBACK]   {h}: {sub_tech[:5]}")
                break
            except requests.RequestException:
                continue

    return extra_rows


_DEEP_TOOLS = [
    ("katana",       ["-u", "{url}", "-silent", "-d", "3"]),
    ("gau",          ["{domain}", "--threads", "5"]),
    ("waybackurls",  ["{domain}"]),
]


def _deep_crawl_native(domain: str, base_url: str, log_cb) -> list[str]:
    """Try katana/gau/waybackurls from PATH; return all discovered URLs."""
    urls: list[str] = []
    found_any = False
    for tool, args_template in _DEEP_TOOLS:
        exe = shutil.which(tool)
        if not exe:
            _log(log_cb, f"[DEEP] {tool} not found in PATH — skipping")
            continue
        found_any = True
        try:
            args = [exe] + [
                a.replace("{url}", base_url).replace("{domain}", domain)
                for a in args_template
            ]
            _log(log_cb, f"[DEEP] Running {tool}…")
            result = subprocess.run(args, capture_output=True, text=True, timeout=180,
                                    encoding="utf-8", errors="replace")
            before = len(urls)
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("http"):
                    urls.append(line)
            _log(log_cb, f"[DEEP] {tool}: +{len(urls) - before} URLs ({len(urls)} total)")
        except subprocess.TimeoutExpired:
            _log(log_cb, f"[DEEP] {tool} timed out after 180s")
        except Exception as exc:
            _log(log_cb, f"[DEEP] {tool} error: {exc}")
    if not found_any:
        _log(log_cb, "[DEEP] No native crawl tools found (katana/gau/waybackurls). "
                     "Install them or run in WSL for full deep-mode coverage.")
    return urls


def run_minimal_pipeline(target_domain: str, log_callback=None, scan_mode: str = "quick") -> dict:
    """
    Create the phase artifacts required by Phase 3 and Phase 5 without WSL.
    This is intentionally lightweight and does not replace full subdomain/port recon.
    """
    domain_dir = os.path.join(REPORTS_DIR, target_domain)
    phase1_dir = os.path.join(domain_dir, "phase1")
    phase2_dir = os.path.join(domain_dir, "phase2")
    os.makedirs(phase1_dir, exist_ok=True)
    os.makedirs(phase2_dir, exist_ok=True)

    _log(log_callback, "[FALLBACK] Minimal Python recon start (WSL/full bash unavailable).")

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Technieum-Recon/2.0 (+https://technieum.local)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })

    response = None
    errors = []
    for url in (f"https://{target_domain}", f"http://{target_domain}"):
        try:
            response = session.get(url, timeout=15, allow_redirects=True)
            break
        except requests.RequestException as exc:
            errors.append(f"{url}: {exc}")

    if response is None:
        base_url = f"https://{target_domain}"
        title = ""
        headers = {}
        body = ""
        status_code = None
        _log(log_callback, "[FALLBACK] HTTP probe failed; using target URL only.")
        for err in errors[:2]:
            _log(log_callback, f"[FALLBACK]   {err}")
    else:
        base_url = response.url
        title = _title_from_html(response.text)
        headers = {k.lower(): v for k, v in response.headers.items()}
        body = response.text
        status_code = response.status_code
        _log(log_callback, f"[FALLBACK] HTTP probe: {status_code} {base_url}")
        if title:
            _log(log_callback, f"[FALLBACK] Page title: {title[:120]}")

    endpoints = [base_url]
    endpoints.extend(_hrefs_from_html(base_url, body))
    endpoints = sorted(dict.fromkeys(endpoints))

    # Scope endpoints to the target's apex domain — prevents external domains
    # (facebook.com, twitter.com, etc.) from landing in final_targets.txt
    _apex_parts = target_domain.lower().split(".")
    _root_apex = ".".join(_apex_parts[-2:]) if len(_apex_parts) >= 2 else target_domain.lower()
    scoped_endpoints: list[str] = []
    for _u in endpoints:
        try:
            _h = urlparse(_u).hostname or ""
            if not _h or _h.lower().endswith(_root_apex):
                scoped_endpoints.append(_u)
        except Exception:
            scoped_endpoints.append(_u)
    endpoints = scoped_endpoints

    if scan_mode == "deep":
        _log(log_callback, "[DEEP] Deep mode — attempting native crawl tools (katana/gau/waybackurls)…")
        deep_urls = _deep_crawl_native(target_domain, base_url, log_callback)
        if deep_urls:
            # Scope deep URLs to apex domain before merging
            deep_scoped: list[str] = []
            for _u in deep_urls:
                try:
                    _h = urlparse(_u).hostname or ""
                    if not _h or _h.lower().endswith(_root_apex):
                        deep_scoped.append(_u)
                except Exception:
                    deep_scoped.append(_u)
            combined = list(dict.fromkeys(endpoints + deep_scoped))
            _log(log_callback, f"[DEEP] Total endpoints after crawl: {len(combined)} (+{len(combined) - len(endpoints)} new)")
            endpoints = combined

    tech = _fingerprints(headers, title, body, base_url)
    host = urlparse(base_url).hostname or target_domain
    live_row = {
        "url": base_url,
        "host": host,
        "title": title,
        "status_code": status_code,
        "webserver": headers.get("server", ""),
        "server": headers.get("server", ""),
        "tech": tech,
        "pipeline": "minimal_python",
    }
    if "cloudflare" in tech:
        live_row["cdn_name"] = "cloudflare"

    # ── Port probing (replaces empty naabu.txt in fallback mode) ─────────
    _log(log_callback, f"[FALLBACK] Port probing {host} ({len(_PROBE_PORTS)} ports, 2s timeout)…")
    open_ports = _probe_ports(host, _PROBE_PORTS, timeout=2.0)
    if open_ports:
        _log(log_callback, f"[FALLBACK] Open ports: {open_ports}")
    else:
        _log(log_callback, "[FALLBACK] No extra open ports detected (HTTP/HTTPS may still work).")

    naabu_lines = [f"{host}:{p}" for p in open_ports]
    # Minimal nmap-style service lines for Phase 3 service seed tags
    nmap_lines = [
        f"{p}/tcp   open  {_PORT_SERVICES.get(p, 'unknown')}"
        for p in open_ports
    ]

    # ── Plan B: probe subdomains discovered in page links ─────────────────
    extra_rows = _probe_extra_hosts(host, endpoints, session, log_callback)
    all_live_rows = [live_row] + extra_rows

    # Aggregate tech from all probed hosts — gives AI a richer fingerprint
    all_tech: list[str] = list(tech)
    for row in extra_rows:
        for t in row.get("tech", []):
            if t not in all_tech:
                all_tech.append(t)
    extra_hosts = [row["host"] for row in extra_rows]

    _write_lines(os.path.join(phase1_dir, "all_subdomains.txt"), [target_domain] + extra_hosts)
    _write_lines(os.path.join(phase1_dir, "live_hosts.txt"), [row["url"] for row in all_live_rows])
    _write_json(os.path.join(phase1_dir, "live_hosts.json"), all_live_rows)
    _write_lines(os.path.join(phase2_dir, "live_hosts_hosts.txt"), [host] + extra_hosts)
    _write_lines(os.path.join(phase2_dir, "all_endpoints.txt"), endpoints)
    _write_json(os.path.join(phase2_dir, "endpoints.json"), endpoints)
    _write_json(
        os.path.join(phase2_dir, "technologies.json"),
        [{"name": item, "source": "minimal-http"} for item in all_tech],
    )
    _write_lines(os.path.join(phase2_dir, "naabu.txt"), naabu_lines)
    _write_lines(os.path.join(phase2_dir, "naabu_web_targets.txt"), [
        f"http://{host}:{p}" if p not in (443, 8443) else f"https://{host}:{p}"
        for p in open_ports
        if p in (80, 443, 8000, 8080, 8443, 3000, 5000, 9000)
    ])
    _write_lines(os.path.join(phase2_dir, "nmap_services.txt"), nmap_lines)
    _write_lines(os.path.join(domain_dir, "final_targets.txt"), endpoints or [base_url])

    _log(
        log_callback,
        f"[FALLBACK] Artifacts ready: live_hosts={len(all_live_rows)} endpoints={len(endpoints)} "
        f"tech={len(all_tech)} open_ports={len(open_ports)}",
    )
    return {"base_url": base_url, "endpoints": len(endpoints), "technologies": all_tech, "open_ports": open_ports}
