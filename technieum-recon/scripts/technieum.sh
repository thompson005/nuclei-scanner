#!/usr/bin/env bash
set -uo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/go/bin:${HOME}/go/bin:${HOME}/.local/bin"

DOMAIN="${1:?ERROR: No target domain provided. Usage: $0 <domain> [templates_dir]}"
TEMPLATES_BASE="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${BASE_DIR}" || exit 1

DOMAIN_DIR="reports/${DOMAIN}"
PHASE1_DIR="${DOMAIN_DIR}/phase1"
PHASE2_DIR="${DOMAIN_DIR}/phase2"
LIVE_HOSTS="${PHASE1_DIR}/live_hosts.txt"
HOSTS_ONLY="${PHASE2_DIR}/live_hosts_hosts.txt"
NAABU_OUT="${PHASE2_DIR}/naabu.txt"
NAABU_WEB_TARGETS="${PHASE2_DIR}/naabu_web_targets.txt"
NMAP_HOSTS="${PHASE2_DIR}/nmap_hosts.txt"
NMAP_TXT="${PHASE2_DIR}/nmap_services.txt"
NMAP_XML="${PHASE2_DIR}/nmap_services.xml"
FINAL_TARGETS="${DOMAIN_DIR}/final_targets.txt"
SELECTED_TAGS_FILE="${DOMAIN_DIR}/selected_templates.txt"
SELECTED_FILES_FILE="${DOMAIN_DIR}/selected_template_files.txt"
OUTPUT_FILE="${DOMAIN_DIR}/raw_nuclei.json"

mkdir -p "${PHASE1_DIR}" "${PHASE2_DIR}"

echo "[TOOLS] ProjectDiscovery / recon toolchain (required for full coverage)"
_tool_version() {
  local bin="$1"
  if command -v "${bin}" &>/dev/null; then
    local v
    v="$("${bin}" -version 2>/dev/null | head -n 1 || true)"
    echo "[TOOLS]   OK ${bin}: ${v:-version unknown}"
  else
    echo "[TOOLS]   MISSING ${bin} — install ProjectDiscovery ${bin} or add to PATH"
  fi
}
_tool_version nuclei
_tool_version httpx
_tool_version naabu
_tool_version subfinder
_tool_version nmap

echo "[PHASE 1] Discovery start: ${DOMAIN}"
SCAN_MODE="${TECHNIEUM_SCAN_MODE:-deep}"
SUBFINDER_TIMEOUT="${SUBFINDER_TIMEOUT:-240}"
AMASS_TIMEOUT="${AMASS_TIMEOUT:-300}"
ASSETFINDER_TIMEOUT="${ASSETFINDER_TIMEOUT:-180}"
CHAOS_TIMEOUT="${CHAOS_TIMEOUT:-180}"
PIDS=()
if command -v subfinder &>/dev/null; then timeout "${SUBFINDER_TIMEOUT}" subfinder -d "${DOMAIN}" -all -silent -o "${PHASE1_DIR}/subfinder.txt" >/dev/null 2>&1 & PIDS+=($!); else touch "${PHASE1_DIR}/subfinder.txt"; fi
touch "${PHASE1_DIR}/amass.txt" "${PHASE1_DIR}/chaos.txt"
if [[ "$SCAN_MODE" != "quick" ]]; then
  if command -v amass &>/dev/null; then timeout "${AMASS_TIMEOUT}" amass enum -passive -d "${DOMAIN}" -o "${PHASE1_DIR}/amass.txt" >/dev/null 2>&1 & PIDS+=($!); fi
  if command -v chaos &>/dev/null; then timeout "${CHAOS_TIMEOUT}" chaos -d "${DOMAIN}" -silent -o "${PHASE1_DIR}/chaos.txt" >/dev/null 2>&1 & PIDS+=($!); fi
fi
if command -v assetfinder &>/dev/null; then timeout "${ASSETFINDER_TIMEOUT}" bash -lc "printf '%s\n' '${DOMAIN}' | assetfinder --subs-only > '${PHASE1_DIR}/assetfinder.txt'" >/dev/null 2>&1 & PIDS+=($!); else touch "${PHASE1_DIR}/assetfinder.txt"; fi
for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
cat "${PHASE1_DIR}/subfinder.txt" "${PHASE1_DIR}/amass.txt" "${PHASE1_DIR}/assetfinder.txt" "${PHASE1_DIR}/chaos.txt" 2>/dev/null | grep -v '^$' | sort -u > "${PHASE1_DIR}/all_subdomains.txt" || true
TOTAL_SUBS=$(wc -l < "${PHASE1_DIR}/all_subdomains.txt" 2>/dev/null | tr -d ' ' || echo "0")
[ "${TOTAL_SUBS}" -eq 0 ] 2>/dev/null && echo "${DOMAIN}" > "${PHASE1_DIR}/all_subdomains.txt"
if command -v httpx &>/dev/null; then
  if ! cat "${PHASE1_DIR}/all_subdomains.txt" | httpx -silent -timeout 15 -follow-redirects -mc 200,201,301,302,403,404,500 -o "${LIVE_HOSTS}" 2>/dev/null; then
    echo "[WARN] httpx URL probe failed or timed out — check live_hosts.txt"
  fi
  if ! cat "${PHASE1_DIR}/all_subdomains.txt" | httpx -silent -timeout 15 -follow-redirects -mc 200,201,301,302,403,404,500 -tech-detect -json -o "${PHASE1_DIR}/live_hosts.json" 2>/dev/null; then
    echo "[WARN] httpx -tech-detect failed or timed out — technologies.json may rely on whatweb only"
  fi
else
  echo "[WARN] httpx not installed — using placeholder live_hosts.json"
  sed 's|^|https://|' "${PHASE1_DIR}/all_subdomains.txt" > "${LIVE_HOSTS}"
  echo "[]" > "${PHASE1_DIR}/live_hosts.json"
fi
[ ! -s "${LIVE_HOSTS}" ] && echo "https://${DOMAIN}" > "${LIVE_HOSTS}"
python3 - "${PHASE1_DIR}/live_hosts.json" <<'PY' 2>/dev/null || true
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); lines=[l.strip() for l in (p.read_text(encoding='utf-8',errors='replace').splitlines() if p.exists() else []) if l.strip()]; out=[]
for line in lines:
    try:
        obj=json.loads(line); out.extend(obj if isinstance(obj,list) else [obj] if isinstance(obj,dict) else [])
    except Exception: pass
p.write_text(json.dumps(out,indent=2),encoding='utf-8')
PY
LIVE_FINAL=$(wc -l < "${LIVE_HOSTS}" 2>/dev/null | tr -d ' ' || echo "0")
echo "[P1] subdomains=${TOTAL_SUBS} live_hosts=${LIVE_FINAL}"

echo "[PHASE 2] Analysis start"
python3 - "${LIVE_HOSTS}" "${HOSTS_ONLY}" <<'PY' 2>/dev/null || touch "${HOSTS_ONLY}"
import sys,pathlib
from urllib.parse import urlparse
src=pathlib.Path(sys.argv[1]); out=pathlib.Path(sys.argv[2]); s=set()
for raw in src.read_text(encoding='utf-8',errors='replace').splitlines():
    t=raw.strip()
    if not t: continue
    h=(urlparse(t).hostname if "://" in t else t.split('/')[0].split(':')[0]).strip()
    if h: s.add(h)
out.write_text("\n".join(sorted(s))+("\n" if s else ""),encoding='utf-8')
PY
HOST_COUNT=$(wc -l < "${HOSTS_ONLY}" 2>/dev/null | tr -d ' ' || echo "0")
if [ "${HOST_COUNT}" -gt 0 ] 2>/dev/null && command -v naabu &>/dev/null; then
  if ! timeout 420 naabu -silent -l "${HOSTS_ONLY}" -top-ports "${NAABU_TOP_PORTS:-1000}" -rate "${NAABU_RATE:-1000}" -o "${NAABU_OUT}" 2>/dev/null; then
    echo "[WARN] naabu exited non-zero or timed out — naabu.txt may be partial"
    touch "${NAABU_OUT}"
  fi
else
  [ "${HOST_COUNT}" -gt 0 ] 2>/dev/null && echo "[WARN] naabu not installed — skipping port scan"
  touch "${NAABU_OUT}"
fi
OPEN_PORTS=$(wc -l < "${NAABU_OUT}" 2>/dev/null | tr -d ' ' || echo "0")
if command -v nmap &>/dev/null && [ "${OPEN_PORTS}" -gt 0 ] 2>/dev/null; then
  awk -F: '{print $1}' "${NAABU_OUT}" | grep -v '^$' | sort -u > "${NMAP_HOSTS}" || true
  [ -s "${NMAP_HOSTS}" ] && timeout 900 nmap -sV -Pn -T4 -iL "${NMAP_HOSTS}" -oN "${NMAP_TXT}" -oX "${NMAP_XML}" >/dev/null 2>&1 || true
fi
SCAN_MODE="${TECHNIEUM_SCAN_MODE:-deep}"
PIDS=()
GAU_TIMEOUT="${GAU_TIMEOUT:-240}"
KATANA_TIMEOUT="${KATANA_TIMEOUT:-240}"
WAYBACKURLS_TIMEOUT="${WAYBACKURLS_TIMEOUT:-240}"
touch "${PHASE2_DIR}/gau.txt" "${PHASE2_DIR}/katana.txt" "${PHASE2_DIR}/waybackurls.txt"
if [[ "$SCAN_MODE" == "quick" ]]; then
  echo "[QUICK MODE] Skipping GAU/Katana/waybackurls — using httpx results only"
  cp "${LIVE_HOSTS}" "${PHASE2_DIR}/all_endpoints.txt" 2>/dev/null || touch "${PHASE2_DIR}/all_endpoints.txt"
else
  if command -v gau &>/dev/null; then timeout "${GAU_TIMEOUT}" bash -lc "cat '${LIVE_HOSTS}' | gau --threads 5 > '${PHASE2_DIR}/gau.txt'" >/dev/null 2>&1 & PIDS+=($!); fi
  if command -v katana &>/dev/null; then timeout "${KATANA_TIMEOUT}" katana -list "${LIVE_HOSTS}" -silent -d 3 -o "${PHASE2_DIR}/katana.txt" >/dev/null 2>&1 & PIDS+=($!); fi
  if command -v waybackurls &>/dev/null; then timeout "${WAYBACKURLS_TIMEOUT}" bash -lc "cat '${LIVE_HOSTS}' | waybackurls > '${PHASE2_DIR}/waybackurls.txt'" >/dev/null 2>&1 & PIDS+=($!); fi
  for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
  cat "${PHASE2_DIR}/gau.txt" "${PHASE2_DIR}/katana.txt" "${PHASE2_DIR}/waybackurls.txt" 2>/dev/null | grep -v '^$' | sort -u > "${PHASE2_DIR}/all_endpoints.txt" || true
fi
if command -v jq &>/dev/null; then jq -R -s -c 'split("\n")|map(select(. != ""))' < "${PHASE2_DIR}/all_endpoints.txt" > "${PHASE2_DIR}/endpoints.json" 2>/dev/null || echo "[]" > "${PHASE2_DIR}/endpoints.json"; else python3 -c "import json;lines=[l.strip() for l in open('${PHASE2_DIR}/all_endpoints.txt') if l.strip()];json.dump(lines,open('${PHASE2_DIR}/endpoints.json','w'))" 2>/dev/null || echo "[]" > "${PHASE2_DIR}/endpoints.json"; fi
if command -v whatweb &>/dev/null; then timeout 300 whatweb -i "${LIVE_HOSTS}" --log-json="${PHASE2_DIR}/technologies.json" 2>/dev/null || echo "[]" > "${PHASE2_DIR}/technologies.json"; else echo "[]" > "${PHASE2_DIR}/technologies.json"; fi
python3 - "${PHASE2_DIR}/technologies.json" <<'PY' 2>/dev/null || echo "[]" > "${PHASE2_DIR}/technologies.json"
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]); raw=p.read_text(encoding='utf-8',errors='replace').strip() if p.exists() else ""; out=[]
if raw:
  try:
    d=json.loads(raw); out=d if isinstance(d,list) else [d] if isinstance(d,dict) else []
  except json.JSONDecodeError:
    for line in raw.splitlines():
      line=line.strip()
      if not line: continue
      try:
        c=json.loads(line); out.extend(c if isinstance(c,list) else [c] if isinstance(c,dict) else [])
      except Exception: pass
p.write_text(json.dumps(out,indent=2),encoding='utf-8')
PY
if command -v arjun &>/dev/null; then timeout 300 arjun -i "${LIVE_HOSTS}" -oJ "${PHASE2_DIR}/parameters.json" 2>/dev/null || echo "{}" > "${PHASE2_DIR}/parameters.json"; else echo "{}" > "${PHASE2_DIR}/parameters.json"; fi
ENDPOINT_COUNT=$(wc -l < "${PHASE2_DIR}/all_endpoints.txt" 2>/dev/null | tr -d ' ' || echo "0")
echo "[P2] endpoints=${ENDPOINT_COUNT} open_ports=${OPEN_PORTS}"

echo "[PHASE 4] Aggregation start"
python3 - "${NAABU_OUT}" "${NAABU_WEB_TARGETS}" <<'PY' 2>/dev/null || touch "${NAABU_WEB_TARGETS}"
import sys,pathlib
na=pathlib.Path(sys.argv[1]); out=pathlib.Path(sys.argv[2]); h={'443','8443','9443'}; w={'80','81','3000','5000','7001','7002','8000','8080','8081','8443','8888','9000','9443','443'}; t=set()
if not na.exists(): out.write_text("",encoding='utf-8'); raise SystemExit(0)
for line in na.read_text(encoding='utf-8',errors='replace').splitlines():
  s=line.strip()
  if not s or ':' not in s: continue
  host,port=s.rsplit(':',1); host=host.strip(); port=port.strip()
  if not host or port not in w: continue
  sch='https' if port in h else 'http'
  t.add(f'{sch}://{host}' if (sch=='http' and port=='80') or (sch=='https' and port=='443') else f'{sch}://{host}:{port}')
out.write_text("\n".join(sorted(t))+("\n" if t else ""),encoding='utf-8')
PY
{ cat "${LIVE_HOSTS}" 2>/dev/null || true; cat "${PHASE2_DIR}/all_endpoints.txt" 2>/dev/null || true; cat "${NAABU_WEB_TARGETS}" 2>/dev/null || true; } | grep -v '^$' | sort -u > "${FINAL_TARGETS}" || true
[ ! -s "${FINAL_TARGETS}" ] && echo "https://${DOMAIN}" > "${FINAL_TARGETS}"
FINAL_COUNT=$(wc -l < "${FINAL_TARGETS}" 2>/dev/null | tr -d ' ' || echo "0")
echo "[P4] final_targets=${FINAL_COUNT}"

echo "[INFO] Phase 3 (AI selection) and Phase 5 (ProjectDiscovery nuclei) are executed by Python orchestrator."
[ -f "${PHASE1_DIR}/all_subdomains.txt" ] && TOTAL_SUBS=$(wc -l < "${PHASE1_DIR}/all_subdomains.txt" | tr -d ' ') || TOTAL_SUBS=0
[ -f "${PHASE2_DIR}/all_endpoints.txt" ] && ENDPOINT_COUNT=$(wc -l < "${PHASE2_DIR}/all_endpoints.txt" | tr -d ' ') || ENDPOINT_COUNT=0
echo "[SUMMARY] target=${DOMAIN} subdomains=${TOTAL_SUBS} live_hosts=${LIVE_FINAL} endpoints=${ENDPOINT_COUNT} final_targets=${FINAL_COUNT}"
