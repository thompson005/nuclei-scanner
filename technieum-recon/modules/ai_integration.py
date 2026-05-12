"""
Technieum Recon Workflow — AI Integration (Phases 3 & 6)
Phase 3: Intelligent Nuclei template selection using real template index
Phase 6: AI-powered false-positive validation of scan results
OpenAI-only mode
"""
import os
import json
import re
import xml.etree.ElementTree as ET
from config import (
    OPENAI_API_KEY, OPENAI_MODEL,
    REPORTS_DIR, TEMPLATES_DIR, NUCLEI_USE_ALL_TEMPLATES,
)
from modules.jsonutil import load_json_flexible, as_list, load_jsonl

# Validate at most this many findings per LLM call (avoid truncation / token limits)
VALIDATION_BATCH_SIZE = int(os.getenv("AI_VALIDATION_BATCH_SIZE", "25"))
# Hard cap for resolved template files selected in Phase 3.
PHASE3_MAX_TEMPLATES = int(os.getenv("AI_PHASE3_MAX_TEMPLATES", "5000"))

# ── In-memory cache for template tag summary ──────────────────────────
# Reading + parsing the 5MB JSON on every Phase 3 call costs ~800ms.
# Cache it and only reload when the file's mtime changes.
_TAG_SUMMARY_CACHE: dict | None = None
_TAG_SUMMARY_MTIME: float = 0.0
# Optional minimum template target for large scans (0 disables expansion).
PHASE3_MIN_TEMPLATES = int(os.getenv("AI_PHASE3_MIN_TEMPLATES", "0"))
PHASE3_EXPAND_BY_TECH = os.getenv("AI_PHASE3_EXPAND_BY_TECH", "1").strip().lower() in (
    "1", "true", "yes", "on",
)
PHASE3_JSON_MODE = os.getenv("AI_PHASE3_JSON_MODE", "1").strip().lower() in (
    "1", "true", "yes", "on",
)


# ── AI Client Imports ──────────────────────────────────────────────────
try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

# ═══════════════════════════════════════════════════════════════════════
#  AI CLIENT ABSTRACTION
# ═══════════════════════════════════════════════════════════════════════

def _call_openai(
    system_prompt: str,
    user_prompt: str,
    max_tokens: int = 4096,
    *,
    json_mode: bool = False,
) -> str:
    if not (OPENAI_API_KEY and OpenAI):
        return ""
    try:
        client = OpenAI(api_key=OPENAI_API_KEY)
        kwargs = {
            "model": OPENAI_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
            "max_tokens": max_tokens,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        try:
            response = client.chat.completions.create(**kwargs)
        except TypeError:
            # Older SDK/model combinations may reject response_format; retry plain text.
            kwargs.pop("response_format", None)
            response = client.chat.completions.create(**kwargs)
        msg = response.choices[0].message.content
        return (msg or "").strip()
    except Exception as e:
        print(f"[AI] OpenAI failed: {e}")
        return ""


def _call_llm(
    system_prompt: str,
    user_prompt: str,
    max_tokens: int = 4096,
    *,
    prefer: str = "auto",
    json_mode: bool = False,
) -> str:
    _ = prefer
    return _call_openai(system_prompt, user_prompt, max_tokens, json_mode=json_mode)


def probe_ai_providers() -> dict:
    """Connectivity smoke test: OpenAI."""
    ping_sys = "You reply with one word only."
    ping_user = "Say OK"
    o = _call_openai(ping_sys, ping_user, max_tokens=16)
    return {
        "openai": {
            "ok": bool(o),
            "role": "Phase 3 + Phase 6 AI workflow",
            "preview": (o or "")[:100],
        },
        "openai_model": OPENAI_MODEL,
    }


def _parse_json_from_response(raw: str) -> list:
    """Extract JSON array from LLM response, handling markdown fences."""
    if not raw:
        return []
    # Strip markdown code fences
    if "```" in raw:
        match = re.search(r'```(?:json)?\s*\n?(.*?)```', raw, re.DOTALL)
        if match:
            raw = match.group(1).strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Try to find array in text
        match = re.search(r'\[.*\]', raw, re.DOTALL)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
    return []


def _parse_tags_from_response(raw: str) -> list:
    """Parse either ["tag"] or {"tags":["tag"]} from Phase 3 model output."""
    if not raw:
        return []
    cleaned = raw
    if "```" in cleaned:
        match = re.search(r'```(?:json)?\s*\n?(.*?)```', cleaned, re.DOTALL)
        if match:
            cleaned = match.group(1).strip()
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            tags = obj.get("tags")
            return tags if isinstance(tags, list) else []
        if isinstance(obj, list):
            return obj
    except json.JSONDecodeError:
        pass
    return _parse_json_from_response(raw)


# ═══════════════════════════════════════════════════════════════════════
#  TEMPLATE INDEX — Maps real .yaml files for AI selection
# ═══════════════════════════════════════════════════════════════════════

def _build_template_tag_summary() -> dict:
    """Build a tag → template files mapping from the nucleivault directory.

    The parsed result is cached in-process and only reloaded when the summary
    file changes on disk (mtime check). This avoids parsing 5MB of JSON on
    every Phase 3 call (~800ms → ~2ms on cache hit).
    """
    global _TAG_SUMMARY_CACHE, _TAG_SUMMARY_MTIME

    scripts_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts")
    summary_path = os.path.join(scripts_dir, "template_tags_summary.json")

    if os.path.isfile(summary_path):
        try:
            mtime = os.path.getmtime(summary_path)
        except OSError:
            mtime = 0.0

        # Return cached result if the file hasn't changed
        if _TAG_SUMMARY_CACHE is not None and mtime == _TAG_SUMMARY_MTIME:
            return _TAG_SUMMARY_CACHE

        try:
            with open(summary_path, "r", encoding="utf-8", errors="replace") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict) and raw:
                normalized = {}
                for raw_tag, files in raw.items():
                    tag = str(raw_tag).strip().lower()
                    if not tag:
                        continue
                    items = []
                    if isinstance(files, list):
                        for f in files:
                            if isinstance(f, str) and f.strip():
                                items.append(f.strip().replace("\\", "/"))
                    if items:
                        normalized[tag] = items[:50]
                if normalized:
                    print(f"[TEMPLATE INDEX] Loaded summary: {len(normalized)} unique tags (cache refreshed)")
                    _TAG_SUMMARY_CACHE = normalized
                    _TAG_SUMMARY_MTIME = mtime
                    return normalized
        except Exception:
            pass

    tag_map = {}
    templates_dir = TEMPLATES_DIR

    if not os.path.isdir(templates_dir):
        return {}

    count = 0
    for root, _dirs, files in os.walk(templates_dir):
        for fname in files:
            if not fname.endswith(".yaml"):
                continue
            count += 1
            # Quick parse: extract tags from header lines
            try:
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, templates_dir).replace("\\", "/")
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    for i, line in enumerate(fh):
                        if i > 120:
                            break
                        stripped = line.strip()
                        if stripped.startswith("tags:"):
                            tags_str = stripped[5:].strip().strip('"').strip("'")
                            for tag in tags_str.split(","):
                                tag = tag.strip().lower()
                                if tag:
                                    if tag not in tag_map:
                                        tag_map[tag] = []
                                    if len(tag_map[tag]) < 50:
                                        tag_map[tag].append(rel_path)
                            break
            except Exception:
                pass

    print(f"[TEMPLATE INDEX] Scanned {count} templates, found {len(tag_map)} unique tags")
    return tag_map


# Cache the tag map at module level (built on first use)
_TEMPLATE_TAG_CACHE = None
_TEMPLATE_FILE_INVENTORY = None
_TEMPLATE_BASENAME_MAP = None


def _get_tag_map() -> dict:
    global _TEMPLATE_TAG_CACHE
    if _TEMPLATE_TAG_CACHE is None:
        _TEMPLATE_TAG_CACHE = _build_template_tag_summary()
    return _TEMPLATE_TAG_CACHE


def _resolve_tags_to_files(tags: list) -> list:
    """Given a list of tags, resolve them to actual template file paths."""
    tag_map = _get_tag_map()
    basename_map = _get_template_basename_map()
    resolved = []
    seen = set()

    for tag in tags:
        tag_lower = tag.strip().lower()
        if tag_lower in tag_map:
            for fname in tag_map[tag_lower]:
                raw = str(fname).strip().replace("\\", "/")
                if not raw:
                    continue
                # New summaries store relative paths. Older summaries store only basename.
                if "/" in raw:
                    if raw not in seen:
                        seen.add(raw)
                        resolved.append(raw)
                    continue
                for rel in basename_map.get(raw.lower(), []):
                    if rel not in seen:
                        seen.add(rel)
                        resolved.append(rel)

    return resolved


def _normalize_resolved_template_paths(paths: list) -> list:
    """
    Normalize resolved template paths to relative, POSIX-style paths and dedupe.
    """
    out = []
    seen = set()
    for p in paths:
        if not p:
            continue
        sp = str(p).strip().replace("\\", "/")
        if not sp or sp in seen:
            continue
        seen.add(sp)
        out.append(sp)
    return out


def _get_template_file_inventory() -> list:
    """Return cached list of all template file paths relative to TEMPLATES_DIR."""
    global _TEMPLATE_FILE_INVENTORY
    if _TEMPLATE_FILE_INVENTORY is not None:
        return _TEMPLATE_FILE_INVENTORY
    inventory = []
    if os.path.isdir(TEMPLATES_DIR):
        for root, _dirs, files in os.walk(TEMPLATES_DIR):
            for fname in files:
                if not (fname.endswith(".yaml") or fname.endswith(".yml")):
                    continue
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, TEMPLATES_DIR).replace("\\", "/")
                inventory.append(rel)
    _TEMPLATE_FILE_INVENTORY = inventory
    return inventory


def _get_template_basename_map() -> dict:
    """Map lowercase basename -> relative template paths for legacy summary compatibility."""
    global _TEMPLATE_BASENAME_MAP
    if _TEMPLATE_BASENAME_MAP is not None:
        return _TEMPLATE_BASENAME_MAP
    m = {}
    for rel in _get_template_file_inventory():
        base = os.path.basename(rel).strip().lower()
        if not base:
            continue
        m.setdefault(base, []).append(rel)
    _TEMPLATE_BASENAME_MAP = m
    return m


def _expand_templates_by_technology(
    current: list,
    tech_list: list,
    *,
    min_count: int,
    max_count: int,
) -> list:
    """
    Expand template list using technology-aware filename/path matching.
    - First fills from tech-matching templates.
    - Then fills from high-signal security categories.
    - Finally fills from remaining inventory if needed.
    """
    if min_count <= 0:
        return current

    out = _normalize_resolved_template_paths(current)
    seen = set(out)
    if len(out) >= min_count:
        return out[:max_count] if max_count > 0 else out

    inventory = _get_template_file_inventory()
    if not inventory:
        return out

    tech_tokens = []
    for t in (tech_list or []):
        tt = str(t).strip().lower()
        if len(tt) >= 3:
            tech_tokens.append(tt)
    tech_tokens = sorted(set(tech_tokens))

    risk_tokens = [
        "cve", "exposure", "misconfig", "default-login", "unauth", "rce",
        "sqli", "xss", "lfi", "ssrf", "redirect", "traversal", "injection",
        "auth", "login", "admin", "panel", "config", "disclosure", "takeover",
    ]

    tech_hits = []
    risk_hits = []
    other_hits = []
    for rel in inventory:
        if rel in seen:
            continue
        low = rel.lower()
        if any(tok in low for tok in tech_tokens):
            tech_hits.append(rel)
        elif any(tok in low for tok in risk_tokens):
            risk_hits.append(rel)
        else:
            other_hits.append(rel)

    def _extend(bucket: list):
        for rel in bucket:
            if rel in seen:
                continue
            out.append(rel)
            seen.add(rel)
            if max_count > 0 and len(out) >= max_count:
                return True
            if len(out) >= min_count:
                return True
        return False

    _extend(tech_hits) or _extend(risk_hits) or _extend(other_hits)
    return out[:max_count] if max_count > 0 else out


# ═══════════════════════════════════════════════════════════════════════
#  PHASE 3 — Template list for Nuclei (all files OR AI-assisted tags)
# ═══════════════════════════════════════════════════════════════════════


def write_full_template_inventory(target_domain: str, log_callback=None) -> str:
    """
    Register every *.yaml under TEMPLATES_DIR for Phase 5 (-tl).
    No LLM calls. Returns path to selected_templates.json.
    """
    def _log(msg):
        if log_callback:
            log_callback(msg)

    output_json = os.path.join(REPORTS_DIR, target_domain, "selected_templates.json")
    output_txt = os.path.join(REPORTS_DIR, target_domain, "selected_templates.txt")
    output_files = os.path.join(REPORTS_DIR, target_domain, "selected_template_files.txt")

    inventory = _get_template_file_inventory()
    os.makedirs(os.path.dirname(output_json), exist_ok=True)

    _log("[PHASE 3] ▶ Full template inventory mode (NUCLEI_USE_ALL_TEMPLATES) — no AI for selection.")
    _log(f"[PHASE 3]   Registering {len(inventory)} template files from {TEMPLATES_DIR}")

    meta = {
        "mode": "all_templates",
        "template_count": len(inventory),
        "templates_dir": TEMPLATES_DIR,
        "note": "AI is not used for template picking; Phase 6 uses AI for false-positive review only.",
    }
    with open(output_json, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    with open(output_txt, "w", encoding="utf-8") as f:
        f.write("")

    with open(output_files, "w", encoding="utf-8") as f:
        if inventory:
            f.write("\n".join(inventory) + "\n")

    _log(f"[PHASE 3] ✔ Wrote selected_template_files.txt ({len(inventory)} paths)")
    return output_json


def _compact_http_summary(rows: list) -> dict:
    """Return a small target summary for Phase 3 prompts."""
    first = next((r for r in rows if isinstance(r, dict)), None)
    if not first:
        return {}
    keys = [
        "url", "host", "status_code", "webserver", "server",
        "cdn", "cdn_name", "title", "tech", "technologies", "pipeline",
    ]
    out = {}
    for key in keys:
        val = first.get(key)
        if val in (None, "", [], {}):
            continue
        if isinstance(val, str):
            out[key] = val[:240]
        elif isinstance(val, list):
            out[key] = val[:30]
        else:
            out[key] = val
    return out


# Tags that are quality/severity markers in some community collections, not
# meaningful template-selection signals — exclude from the AI candidate list.
_NOISE_TAGS = frozenset({
    # Severity / quality markers used as tags in community collections
    "production", "candidate", "low", "medium", "high", "critical", "info",
    "informational", "unknown", "test", "testing", "todo", "wip", "draft",
    "deprecated", "template", "nuclei", "yaml", "poc", "exploit", "scanner",
    "new", "old", "updated", "v1", "v2", "v3",
    # Generic catch-all labels that pollute AI candidate lists
    "other", "cve-less", "vuln", "plugins", "themes", "generic", "misc",
    "common", "general", "all", "any", "various", "multiple", "default",
    "unclassified", "uncategorized",
})


# ── Plan A: Universal baseline ─────────────────────────────────────────────
# Tags that apply to EVERY web target regardless of detected tech stack.
# These cover universal attack surface (injection, auth, exposure, misconfig)
# so a target is never left with zero coverage in a whole attack category.
_UNIVERSAL_BASELINE_TAGS: list[str] = [
    # Injection / code execution
    "xss", "sqli", "lfi", "rce", "ssrf",
    # Auth & access control
    "default-login", "unauth",
    # Information exposure
    "exposure", "backup", "debug",
    # Web misconfiguration
    "misconfig", "cors", "redirect",
    # SSL / transport
    "ssl", "tls",
    # Fingerprinting
    "tech", "detect",
    # CVE coverage
    "cve",
]

# ── Plan C: Attack-category coverage floor ─────────────────────────────────
# If the final tag list is missing an entire attack category, auto-add the
# highest-template-count tag from that category so no category is skipped.
_COVERAGE_CATEGORIES: dict[str, list[str]] = {
    "injection":  ["sqli", "xss", "lfi", "rce", "ssrf", "xxe", "injection", "ssti", "idor"],
    "auth":       ["default-login", "unauth", "auth-bypass", "bypass", "credentials"],
    "exposure":   ["exposure", "backup", "debug", "logs", "disclosure", "secrets"],
    "misconfig":  ["misconfig", "cors", "redirect", "headers"],
    "panel":      ["panel", "login", "admin"],
    "cve":        ["cve", "cve2024", "cve2023", "cve2022"],
}


def _apply_baseline_and_floor(
    selected_tags: list[str],
    tag_map: dict,
    available_set: set,
    log_fn,
) -> list[str]:
    """
    Plan A: merge universal baseline tags into the selection.
    Plan C: ensure at least one tag per attack category is present.
    Returns the enriched, deduped tag list.
    """
    tag_set = {t.lower() for t in selected_tags}
    added_baseline = []
    added_floor = []

    # Plan A — add every baseline tag that exists in the vault
    for t in _UNIVERSAL_BASELINE_TAGS:
        if t in available_set and t not in tag_set:
            added_baseline.append(t)
            tag_set.add(t)

    # Plan C — per-category coverage floor
    for category, candidates in _COVERAGE_CATEGORIES.items():
        has_category = any(c in tag_set for c in candidates)
        if not has_category:
            # Pick the candidate with the most templates in the vault
            best = max(
                (c for c in candidates if c in available_set),
                key=lambda c: len(tag_map.get(c, [])),
                default=None,
            )
            if best:
                added_floor.append(best)
                tag_set.add(best)

    if added_baseline:
        log_fn(f"[PHASE 3]   Baseline tags added (Plan A): {added_baseline}")
    if added_floor:
        log_fn(f"[PHASE 3]   Coverage floor tags added (Plan C): {added_floor}")

    # Merge: seeds first, then existing AI selection, then new additions
    merged = list(dict.fromkeys(selected_tags + added_baseline + added_floor))
    return merged


def _phase3_high_signal_tags(tag_map: dict) -> list:
    preferred = [
        "cve", "misconfig", "exposure", "default-login", "panel", "tech",
        "api", "graphql", "swagger", "rce", "sqli", "xss", "lfi", "ssrf",
        "redirect", "traversal", "injection", "config", "disclosure",
        "unauth", "login", "admin",
    ]
    return [tag for tag in preferred if tag in tag_map]


def select_templates_with_ai(target_domain: str, log_callback=None) -> str:
    """
    Analyse Phase 2 recon data + available template tags and ask AI to
    select the best Nuclei tags. Then resolve tags to real template files.
    Returns the path to selected_templates.json.
    """
    def _log(msg):
        if log_callback:
            log_callback(msg)

    phase1_dir = os.path.join(REPORTS_DIR, target_domain, "phase1")
    phase2_dir = os.path.join(REPORTS_DIR, target_domain, "phase2")
    domain_dir = os.path.join(REPORTS_DIR, target_domain)
    output_json = os.path.join(REPORTS_DIR, target_domain, "selected_templates.json")
    output_txt = os.path.join(REPORTS_DIR, target_domain, "selected_templates.txt")
    output_files = os.path.join(REPORTS_DIR, target_domain, "selected_template_files.txt")

    if NUCLEI_USE_ALL_TEMPLATES:
        return write_full_template_inventory(target_domain, log_callback=log_callback)

    # ── Load recon data (JSON, JSONL httpx output, repaired multi-[] files) ──
    technologies = as_list(load_json_flexible(os.path.join(phase2_dir, "technologies.json")))
    endpoints_raw = load_json_flexible(os.path.join(phase2_dir, "endpoints.json"))
    endpoints = endpoints_raw if isinstance(endpoints_raw, list) else as_list(endpoints_raw)
    httpx_tech = as_list(load_json_flexible(os.path.join(phase1_dir, "live_hosts.json")))

    _log("[PHASE 3] ▶ AI Template Selection starting...")
    _log(f"[PHASE 3]   Technologies (whatweb) rows: {len(technologies)}")
    _log(f"[PHASE 3]   Endpoints discovered: {len(endpoints)}")
    _log(f"[PHASE 3]   Httpx JSON rows (tech-detect): {len(httpx_tech)}")

    # ── Load port/service data from nmap + naabu ───────────────────────
    nmap_data = _parse_nmap_data(domain_dir)
    naabu_ports = _parse_naabu_data(domain_dir)
    all_open_ports = sorted(set(nmap_data["open_ports"] + naabu_ports))
    if all_open_ports:
        _log(f"[PHASE 3]   Open ports detected: {all_open_ports[:20]}")
    if nmap_data["service_strings"]:
        _log(f"[PHASE 3]   Nmap services: {len(nmap_data['service_strings'])} entries")

    # ── Get available template tags ────────────────────────────────────
    tag_map = _get_tag_map()
    # Exclude noise tags from selection — these are severity/quality markers in
    # some community packs (e.g. "production", "candidate", "low", "high")
    available_tags = sorted(t for t in tag_map if t not in _NOISE_TAGS and len(t) >= 2)
    _log(f"[PHASE 3]   Available template tags: {len(available_tags)} (filtered noise)")

    # ── Extract tech fingerprints ──────────────────────────────────────
    tech_list = _extract_technologies(technologies, httpx_tech, endpoints, target_domain=target_domain)
    _log(f"[PHASE 3]   Extracted tech fingerprints: {tech_list[:10]}...")
    http_summary = _compact_http_summary(httpx_tech)
    if http_summary:
        _log(f"[PHASE 3]   HTTP context: {http_summary.get('url') or http_summary.get('host') or 'available'}")

    available_set = {t.lower() for t in available_tags}

    # ── Seed tags: tech fingerprints + port/service data + version CVEs ──
    seed_tags = _technology_seed_tags(tech_list, available_set)
    port_seeds = _service_seed_tags(nmap_data, naabu_ports, available_set)
    version_seeds = _version_seed_tags(nmap_data, tag_map, available_set)
    if seed_tags:
        _log(f"[PHASE 3]   Auto-seeded tags from fingerprints: {seed_tags}")
    if port_seeds:
        _log(f"[PHASE 3]   Port/service seed tags: {port_seeds}")
    if version_seeds:
        _log(f"[PHASE 3]   Version CVE seed tags: {version_seeds[:10]}")

    # ── Build LLM prompt ───────────────────────────────────────────────
    system_prompt = """You are a Bug Bounty Reconnaissance Expert and Nuclei template specialist.

You receive technology fingerprints, HTTP context, open ports, and running service versions from a real recon scan.
Your job is to pick Nuclei template TAGS that will find real vulnerabilities on this specific target.

CRITICAL RULES:
1. You MUST ONLY select tags from the AVAILABLE TAGS list provided in the user message.
2. Return ONLY JSON — no markdown, no commentary.
3. You MUST include every tag listed under REQUIRED SEED TAGS that also appears in AVAILABLE TAGS (do not omit them).
4. Add 15–40 additional tags from AVAILABLE TAGS that align with the detected stack and open services.
5. Use open port data: if port 6379 is open → include redis/exposure tags; port 9200 → elasticsearch; port 2375 → docker exposure.
6. Use service versions: if nmap shows "Apache httpd 2.4.49" → include apache + relevant CVE tags; "nginx 1.14" → nginx CVE tags.
7. Prioritize: CVEs for detected versions, misconfigurations, default-logins, exposures for the exact stack.
8. Prefer tags whose names literally match services, software, or frameworks detected.

Example JSON output: {"tags":["wordpress","wp-plugin","apache","cve","xss","sqli","lfi","rce","exposure","misconfig","redis","elasticsearch"]}"""

    # Filter noise tags (severity/quality markers from community collections)
    clean_tags = [t for t in available_tags if t not in _NOISE_TAGS and len(t) >= 2]

    # Candidate tags: service-linked first, then tech-linked, then top-by-count
    sorted_tags = sorted(clean_tags, key=lambda t: len(tag_map.get(t, [])), reverse=True)
    top_tags = sorted_tags[:300]
    tech_linked = []
    for tag in clean_tags:
        for tech in tech_list:
            if len(tech) >= 3 and (tech in tag or tag in tech):
                tech_linked.append(tag)
                break
    tech_linked = sorted(set(tech_linked))[:130]

    # Tags linked to detected service names from nmap
    service_blob = " ".join(s.lower() for s in nmap_data.get("service_strings", []))
    service_linked = []
    if service_blob:
        for tag in clean_tags:
            if len(tag) >= 3 and tag in service_blob:
                service_linked.append(tag)
    service_linked = sorted(set(service_linked))[:80]

    weak_signal_tags = _phase3_high_signal_tags(tag_map) if len(tech_list) < 3 and not all_open_ports else []
    if weak_signal_tags:
        _log(f"[PHASE 3]   Weak fingerprints; adding high-signal candidate tags: {weak_signal_tags[:10]}")

    tag_choices = sorted(
        set(top_tags + tech_linked + service_linked + weak_signal_tags),
        key=lambda t: (-len(tag_map.get(t, [])), t),
    )[:500]

    # Build nmap summary for prompt
    nmap_summary = {}
    if all_open_ports:
        nmap_summary["open_ports"] = all_open_ports[:30]
    if nmap_data["services"]:
        nmap_summary["services"] = {
            str(p): s for p, s in list(nmap_data["services"].items())[:20]
        }

    user_prompt = f"""Target: {target_domain}

Detected technology fingerprints (match your tag choices to these first):
{json.dumps(tech_list, indent=2)}

Observed HTTP summary (use this as additional context):
{json.dumps(http_summary, indent=2, default=str)}

Open Ports & Running Services (from nmap/naabu — use these to select service-specific templates):
{json.dumps(nmap_summary, indent=2) if nmap_summary else "No port scan data available"}

REQUIRED SEED TAGS (must appear in your JSON output if they are also listed in AVAILABLE TAGS):
{json.dumps(sorted(set(seed_tags + port_seeds + version_seeds)))}

AVAILABLE TAGS (select ONLY from this list — every choice must appear here exactly):
{json.dumps(tag_choices)}

Return schema:
{{"tags":["tag1","tag2"]}}"""

    # ── Call LLM (Phase 3: OpenAI preferred per workflow) ───────────────
    selected_tags = []
    json_mode = PHASE3_JSON_MODE
    _log(f"[PHASE 3]   LLM: openai (template selection, json_mode={json_mode})")
    if not OPENAI_API_KEY:
        _log("[PHASE 3]   OpenAI not configured; using heuristic tag selection.")
    elif OpenAI is None:
        _log("[PHASE 3]   OpenAI package unavailable; using heuristic tag selection.")
    raw_response = _call_llm(system_prompt, user_prompt, prefer="openai", json_mode=json_mode)

    if raw_response:
        parsed = _parse_tags_from_response(raw_response)
        if isinstance(parsed, list) and all(isinstance(t, str) for t in parsed):
            # Validate tags exist
            selected_tags = [t for t in parsed if t.lower() in tag_map]
            _log(f"[PHASE 3]   AI selected {len(selected_tags)} valid tags: {selected_tags[:10]}...")
        else:
            _log("[PHASE 3]   ⚠ AI returned invalid format. Using heuristic fallback.")
    else:
        _log("[PHASE 3]   ⚠ No AI response. Using heuristic fallback.")

    if not selected_tags:
        selected_tags = _fallback_tag_selection(tech_list, available_tags, nmap_data, naabu_ports)
        _log(f"[PHASE 3]   Heuristic selected {len(selected_tags)} tags.")
    else:
        selected_tags = _dedupe_tag_sequence(selected_tags, tag_map)

    all_seeds = _dedupe_tag_sequence(seed_tags + port_seeds + version_seeds, tag_map)
    selected_tags = _dedupe_tag_sequence(all_seeds + selected_tags, tag_map)

    # Plan A + C: universal baseline and per-category coverage floor
    selected_tags = _apply_baseline_and_floor(selected_tags, tag_map, available_set, _log)

    _log(f"[PHASE 3]   Final tag list (seeds + AI/heuristic + baseline): {len(selected_tags)} tags")

    # ── Resolve tags to actual template files ──────────────────────────
    resolved_files = _normalize_resolved_template_paths(_resolve_tags_to_files(selected_tags))
    expand_target_min = PHASE3_MIN_TEMPLATES
    # Unlimited mode: no min + no max + expansion enabled => include full inventory coverage.
    if PHASE3_EXPAND_BY_TECH and PHASE3_MAX_TEMPLATES == 0 and PHASE3_MIN_TEMPLATES <= 0:
        expand_target_min = len(_get_template_file_inventory())

    if PHASE3_EXPAND_BY_TECH and expand_target_min > 0 and len(resolved_files) < expand_target_min:
        before_expand = len(resolved_files)
        resolved_files = _expand_templates_by_technology(
            resolved_files,
            tech_list,
            min_count=expand_target_min,
            max_count=PHASE3_MAX_TEMPLATES,
        )
        if PHASE3_MAX_TEMPLATES == 0 and PHASE3_MIN_TEMPLATES <= 0:
            _log(
                f"[PHASE 3]   Unlimited mode expansion: {before_expand} → {len(resolved_files)} "
                f"(all available templates)."
            )
        else:
            _log(
                f"[PHASE 3]   Tech-aware expansion: {before_expand} → {len(resolved_files)} "
                f"(min={expand_target_min}, max={PHASE3_MAX_TEMPLATES})"
            )
    resolved_before_cap = len(resolved_files)
    if PHASE3_MAX_TEMPLATES > 0 and len(resolved_files) > PHASE3_MAX_TEMPLATES:
        resolved_files = resolved_files[:PHASE3_MAX_TEMPLATES]
        _log(
            f"[PHASE 3]   Resolved {resolved_before_cap} templates; capped to {len(resolved_files)} "
            f"(AI_PHASE3_MAX_TEMPLATES={PHASE3_MAX_TEMPLATES})."
        )
    else:
        _log(f"[PHASE 3]   Resolved to {len(resolved_files)} template files.")

    # ── Build output ───────────────────────────────────────────────────
    selected_output = []
    for tag in selected_tags:
        files = tag_map.get(tag.lower(), [])
        selected_output.append({
            "tag": tag,
            "template_count": len(files),
            "sample_files": files[:5],
            "priority": "high" if tag in ["cve", "rce", "sqli", "xss", "lfi", "ssrf"] else "medium",
        })

    os.makedirs(os.path.dirname(output_json), exist_ok=True)

    # Save JSON (for the UI)
    with open(output_json, "w") as f:
        json.dump(selected_output, f, indent=2)

    # Save TXT (comma-separated tags for Nuclei CLI: nuclei -tags $(cat selected_templates.txt))
    with open(output_txt, "w") as f:
        f.write(",".join(selected_tags))

    # Save explicit template file list for Phase 5 (nuclei -t <listfile>)
    with open(output_files, "w", encoding="utf-8") as f:
        if resolved_files:
            f.write("\n".join(resolved_files) + "\n")

    _log(f"[PHASE 3] ✔ Selected {len(selected_tags)} tags → selected_templates.json")
    _log(f"[PHASE 3] ✔ Selected template file list: {len(resolved_files)} → selected_template_files.txt")
    _log(f"[PHASE 3] ✔ Tags: {','.join(selected_tags[:15])}...")
    return output_json


# ═══════════════════════════════════════════════════════════════════════
#  NMAP / NAABU DATA PARSERS — Feed port/service context into Phase 3
# ═══════════════════════════════════════════════════════════════════════

def _parse_nmap_data(domain_dir: str) -> dict:
    """
    Parse nmap_services.txt (and .xml fallback) from phase2/.
    Returns {
        "open_ports": [22, 80, 443, ...],
        "services": {80: "apache httpd 2.4.49", 443: "nginx 1.18.0", ...},
        "service_strings": ["80/tcp open http Apache httpd 2.4.49", ...],
    }
    """
    result = {"open_ports": [], "services": {}, "service_strings": []}
    txt_path = os.path.join(domain_dir, "phase2", "nmap_services.txt")
    xml_path = os.path.join(domain_dir, "phase2", "nmap_services.xml")

    # Try plain-text first (faster parse)
    if os.path.isfile(txt_path):
        try:
            with open(txt_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Format: "80/tcp   open  http    Apache httpd 2.4.49 ..."
                    m = re.match(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", line, re.IGNORECASE)
                    if m:
                        port = int(m.group(1))
                        svc = m.group(2).lower()
                        version = m.group(3).strip()
                        svc_full = f"{svc} {version}".strip()
                        if port not in result["open_ports"]:
                            result["open_ports"].append(port)
                        result["services"][port] = svc_full
                        result["service_strings"].append(line[:300])
        except Exception:
            pass

    # Fallback: parse XML for richer version info
    if not result["open_ports"] and os.path.isfile(xml_path):
        try:
            tree = ET.parse(xml_path)
            for host in tree.getroot().findall(".//host"):
                for port_el in host.findall(".//port[@protocol='tcp']"):
                    state = port_el.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    portid = int(port_el.get("portid", 0))
                    if not portid:
                        continue
                    svc_el = port_el.find("service")
                    if svc_el is not None:
                        svc_name = svc_el.get("name", "")
                        product = svc_el.get("product", "")
                        version = svc_el.get("version", "")
                        svc_full = " ".join(filter(None, [svc_name, product, version])).strip()
                    else:
                        svc_full = ""
                    if portid not in result["open_ports"]:
                        result["open_ports"].append(portid)
                    result["services"][portid] = svc_full
                    result["service_strings"].append(
                        f"{portid}/tcp open {svc_full}"[:300]
                    )
        except Exception:
            pass

    result["open_ports"].sort()
    return result


def _parse_naabu_data(domain_dir: str) -> list:
    """
    Parse naabu.txt (format: host:port per line).
    Returns sorted list of open port integers.
    """
    ports = []
    naabu_path = os.path.join(domain_dir, "phase2", "naabu.txt")
    if not os.path.isfile(naabu_path):
        return ports
    try:
        with open(naabu_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                # host:port or just port
                parts = line.rsplit(":", 1)
                try:
                    port = int(parts[-1])
                    if 1 <= port <= 65535 and port not in ports:
                        ports.append(port)
                except ValueError:
                    pass
    except Exception:
        pass
    return sorted(ports)


# Port → likely Nuclei tags mapping
_PORT_TAG_MAP: list[tuple[list[int], list[str]]] = [
    ([21], ["ftp", "exposure"]),
    ([22], ["ssh", "openssh"]),
    ([23], ["telnet", "exposure"]),
    ([25, 587, 465], ["smtp", "exposure"]),
    ([53], ["dns", "exposure"]),
    ([80, 8080, 8000, 8888], ["http", "exposure", "misconfig"]),
    ([443, 8443], ["ssl", "exposure", "misconfig"]),
    ([110, 143, 993, 995], ["email", "exposure"]),
    ([389, 636], ["ldap", "exposure"]),
    ([445], ["smb", "exposure"]),
    ([1433], ["mssql", "exposure"]),
    ([1521], ["oracle", "exposure"]),
    ([2375, 2376], ["docker", "exposure"]),
    ([3000], ["grafana", "nodejs", "exposure"]),
    ([3306], ["mysql", "mariadb"]),
    ([5000], ["flask", "python", "exposure"]),
    ([5432], ["postgresql", "postgres"]),
    ([5601], ["kibana", "elastic"]),
    ([6379], ["redis", "exposure"]),
    ([7474], ["neo4j", "exposure"]),
    ([8161], ["activemq", "exposure"]),
    ([8888], ["jupyter", "exposure"]),
    ([9000], ["portainer", "exposure"]),
    ([9200, 9300], ["elasticsearch", "elastic", "exposure"]),
    ([11211], ["memcached", "exposure"]),
    ([27017, 27018], ["mongodb", "mongo", "exposure"]),
]

# Service string keyword → Nuclei tags
_SERVICE_TAG_MAP: list[tuple[list[str], list[str]]] = [
    (["apache"], ["apache", "httpd"]),
    (["nginx"], ["nginx"]),
    (["iis", "microsoft-httpapi"], ["iis", "microsoft", "windows"]),
    (["openssh", "ssh"], ["ssh", "openssh"]),
    (["tomcat"], ["tomcat", "apache", "java"]),
    (["jenkins"], ["jenkins"]),
    (["jboss", "wildfly"], ["jboss", "java"]),
    (["spring"], ["spring", "java"]),
    (["grafana"], ["grafana"]),
    (["kibana"], ["kibana", "elastic"]),
    (["elasticsearch"], ["elasticsearch", "elastic"]),
    (["redis"], ["redis", "exposure"]),
    (["mongodb", "mongo"], ["mongodb", "mongo"]),
    (["mysql", "mariadb"], ["mysql", "mariadb"]),
    (["postgresql", "postgres"], ["postgresql", "postgres"]),
    (["ftp", "vsftpd", "proftpd"], ["ftp", "exposure"]),
    (["smtp", "postfix", "sendmail", "exim"], ["smtp", "exposure"]),
    (["ldap"], ["ldap", "exposure"]),
    (["smb", "samba"], ["smb", "exposure"]),
    (["docker"], ["docker", "exposure"]),
    (["kubernetes", "k8s"], ["kubernetes", "k8s", "misconfig"]),
    (["consul"], ["consul", "exposure"]),
    (["vault", "hashicorp"], ["hashicorp", "exposure"]),
    (["php"], ["php"]),
    (["node", "express"], ["nodejs", "express"]),
    (["python"], ["python"]),
    (["ruby"], ["ruby", "rails"]),
    (["java"], ["java"]),
    (["wordpress"], ["wordpress", "wp-plugin"]),
    (["drupal"], ["drupal"]),
    (["joomla"], ["joomla"]),
]


def _service_seed_tags(nmap_data: dict, naabu_ports: list, available: set) -> list:
    """Map open ports + service strings to relevant Nuclei tags."""
    all_ports = sorted(set(nmap_data.get("open_ports", []) + naabu_ports))
    service_blob = " ".join(
        str(s).lower() for s in nmap_data.get("service_strings", [])
    )
    out: list[str] = []
    seen: set[str] = set()

    def _add(tags: list[str]) -> None:
        for tag in tags:
            tl = tag.lower()
            if tl in available and tl not in seen:
                seen.add(tl)
                out.append(tl)

    for ports, tags in _PORT_TAG_MAP:
        if any(p in all_ports for p in ports):
            _add(tags)

    for needles, tags in _SERVICE_TAG_MAP:
        if any(n in service_blob for n in needles):
            _add(tags)

    return out


def _version_seed_tags(nmap_data: dict, tag_map: dict, available: set) -> list:
    """
    Extract software + version from nmap service strings and map to CVE tags.
    E.g. "Apache httpd 2.4.49" → seed apache tag + search tag_map for cve tags
    containing 'apache' that match version hints.
    """
    service_strings = nmap_data.get("service_strings", [])
    if not service_strings:
        return []

    out: list[str] = []
    seen: set[str] = set()

    # Known product → tag prefix mappings for CVE tag search
    product_prefixes = [
        ("apache", "apache"), ("nginx", "nginx"), ("iis", "iis"),
        ("openssh", "openssh"), ("tomcat", "tomcat"), ("jenkins", "jenkins"),
        ("wordpress", "wordpress"), ("drupal", "drupal"), ("joomla", "joomla"),
        ("spring", "spring"), ("struts", "struts"), ("redis", "redis"),
        ("elasticsearch", "elastic"), ("mongodb", "mongo"), ("mysql", "mysql"),
        ("php", "php"), ("openssl", "openssl"), ("proftpd", "proftpd"),
        ("vsftpd", "vsftpd"), ("exim", "exim"), ("postfix", "postfix"),
    ]

    blob = " ".join(s.lower() for s in service_strings)

    for product, tag_prefix in product_prefixes:
        if product not in blob:
            continue
        # Always add the direct product tag
        if tag_prefix in available and tag_prefix not in seen:
            seen.add(tag_prefix)
            out.append(tag_prefix)
        # Add any CVE tags in the index that contain this product name
        for tag in tag_map:
            if tag_prefix in tag and "cve" in tag and tag in available and tag not in seen:
                seen.add(tag)
                out.append(tag)
                if len(out) > 30:
                    break

    return out


def _extract_technologies(technologies, httpx_tech, endpoints, target_domain: str = "") -> list:
    """Extract unique technology names from all recon data sources."""
    tech_set = set()

    td = (target_domain or "").lower()
    if td:
        if "php" in td:
            tech_set.add("php")
        if "asp" in td or "aspx" in td:
            tech_set.add("asp")
        if "java" in td or "jsp" in td:
            tech_set.add("java")

    # From whatweb/technologies.json
    if isinstance(technologies, list):
        for item in technologies:
            if isinstance(item, dict):
                for key in ["name", "app", "Plugin"]:
                    if key in item:
                        val = item[key]
                        if isinstance(val, str):
                            tech_set.add(val.lower())
                        elif isinstance(val, dict):
                            tech_set.update(k.lower() for k in val.keys())
            elif isinstance(item, str):
                tech_set.add(item.lower())

    # From httpx tech-detect JSON (array, JSONL-normalized list, or per-row objects)
    if isinstance(httpx_tech, list):
        for item in httpx_tech:
            if isinstance(item, dict):
                _harvest_tech_from_httpx_row(item, tech_set)

    # Infer from endpoints (sample more URLs for large crawls)
    if isinstance(endpoints, list):
        sample_n = min(len(endpoints), 1200)
        endpoint_str = " ".join(str(e) for e in endpoints[:sample_n]).lower()
        inferences = {
            "wordpress": ["wp-content", "wp-admin", "wp-json", "wp-includes"],
            "php": [".php"],
            "asp": [".asp", ".aspx"],
            "java": [".jsp", ".do", ".action"],
            "node": ["node_modules", "express", "next"],
            "api": ["/api/", "/v1/", "/v2/", "/graphql"],
            "admin": ["/admin", "/dashboard", "/panel"],
        }
        for tech, patterns in inferences.items():
            if any(p in endpoint_str for p in patterns):
                tech_set.add(tech)

    _add_inferred_technology_tokens(tech_set)
    return sorted(tech_set)[:50]


def _add_inferred_technology_tokens(tech_set: set) -> None:
    """Map raw header/title/body strings into template-friendly technology tokens."""
    blob = " ".join(str(t).lower() for t in tech_set if t)
    mapping = {
        "cloudflare": ["cloudflare", "__cf_bm", "cf-cache-status"],
        "nginx": ["nginx"],
        "apache": ["apache", "httpd"],
        "iis": ["microsoft-iis", "iis"],
        "php": ["php", "x-powered-by: php"],
        "aspnet": ["asp.net", "aspnet", "aspx"],
        "nodejs": ["node.js", "nodejs"],
        "express": ["express"],
        "nextjs": ["next.js", "__next", "nextjs"],
        "react": ["react", "react-dom"],
        "vuejs": ["vue.js", "vuejs"],
        "angular": ["angular"],
        "wordpress": ["wp-content", "wp-json", "wordpress"],
        "graphql": ["graphql"],
        "swagger": ["swagger", "openapi"],
        "api": ["/api/", "openapi", "swagger"],
    }
    for tech, needles in mapping.items():
        if any(n in blob for n in needles):
            tech_set.add(tech)


def _harvest_tech_from_httpx_row(item: dict, tech_set: set) -> None:
    """Pull technology strings from a single httpx JSON object (multiple schema variants)."""
    if not isinstance(item, dict):
        return
    for key in ("webserver", "server", "cdn", "cdn_name", "title", "method", "host"):
        val = item.get(key)
        if isinstance(val, str) and len(val.strip()) > 1:
            tech_set.add(val.strip().lower())

    raw = item.get("tech") or item.get("technologies") or item.get("tech_detected") or item.get("tech_stack")
    if isinstance(raw, list):
        for x in raw:
            if isinstance(x, str) and x.strip():
                tech_set.add(x.strip().lower())
            elif isinstance(x, dict):
                nm = x.get("name") or x.get("value") or x.get("product")
                if isinstance(nm, str) and nm.strip():
                    tech_set.add(nm.strip().lower())
    elif isinstance(raw, str) and raw.strip():
        tech_set.add(raw.strip().lower())

    kb = item.get("knowledgebase") or item.get("fingerprints")
    if isinstance(kb, dict):
        for v in kb.values():
            if isinstance(v, str) and v.strip():
                tech_set.add(v.strip().lower())


def _technology_seed_tags(tech_list: list, available: set[str]) -> list:
    """
    Map detected fingerprints to Nuclei template tags that exist in the local index.
    Order: high-signal frameworks first.
    """
    blob = " ".join(str(t).lower() for t in tech_list if t)
    rows: list[tuple[str, list[str]]] = [
        ("wordpress", ["wordpress", "wp-plugin", "wp-theme", "wpscan"]),
        ("wp-content", ["wordpress", "wp-plugin"]),
        ("wp-json", ["wordpress", "wp-plugin"]),
        ("drupal", ["drupal"]),
        ("joomla", ["joomla"]),
        ("magento", ["magento"]),
        ("shopify", ["shopify"]),
        ("laravel", ["laravel", "php"]),
        ("django", ["django", "python"]),
        ("flask", ["flask", "python"]),
        ("rails", ["rails", "ruby"]),
        ("ruby on rails", ["rails", "ruby"]),
        ("aspnet", ["aspnet", "iis", "microsoft"]),
        ("asp.net", ["aspnet", "iis"]),
        ("iis", ["iis", "microsoft", "windows"]),
        ("spring", ["spring", "java"]),
        ("springboot", ["spring", "java"]),
        ("tomcat", ["tomcat", "apache", "java"]),
        ("struts", ["struts", "java"]),
        ("nodejs", ["nodejs", "express"]),
        ("node.js", ["nodejs", "express"]),
        ("express", ["express", "nodejs"]),
        ("next.js", ["nextjs", "react"]),
        ("nextjs", ["nextjs", "react"]),
        ("react", ["react"]),
        ("vue", ["vuejs"]),
        ("angular", ["angular"]),
        ("graphql", ["graphql", "api"]),
        ("kubernetes", ["kubernetes", "k8s", "misconfig"]),
        ("docker", ["docker", "kubernetes"]),
        ("mongodb", ["mongodb", "mongo"]),
        ("postgres", ["postgresql", "postgres"]),
        ("mysql", ["mysql", "mariadb"]),
        ("redis", ["redis", "exposure"]),
        ("elastic", ["elasticsearch", "elastic"]),
        ("nginx", ["nginx"]),
        ("apache", ["apache", "httpd"]),
        ("caddy", ["caddy"]),
        ("traefik", ["traefik"]),
        ("cloudflare", ["cloudflare"]),
        ("fastly", ["fastly"]),
        ("jira", ["jira", "atlassian"]),
        ("confluence", ["confluence", "atlassian"]),
        ("jenkins", ["jenkins"]),
        ("gitlab", ["gitlab"]),
        ("grafana", ["grafana"]),
        ("kibana", ["kibana", "elastic"]),
        ("php", ["php"]),
        ("java", ["java", "spring", "tomcat"]),
        ("python", ["python", "django", "flask"]),
        ("ruby", ["ruby", "rails"]),
        ("go", ["go", "golang"]),
        ("rust", ["rust"]),
        ("api", ["api", "graphql", "swagger"]),
        ("swagger", ["swagger", "api"]),
        ("openapi", ["swagger", "api"]),
    ]
    out: list[str] = []
    seen: set[str] = set()
    for needle, tags in rows:
        if needle in blob:
            for tag in tags:
                tl = tag.lower()
                if tl in available and tl not in seen:
                    seen.add(tl)
                    out.append(tl)
    return out


def _dedupe_tag_sequence(tags: list[str], tag_map: dict) -> list[str]:
    seen: set[str] = set()
    norm: list[str] = []
    for t in tags:
        tt = str(t).strip().lower()
        if tt and tt not in seen and tt in tag_map:
            seen.add(tt)
            norm.append(tt)
    return norm


def _fallback_tag_selection(
    tech_list: list,
    available_tags: list,
    nmap_data: dict | None = None,
    naabu_ports: list | None = None,
) -> list:
    """Heuristic tag selection when AI is unavailable."""
    available_set = set(available_tags)
    selected = set()

    general = ["cve", "xss", "sqli", "lfi", "rce", "ssrf", "redirect",
               "exposure", "misconfig", "default-login", "tech", "panel",
               "config", "disclosure", "unauth", "traversal", "injection"]
    for tag in general:
        if tag in available_set:
            selected.add(tag)

    tech_tag_map = {
        "wordpress": ["wordpress", "wp-plugin", "wp-theme", "wpscan"],
        "drupal": ["drupal"],
        "joomla": ["joomla"],
        "magento": ["magento"],
        "laravel": ["laravel", "php"],
        "django": ["django", "python"],
        "rails": ["rails", "ruby"],
        "aspnet": ["aspnet", "iis"],
        "spring": ["spring", "java"],
        "tomcat": ["tomcat", "java"],
        "struts": ["struts", "java"],
        "apache": ["apache", "httpd"],
        "nginx": ["nginx"],
        "iis": ["iis", "microsoft"],
        "php": ["php"],
        "java": ["java", "spring", "struts", "tomcat"],
        "node": ["nodejs", "express"],
        "express": ["express", "nodejs"],
        "react": ["react", "nextjs"],
        "graphql": ["graphql", "api"],
        "jira": ["jira", "atlassian"],
        "jenkins": ["jenkins"],
        "gitlab": ["gitlab"],
        "grafana": ["grafana"],
        "docker": ["docker", "kubernetes"],
        "kubernetes": ["kubernetes", "k8s", "misconfig"],
        "mongodb": ["mongodb", "mongo"],
        "mysql": ["mysql", "mariadb"],
        "postgres": ["postgresql", "postgres"],
        "redis": ["redis"],
        "elastic": ["elasticsearch", "elastic"],
        "api": ["api", "graphql", "swagger"],
        "admin": ["admin", "panel", "login"],
    }

    blob = " ".join(str(t).lower() for t in tech_list if t)
    for key, tags in tech_tag_map.items():
        if key in blob:
            for tag in tags:
                if tag in available_set:
                    selected.add(tag)

    for tech in tech_list:
        tl = str(tech).lower()
        for key, tags in tech_tag_map.items():
            if key in tl:
                for tag in tags:
                    if tag in available_set:
                        selected.add(tag)

    # Port-based tags from nmap/naabu
    if nmap_data or naabu_ports:
        port_tags = _service_seed_tags(nmap_data or {}, naabu_ports or [], available_set)
        selected.update(port_tags)

    return sorted(selected)


# ═══════════════════════════════════════════════════════════════════════
#  PHASE 6 — AI Validation of Nuclei Findings
# ═══════════════════════════════════════════════════════════════════════

def _finding_key_raw(f: dict) -> tuple:
    tid = (f.get("template-id") or f.get("template_id") or "").strip()
    mat = (f.get("matched-at") or f.get("matched_at") or "").strip()
    return (tid, mat)


def _finding_key_ai(item: dict) -> tuple:
    tid = (item.get("template_id") or "").strip()
    mat = (item.get("matched_at") or item.get("url") or "").strip()
    return (tid, mat)


def _coerce_validated_row(raw: dict, ai: dict) -> dict:
    def _fnum(x, default=0.0):
        try:
            return float(x)
        except (TypeError, ValueError):
            return default

    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    remed = (
        ai.get("suggested_remediation")
        or ai.get("remediation")
        or ai.get("fix")
        or ""
    )
    if isinstance(remed, str):
        remed = remed.strip()
    else:
        remed = str(remed).strip()
    return {
        "template_id": ai.get("template_id") or raw.get("template-id") or raw.get("template_id", ""),
        "name": ai.get("name") or info.get("name", "Unknown"),
        "severity": str(ai.get("severity") or info.get("severity", "unknown")).lower(),
        "host": ai.get("host") or raw.get("host", ""),
        "url": ai.get("url") or raw.get("matched-at") or raw.get("url", ""),
        "matched_at": ai.get("matched_at") or ai.get("url") or raw.get("matched-at", ""),
        "description": ai.get("description") or info.get("description", ""),
        "ai_validated": bool(ai.get("ai_validated")),
        "ai_confidence": max(0.0, min(1.0, _fnum(ai.get("ai_confidence"), 0.0))),
        "reason": ai.get("reason") or "",
        "ai_remediation": remed,
    }


def _merge_batch_with_ai(batch: list, ai_list: list | None) -> list:
    """Align model output to raw Nuclei rows; never drop findings from a batch."""
    if not ai_list or not isinstance(ai_list, list):
        return _fallback_validation(batch)

    by_key = {}
    for item in ai_list:
        if isinstance(item, dict):
            k = _finding_key_ai(item)
            if k[0] or k[1]:
                by_key[k] = item

    out = []
    for f in batch:
        k = _finding_key_raw(f)
        ai_row = by_key.get(k)
        if not ai_row and k[0]:
            for bk, bv in by_key.items():
                if bk[0] == k[0]:
                    ai_row = bv
                    break
        if ai_row:
            out.append(_coerce_validated_row(f, ai_row))
        else:
            out.append(_fallback_validation([f])[0])
    return out


def validate_findings_with_ai(target_domain: str, log_callback=None) -> str:
    """
    Read raw Nuclei output, cross-reference with tech stack,
    and use AI to filter out false positives.
    Returns path to validated_findings.json.
    """
    def _log(msg):
        if log_callback:
            log_callback(msg)

    domain_dir = os.path.join(REPORTS_DIR, target_domain)
    raw_nuclei = os.path.join(domain_dir, "raw_nuclei.json")
    tech_file = os.path.join(domain_dir, "phase2", "technologies.json")
    output_path = os.path.join(domain_dir, "validated_findings.json")

    _log("[PHASE 6] ▶ AI Validation of findings starting...")

    findings = load_jsonl(raw_nuclei)
    technologies = as_list(load_json_flexible(tech_file))

    if not findings:
        _log("[PHASE 6]   No raw findings to validate.")
        with open(output_path, "w") as f:
            json.dump([], f)
        return output_path

    _log(f"[PHASE 6]   Raw findings to validate: {len(findings)}")

    # ── Auto-validate info-severity findings (no AI needed) ───────────
    # Info findings are detections/fingerprints, not exploitable vulnerabilities.
    # The AI tends to reject them as "not a vulnerability" — keep them all.
    auto_validated: list = []
    needs_ai: list = []
    for f in findings:
        info = f.get("info", {}) if isinstance(f.get("info"), dict) else {}
        sev = info.get("severity", f.get("severity", "")).lower()
        if sev == "info":
            auto_validated.append({
                "template_id": f.get("template-id", f.get("template_id", "")),
                "name": info.get("name", f.get("name", "Unknown")),
                "severity": sev,
                "host": f.get("host", ""),
                "url": f.get("matched-at", f.get("url", "")),
                "matched_at": f.get("matched-at", f.get("matched_at", "")),
                "description": info.get("description", f.get("description", "")),
                "ai_validated": True,
                "ai_confidence": 0.8,
                "reason": "Info-severity detection — automatically retained",
                "ai_remediation": "",
            })
        else:
            needs_ai.append(f)

    if auto_validated:
        _log(f"[PHASE 6]   Auto-validated {len(auto_validated)} info-severity detections.")

    # ── Determine in-scope hosts for the AI prompt ────────────────────
    # Subdomains of target + any external domain discovered via crawl
    scope_hosts: set[str] = set()
    for f in findings:
        h = f.get("host", "")
        if h:
            scope_hosts.add(h)
    scope_note = (
        "In-scope hosts for this scan (target + discovered subdomains + external links found on target):\n"
        + "\n".join(f"  - {h}" for h in sorted(scope_hosts))
    )

    # ── Build validation prompt ────────────────────────────────────────
    system_prompt = f"""You are a senior security analyst triaging Nuclei scan output.

Your job is ONLY to verify medium/high/critical findings and separate false positives from real issues.
Do not select or rank templates — that already ran.

{scope_note}

All hosts listed above are in scope. External domains are included because they were discovered
as links from the target site during recon — treat them as in-scope assets.

For each finding:
- If it is a FALSE POSITIVE: set "ai_validated": false. In "reason", state concrete evidence
  (e.g. default page, CDN WAF banner, benign header, matcher too broad, CVE clearly inapplicable).
  Do NOT mark as false positive just because a host is a third-party — if it was crawled from the
  target, it is in scope.
- If it is a TRUE POSITIVE: set "ai_validated": true. In "reason", briefly justify why it is
  exploitable or materially risky. In "suggested_remediation", give specific fix steps.

Output a JSON array with this schema:
[
  {{
    "template_id": "<original template-id>",
    "name": "<vulnerability name>",
    "severity": "<critical|high|medium|low|info>",
    "host": "<affected host>",
    "url": "<matched URL>",
    "matched_at": "<exact match location from the batch>",
    "description": "<brief description>",
    "ai_validated": true,
    "ai_confidence": 0.85,
    "reason": "<verification notes>",
    "suggested_remediation": "<for true positives: concrete remediation; for false positives: empty string>"
  }}
]

Rules:
- Use the exact template-id and matched-at values from the batch for correlation.
- suggested_remediation must be "" when ai_validated is false.
- Only output JSON — no markdown fences or commentary outside the array."""

    tech_ctx = json.dumps(technologies, indent=2, default=str)[:2500]

    all_validated: list = []
    total = len(needs_ai)
    batch_size = max(5, min(VALIDATION_BATCH_SIZE, 20))

    for start in range(0, total, batch_size):
        batch = needs_ai[start : start + batch_size]
        findings_summary = []
        for f in batch:
            info = f.get("info", {}) if isinstance(f.get("info"), dict) else {}
            findings_summary.append({
                "template-id": f.get("template-id", ""),
                "name": info.get("name", ""),
                "severity": info.get("severity", ""),
                "host": f.get("host", ""),
                "matched-at": f.get("matched-at", ""),
                "type": f.get("type", ""),
            })

        user_prompt = f"""Target: {target_domain}

Technology Stack:
{tech_ctx}

Raw Nuclei Findings (batch {start // batch_size + 1}, findings {start + 1}-{start + len(batch)} of {total}):
{json.dumps(findings_summary, indent=2)}

Return a JSON array with one object per finding in this batch (same order preferred). Use exact template_id and matched_at from the batch for correlation."""

        if start == 0:
            _log("[PHASE 6]   LLM: openai (false-positive triage)")
        raw_response = _call_llm(system_prompt, user_prompt, prefer="openai")

        if raw_response:
            parsed = _parse_json_from_response(raw_response)
            if parsed and isinstance(parsed, list):
                merged = _merge_batch_with_ai(batch, parsed)
                all_validated.extend(merged)
                _log(f"[PHASE 6]   Batch {start // batch_size + 1}: AI merged {len(merged)} findings.")
            else:
                _log(f"[PHASE 6]   ⚠ Batch {start // batch_size + 1}: invalid AI format, heuristic fallback.")
                all_validated.extend(_fallback_validation(batch))
        else:
            _log(f"[PHASE 6]   ⚠ Batch {start // batch_size + 1}: no AI response, heuristic fallback.")
            all_validated.extend(_fallback_validation(batch))

    validated = auto_validated + all_validated

    fps = [v for v in validated if not v.get("ai_validated")]
    tps = [v for v in validated if v.get("ai_validated")]
    fp_path = os.path.join(domain_dir, "false_positives.json")
    verified_path = os.path.join(domain_dir, "verified_findings.json")

    with open(fp_path, "w", encoding="utf-8") as f:
        json.dump(fps, f, indent=2)
    with open(verified_path, "w", encoding="utf-8") as f:
        json.dump(tps, f, indent=2)

    # Save validated findings (full triage set: TP + FP with labels)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(validated, f, indent=2)

    _log(
        f"[PHASE 6] ✔ validated_findings.json ({len(validated)} total) | "
        f"verified_findings.json ({len(tps)} likely true) | "
        f"false_positives.json ({len(fps)} likely false)"
    )
    return output_path


# ═══════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════

def _fallback_validation(findings: list) -> list:
    """Keep all findings when AI is unavailable — default to true positive with low confidence."""
    validated = []
    for f in findings:
        info = f.get("info", {}) if isinstance(f.get("info"), dict) else {}
        validated.append({
            "template_id": f.get("template-id", f.get("template_id", "")),
            "name": info.get("name", f.get("name", "Unknown")),
            "severity": info.get("severity", f.get("severity", "unknown")),
            "host": f.get("host", ""),
            "url": f.get("matched-at", f.get("url", "")),
            "matched_at": f.get("matched-at", f.get("matched_at", "")),
            "description": info.get("description", f.get("description", "")),
            "ai_validated": True,
            "ai_confidence": 0.5,
            "reason": "AI validation unavailable — kept for manual review",
            "ai_remediation": "",
        })
    return validated


def analyze_finding_with_ai(finding: dict, target_domain: str = "", technologies: list = None) -> dict:
    """
    Deep AI analysis of a single finding for the attack graph detail panel.
    Returns a structured dict with explanation, attack scenario, remediation, and impact.
    """
    technologies = technologies or []
    tech_names = [t.get("name", "") if isinstance(t, dict) else str(t) for t in technologies][:20]

    system_prompt = """You are a senior penetration tester and security analyst.
A user clicked on a specific security finding in an attack surface map.
Provide a clear, structured analysis of this finding in JSON format.

Return ONLY a JSON object (no markdown fences) with these fields:
{
  "summary": "<1-2 sentence plain English explanation of what this finding means>",
  "attack_scenario": "<concrete steps an attacker could take to exploit this — be specific>",
  "business_impact": "<what could go wrong for the business if this is exploited>",
  "remediation": "<specific, actionable fix steps — patch version, config change, hardening>",
  "false_positive_notes": "<reasons this could be a false positive if applicable, else empty string>",
  "related_references": ["<CVE or OWASP link if applicable>"],
  "severity_justification": "<why this severity level is appropriate>"
}"""

    user_prompt = f"""Target domain: {target_domain or "unknown"}
Technology stack: {", ".join(tech_names) or "unknown"}

Finding details:
- Template ID: {finding.get("template_id", "")}
- Name: {finding.get("name", "")}
- Severity: {finding.get("severity", "")}
- Host: {finding.get("host", "")}
- Matched at: {finding.get("matched_at", "") or finding.get("url", "")}
- Description: {finding.get("description", "")}
- AI reason (from scan): {finding.get("ai_reason", "")}
- AI remediation (from scan): {finding.get("ai_remediation", "")}

Analyze this finding in detail for the security analyst."""

    raw = _call_llm(system_prompt, user_prompt, max_tokens=1200, prefer="openai")
    if not raw:
        return {
            "summary": finding.get("description") or finding.get("name", ""),
            "attack_scenario": "AI analysis unavailable.",
            "business_impact": "",
            "remediation": finding.get("ai_remediation", ""),
            "false_positive_notes": "",
            "related_references": [],
            "severity_justification": "",
            "error": "AI response unavailable",
        }

    # Strip markdown fences if present
    clean = raw.strip()
    if "```" in clean:
        m = re.search(r"```(?:json)?\s*\n?(.*?)```", clean, re.DOTALL)
        if m:
            clean = m.group(1).strip()

    try:
        result = json.loads(clean)
        if isinstance(result, dict):
            return result
    except json.JSONDecodeError:
        pass

    return {
        "summary": finding.get("description") or finding.get("name", ""),
        "attack_scenario": raw[:800],
        "business_impact": "",
        "remediation": finding.get("ai_remediation", ""),
        "false_positive_notes": "",
        "related_references": [],
        "severity_justification": "",
    }
