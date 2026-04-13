"""
Technieum Recon Workflow — AI Integration (Phases 3 & 6)
Phase 3: Intelligent Nuclei template selection using real template index
Phase 6: AI-powered false-positive validation of scan results
OpenAI-only mode
"""
import os
import json
import re
from config import (
    OPENAI_API_KEY, OPENAI_MODEL,
    REPORTS_DIR, TEMPLATES_DIR, NUCLEI_USE_ALL_TEMPLATES,
)
from modules.jsonutil import load_json_flexible, as_list, load_jsonl

# Validate at most this many findings per LLM call (avoid truncation / token limits)
VALIDATION_BATCH_SIZE = int(os.getenv("AI_VALIDATION_BATCH_SIZE", "25"))
# Hard cap for resolved template files selected in Phase 3.
PHASE3_MAX_TEMPLATES = int(os.getenv("AI_PHASE3_MAX_TEMPLATES", "5000"))
# Optional minimum template target for large scans (0 disables expansion).
PHASE3_MIN_TEMPLATES = int(os.getenv("AI_PHASE3_MIN_TEMPLATES", "0"))
PHASE3_EXPAND_BY_TECH = os.getenv("AI_PHASE3_EXPAND_BY_TECH", "1").strip().lower() in (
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

def _call_openai(system_prompt: str, user_prompt: str, max_tokens: int = 4096) -> str:
    if not (OPENAI_API_KEY and OpenAI):
        return ""
    try:
        client = OpenAI(api_key=OPENAI_API_KEY)
        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
            max_tokens=max_tokens,
        )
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
) -> str:
    _ = prefer
    return _call_openai(system_prompt, user_prompt, max_tokens)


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


# ═══════════════════════════════════════════════════════════════════════
#  TEMPLATE INDEX — Maps real .yaml files for AI selection
# ═══════════════════════════════════════════════════════════════════════

def _build_template_tag_summary() -> dict:
    """Build a tag → template files mapping from the nucleivault directory."""
    # Fast path: use prebuilt summary when available.
    scripts_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts")
    summary_path = os.path.join(scripts_dir, "template_tags_summary.json")
    if os.path.isfile(summary_path):
        try:
            with open(summary_path, "r", encoding="utf-8", errors="replace") as fh:
                cached = json.load(fh)
            if isinstance(cached, dict) and cached:
                normalized = {}
                for raw_tag, files in cached.items():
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
                    print(f"[TEMPLATE INDEX] Loaded cached summary: {len(normalized)} unique tags")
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

    # ── Get available template tags ────────────────────────────────────
    tag_map = _get_tag_map()
    available_tags = sorted(tag_map.keys())
    _log(f"[PHASE 3]   Available template tags: {len(available_tags)}")

    # ── Extract tech fingerprints ──────────────────────────────────────
    tech_list = _extract_technologies(technologies, httpx_tech, endpoints, target_domain=target_domain)
    _log(f"[PHASE 3]   Extracted tech fingerprints: {tech_list[:10]}...")

    available_set = {t.lower() for t in available_tags}
    seed_tags = _technology_seed_tags(tech_list, available_set)
    if seed_tags:
        _log(f"[PHASE 3]   Auto-seeded tags from fingerprints: {seed_tags}")

    # ── Build LLM prompt ───────────────────────────────────────────────
    system_prompt = """You are a Bug Bounty Reconnaissance Expert and Nuclei template specialist.

You receive a DETECTED technology fingerprint list (from WhatWeb, httpx -tech-detect, and URL patterns).
Your job is to pick Nuclei template TAGS that best match those EXACT technologies — not generic guesses.

CRITICAL RULES:
1. You MUST ONLY select tags from the AVAILABLE TAGS list provided in the user message.
2. Return ONLY a raw JSON array of tag strings — no markdown, no commentary.
3. You MUST include every tag listed under REQUIRED SEED TAGS that also appears in AVAILABLE TAGS (do not omit them).
4. Add 10–35 additional tags from AVAILABLE TAGS that align with the detected stack (framework, CMS, language, server).
5. Prioritize: CVEs, misconfigurations, default-logins, exposures for the detected stack.
6. Prefer tags whose names literally match or strongly relate to technologies in the fingerprint list.

Example output: ["wordpress","wp-plugin","apache","cve","xss","sqli","lfi","rce","exposure","misconfig"]"""

    # Tags weighted by popularity + tags whose names align with detected tech (techstract-style coverage)
    sorted_tags = sorted(available_tags, key=lambda t: len(tag_map.get(t, [])), reverse=True)
    top_tags = sorted_tags[:280]
    tech_linked = []
    for tag in available_tags:
        for tech in tech_list:
            if len(tech) >= 3 and (tech in tag or tag in tech):
                tech_linked.append(tag)
                break
    tech_linked = sorted(set(tech_linked))[:120]
    tag_choices = sorted(set(top_tags + tech_linked), key=lambda t: (-len(tag_map.get(t, [])), t))[:380]

    user_prompt = f"""Target: {target_domain}

Detected technology fingerprints (match your tag choices to these first):
{json.dumps(tech_list, indent=2)}

REQUIRED SEED TAGS (must appear in your JSON output if they are also listed in AVAILABLE TAGS):
{json.dumps(seed_tags)}

AVAILABLE TAGS (select ONLY from this list — every choice must appear here exactly):
{json.dumps(tag_choices)}"""

    # ── Call LLM (Phase 3: OpenAI preferred per workflow) ───────────────
    selected_tags = []
    _log("[PHASE 3]   LLM: openai (template selection)")
    raw_response = _call_llm(system_prompt, user_prompt, prefer="openai")

    if raw_response:
        parsed = _parse_json_from_response(raw_response)
        if isinstance(parsed, list) and all(isinstance(t, str) for t in parsed):
            # Validate tags exist
            selected_tags = [t for t in parsed if t.lower() in tag_map]
            _log(f"[PHASE 3]   AI selected {len(selected_tags)} valid tags: {selected_tags[:10]}...")
        else:
            _log("[PHASE 3]   ⚠ AI returned invalid format. Using heuristic fallback.")
    else:
        _log("[PHASE 3]   ⚠ No AI response. Using heuristic fallback.")

    if not selected_tags:
        selected_tags = _fallback_tag_selection(tech_list, available_tags)
        _log(f"[PHASE 3]   Heuristic selected {len(selected_tags)} tags.")
    else:
        selected_tags = _dedupe_tag_sequence(selected_tags, tag_map)

    selected_tags = _dedupe_tag_sequence(seed_tags + selected_tags, tag_map)
    _log(f"[PHASE 3]   Final tag list (seeds + AI/heuristic): {len(selected_tags)} tags")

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

    return sorted(tech_set)[:50]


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


def _fallback_tag_selection(tech_list: list, available_tags: list) -> list:
    """Heuristic tag selection when AI is unavailable."""
    selected = set()

    # Always include these general tags
    general = ["cve", "xss", "sqli", "lfi", "rce", "ssrf", "redirect",
               "exposure", "misconfig", "default-login", "tech", "panel",
               "config", "disclosure", "unauth", "traversal", "injection"]
    for tag in general:
        if tag in available_tags:
            selected.add(tag)

    # Map detected tech to tags (substring match on fingerprint tokens)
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
                if tag in available_tags:
                    selected.add(tag)

    for tech in tech_list:
        tl = str(tech).lower()
        for key, tags in tech_tag_map.items():
            if key in tl:
                for tag in tags:
                    if tag in available_tags:
                        selected.add(tag)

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

    # ── Build validation prompt ────────────────────────────────────────
    system_prompt = """You are a senior security analyst triaging Nuclei scan output.

Your job is ONLY to verify findings and separate false positives from real issues.
Do not select or rank templates — that already ran.

For each finding:
- If it is a FALSE POSITIVE: set "ai_validated": false. In "reason", state concrete evidence
  (e.g. default page, CDN WAF banner, benign header, out-of-scope asset, matcher too broad).
- If it is a TRUE POSITIVE: set "ai_validated": true. In "reason", briefly justify why it is exploitable
  or materially risky. In "suggested_remediation", give specific fix steps (patch, config change,
  hardening, validation) the operator can apply.

Output a JSON array with this schema:
[
  {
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
  }
]

Rules:
- Use the exact template-id and matched-at values from the batch for correlation.
- suggested_remediation must be "" when ai_validated is false.
- Only output JSON — no markdown fences or commentary outside the array."""

    tech_ctx = json.dumps(technologies, indent=2, default=str)[:2500]

    all_validated: list = []
    total = len(findings)
    batch_size = max(5, min(VALIDATION_BATCH_SIZE, 40))

    for start in range(0, total, batch_size):
        batch = findings[start : start + batch_size]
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

    validated = all_validated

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
    """Mark all findings as unvalidated when AI is unavailable."""
    validated = []
    for f in findings:
        validated.append({
            "template_id": f.get("template-id", f.get("template_id", "")),
            "name": f.get("info", {}).get("name", f.get("name", "Unknown")),
            "severity": f.get("info", {}).get("severity", f.get("severity", "unknown")),
            "host": f.get("host", ""),
            "url": f.get("matched-at", f.get("url", "")),
            "matched_at": f.get("matched-at", f.get("matched_at", "")),
            "description": f.get("info", {}).get("description", f.get("description", "")),
            "ai_validated": False,
            "ai_confidence": 0.0,
            "reason": "AI validation unavailable — manual review required",
            "ai_remediation": "",
        })
    return validated
