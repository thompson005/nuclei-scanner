"""
Build a searchable index of all Nuclei templates for AI template selection.

Usage:
    python build_template_index.py [--dir /path/to/templates]

Reads NUCLEI_TEMPLATES_DIR from environment if --dir is not supplied.
Falls back to ../nucleivault relative to this script.

Tag enrichment: infers additional tags from directory structure so templates
organized by folder (apache/, cisco/, cves/2021/) are discoverable by the AI
even when their YAML tags field is empty or missing the technology name.
"""
import os
import re
import sys
import json
import argparse
from pathlib import Path

# Load .env so NUCLEI_TEMPLATES_DIR is available when run as a script
try:
    from dotenv import load_dotenv
    _env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
    load_dotenv(dotenv_path=os.path.abspath(_env_path), override=False)
except ImportError:
    pass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_PATH = os.path.join(SCRIPT_DIR, "template_index.json")
TAGS_PATH = os.path.join(SCRIPT_DIR, "template_tags_summary.json")

# Directory name → inferred tags mapping.
# Keys are lowercased directory names; values are tags to add.
_DIR_TAG_MAP: dict[str, list[str]] = {
    "apache": ["apache"],
    "nginx": ["nginx"],
    "iis": ["iis", "microsoft"],
    "tomcat": ["tomcat", "apache", "java"],
    "cisco": ["cisco", "network"],
    "juniper": ["juniper", "network"],
    "f5": ["f5", "network"],
    "fortinet": ["fortinet", "network"],
    "paloalto": ["paloalto", "network"],
    "citrix": ["citrix"],
    "vmware": ["vmware"],
    "oracle": ["oracle"],
    "microsoft": ["microsoft"],
    "sharepoint": ["sharepoint", "microsoft"],
    "exchange": ["exchange", "microsoft"],
    "jenkins": ["jenkins", "cicd"],
    "gitlab": ["gitlab", "cicd"],
    "github": ["github"],
    "bitbucket": ["bitbucket", "cicd"],
    "jira": ["jira", "atlassian"],
    "confluence": ["confluence", "atlassian"],
    "wordpress": ["wordpress", "cms"],
    "wp-plugin": ["wordpress", "wp-plugin"],
    "drupal": ["drupal", "cms"],
    "joomla": ["joomla", "cms"],
    "magento": ["magento", "cms", "ecommerce"],
    "django": ["django", "python"],
    "flask": ["flask", "python"],
    "rails": ["rails", "ruby"],
    "laravel": ["laravel", "php"],
    "php": ["php"],
    "java": ["java"],
    "python": ["python"],
    "node": ["nodejs", "javascript"],
    "nodejs": ["nodejs", "javascript"],
    "spring": ["spring", "java"],
    "struts": ["struts", "java", "apache"],
    "solr": ["solr", "apache"],
    "elasticsearch": ["elasticsearch", "elastic"],
    "kibana": ["kibana", "elastic"],
    "redis": ["redis"],
    "mongodb": ["mongodb"],
    "mysql": ["mysql"],
    "postgresql": ["postgresql"],
    "mssql": ["mssql", "microsoft"],
    "docker": ["docker", "containers"],
    "kubernetes": ["kubernetes", "containers"],
    "containers": ["docker", "containers"],
    "grafana": ["grafana"],
    "prometheus": ["prometheus"],
    "splunk": ["splunk"],
    "sonarqube": ["sonarqube"],
    "nexus": ["nexus", "sonatype"],
    "artifactory": ["artifactory", "jfrog"],
    "jfrog": ["jfrog"],
    "phpmyadmin": ["phpmyadmin", "mysql"],
    "wordpress-plugins": ["wordpress", "wp-plugin"],
    "wordpress-themes": ["wordpress", "wp-theme"],
    "cves": ["cve"],
    "fuzzing": ["fuzzing", "fuzz"],
    "exposed-panels": ["panel", "exposure"],
    "exposures": ["exposure"],
    "misconfigurations": ["misconfig"],
    "misconfiguration": ["misconfig"],
    "network": ["network"],
    "ssl": ["ssl", "tls"],
    "tls": ["tls", "ssl"],
    "dns": ["dns"],
    "smtp": ["smtp", "email"],
    "ftp": ["ftp"],
    "ssh": ["ssh"],
    "rdp": ["rdp", "microsoft"],
    "http": ["http"],
    "api": ["api"],
    "graphql": ["graphql", "api"],
    "swagger": ["swagger", "api"],
    "websocket": ["websocket"],
    "xss": ["xss"],
    "sqli": ["sqli", "sql-injection"],
    "injection": ["injection"],
    "lfi": ["lfi"],
    "rfi": ["rfi"],
    "rce": ["rce"],
    "ssrf": ["ssrf"],
    "xxe": ["xxe"],
    "idor": ["idor"],
    "auth": ["auth", "authentication"],
    "bypass": ["bypass", "auth"],
    "default-credentials": ["default-login", "credentials"],
    "default-logins": ["default-login", "credentials"],
    "credentials": ["credentials", "auth"],
    "tokens": ["token", "exposure"],
    "secrets": ["exposure", "secrets"],
    "backup": ["backup", "exposure"],
    "log": ["logs", "exposure"],
    "logs": ["logs", "exposure"],
    "debug": ["debug", "exposure"],
    "info": ["info", "exposure"],
    "tech-detect": ["tech", "detect"],
    "technology": ["tech", "detect"],
    "detect": ["detect"],
    "fingerprint": ["tech", "detect"],
    "headless": ["headless"],
    "file": ["file", "exposure"],
    "upload": ["upload", "file"],
    "takeover": ["takeover", "subdomain"],
    "subdomain": ["subdomain", "takeover"],
    "cloud": ["cloud"],
    "aws": ["aws", "cloud"],
    "gcp": ["gcp", "cloud"],
    "azure": ["azure", "cloud", "microsoft"],
    "s3": ["aws", "s3", "cloud"],
    "firebase": ["firebase", "cloud"],
    "heroku": ["heroku", "cloud"],
    "wp-content": ["wordpress"],
    "other": [],
}

# Year directories under cves/ map to cve + year-specific tag
_CVE_YEAR_RE = re.compile(r"^(19|20)\d{2}$")


def _infer_dir_tags(rel_path: str) -> list[str]:
    """Return tags inferred from the directory components of a relative path."""
    parts = rel_path.replace("\\", "/").split("/")
    # Drop the filename
    dirs = [p.lower() for p in parts[:-1] if p]

    inferred: list[str] = []
    in_cves = False

    for part in dirs:
        if part == "cves":
            in_cves = True
            if "cve" not in inferred:
                inferred.append("cve")
        elif in_cves and _CVE_YEAR_RE.match(part):
            year_tag = f"cve{part}"
            if year_tag not in inferred:
                inferred.append(year_tag)
            if "cve" not in inferred:
                inferred.append("cve")
        else:
            mapped = _DIR_TAG_MAP.get(part)
            if mapped:
                for t in mapped:
                    if t not in inferred:
                        inferred.append(t)
            # Also add the raw directory name if it looks like a tech name
            # (≥3 chars, alphanumeric/hyphen, not a generic word)
            elif len(part) >= 3 and re.match(r"^[a-z0-9][a-z0-9\-]+$", part):
                _skip = {
                    "http", "https", "misc", "test", "new", "old", "scripts",
                    "templates", "data", "docs", "examples", "helpers", "utils",
                    "common", "generic", "general", "base", "core", "lib",
                    "nuclei-templates", "nucleivault", "vimalatidhyan",
                    "projectdiscovery", "community", "h0tak88r", "ai-generated",
                    "fuzzing", "v1", "v2", "v3",
                }
                if part not in _skip:
                    inferred.append(part)

    return inferred


def _default_templates_dir() -> str:
    from_env = os.getenv("NUCLEI_TEMPLATES_DIR", "").strip()
    if from_env:
        return from_env
    return str(Path(SCRIPT_DIR).parent.parent / "nucleivault")


def build_index(templates_dir: str | None = None) -> dict:
    if not templates_dir:
        templates_dir = _default_templates_dir()

    templates_dir = os.path.abspath(templates_dir)
    if not os.path.isdir(templates_dir):
        print(f"[ERROR] Templates directory not found: {templates_dir}")
        print(f"        Set NUCLEI_TEMPLATES_DIR in .env or pass --dir <path>")
        return {"count": 0, "unique_tags": 0}

    print(f"[INDEX] Scanning: {templates_dir}")

    index = []
    count = 0
    errors = 0
    enriched_count = 0
    no_tags_count = 0

    for root, _dirs, files in os.walk(templates_dir):
        for fname in files:
            if not fname.endswith((".yaml", ".yml")):
                continue
            count += 1
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, templates_dir).replace("\\", "/")
            try:
                name = severity = tags_str = desc = ""
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    for i, line in enumerate(fh):
                        if i > 120:
                            break
                        stripped = line.strip()
                        if stripped.startswith("name:") and not name:
                            name = stripped[5:].strip().strip('"').strip("'")
                        elif stripped.startswith("severity:") and not severity:
                            severity = stripped[9:].strip().strip('"').strip("'")
                        elif stripped.startswith("tags:") and not tags_str:
                            tags_str = stripped[5:].strip().strip('"').strip("'")
                        elif stripped.startswith("description:") and not desc:
                            desc = stripped[12:].strip().strip('"').strip("'")

                # Enrich tags from directory structure
                yaml_tags = [t.strip().lower() for t in tags_str.split(",") if t.strip()]
                if not yaml_tags:
                    no_tags_count += 1
                dir_tags = _infer_dir_tags(rel)
                yaml_set = set(yaml_tags)
                # Conflict guard: don't add network/hardware vendor dir tags onto
                # templates that are clearly CMS/web-app (to avoid f5/ directory
                # full of WordPress CVEs getting the "f5" network tag).
                _cms_web_markers = {"wordpress", "wp-plugin", "wp-theme", "drupal", "joomla", "magento"}
                _hw_vendor_dir_tags = {"f5", "cisco", "juniper", "fortinet", "paloalto", "citrix"}
                is_cms_template = bool(yaml_set & _cms_web_markers)
                added = [
                    t for t in dir_tags
                    if t not in yaml_set
                    and not (is_cms_template and t in _hw_vendor_dir_tags)
                ]
                if added:
                    enriched_count += 1
                    all_tags = yaml_tags + added
                    tags_str = ",".join(all_tags)

                index.append({
                    "file": rel,
                    "name": name[:120],
                    "severity": severity[:20],
                    "tags": tags_str[:500],
                    "desc": desc[:200],
                })
            except Exception:
                errors += 1

    print(f"[INDEX] Scanned {count} templates ({errors} errors)")
    print(f"[INDEX] Tag-enriched: {enriched_count} templates (added dir-inferred tags)")
    print(f"[INDEX] No-tag templates: {no_tags_count} (now tagged via directory)")

    with open(INDEX_PATH, "w", encoding="utf-8") as fh:
        json.dump(index, fh)
    print(f"[INDEX] Wrote template_index.json ({count} entries)")

    # Build tag -> relative file paths mapping (no per-tag cap — runtime caps at query time)
    tag_map: dict[str, list[str]] = {}
    for item in index:
        tag_list = [t.strip().lower() for t in item["tags"].split(",") if t.strip()]
        for tag in tag_list:
            if tag not in tag_map:
                tag_map[tag] = []
            tag_map[tag].append(item["file"])

    with open(TAGS_PATH, "w", encoding="utf-8") as fh:
        json.dump(tag_map, fh, indent=0)

    unique_tags = len(tag_map)
    print(f"[INDEX] Unique tags: {unique_tags}")

    sorted_tags = sorted(tag_map.items(), key=lambda x: len(x[1]), reverse=True)
    print("[INDEX] Top 20 tags by template count:")
    for tag, files in sorted_tags[:20]:
        print(f"  {tag}: {len(files)}")

    return {"count": count, "unique_tags": unique_tags}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build Nuclei template index for AI selection.")
    parser.add_argument("--dir", default=None, help="Path to templates directory (overrides env)")
    args = parser.parse_args()
    result = build_index(args.dir)
    sys.exit(0 if result["count"] > 0 else 1)
