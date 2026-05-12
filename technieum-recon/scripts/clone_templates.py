"""
Clone or update Nuclei template repositories into the nucleivault directory.
Runs on Windows (native) and Linux/WSL.

Vault structure after cloning:
  nucleivault/
    nuclei-templates/      ← official ProjectDiscovery (12K+ templates, CVEs, panels, misconfigs)
    fuzzing/               ← ProjectDiscovery fuzzing templates (zero-day discovery)
    ai-generated/          ← AI-generated templates for new CVEs (validate before prod)
    community/             ← emadshanab aggregated community pack
    h0tak88r/              ← curated research templates

Usage:
    python clone_templates.py [--vault /path/to/nucleivault]

After cloning, automatically rebuilds the template index across all repos.
"""
import os
import sys
import subprocess
import argparse
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

REPOS = [
    # ── Official ProjectDiscovery ──────────────────────────────────────
    {
        "name": "projectdiscovery/nuclei-templates",
        "url": "https://github.com/projectdiscovery/nuclei-templates.git",
        "subdir": "nuclei-templates",
        "description": "Official templates: CVEs, panels, misconfigs, exposures, tech-detect",
    },
    {
        "name": "projectdiscovery/fuzzing-templates",
        "url": "https://github.com/projectdiscovery/fuzzing-templates.git",
        "subdir": "fuzzing",
        "description": "Fuzzing templates for unknown/zero-day vulnerability discovery",
    },
    {
        "name": "projectdiscovery/nuclei-templates-ai",
        "url": "https://github.com/projectdiscovery/nuclei-templates-ai.git",
        "subdir": "ai-generated",
        "description": "AI-generated templates for newly disclosed CVEs (gap filler)",
    },
    # ── Community ──────────────────────────────────────────────────────
    {
        "name": "emadshanab/Nuclei-Templates-Collection",
        "url": "https://github.com/emadshanab/Nuclei-Templates-Collection.git",
        "subdir": "community",
        "description": "Aggregated community pack including zero-days and fuzzing templates",
    },
    {
        "name": "h0tak88r/nuclei_templates",
        "url": "https://github.com/h0tak88r/nuclei_templates.git",
        "subdir": "h0tak88r",
        "description": "Curated research templates from multiple public sources",
    },
]


def _default_vault_dir() -> str:
    from_env = os.getenv("NUCLEI_TEMPLATES_DIR", "").strip()
    if from_env:
        return from_env
    return str(Path(SCRIPT_DIR).parent.parent / "nucleivault")


def _run(cmd: list[str], cwd: str | None = None) -> int:
    print(f"  $ {' '.join(cmd)}", flush=True)
    try:
        proc = subprocess.run(cmd, cwd=cwd, text=True, encoding="utf-8", errors="replace")
        return proc.returncode
    except FileNotFoundError:
        print(f"  [ERROR] Command not found: {cmd[0]}. Install git and ensure it is in PATH.")
        return 127


def _count_yaml(directory: str) -> int:
    total = 0
    for root, _dirs, files in os.walk(directory):
        total += sum(1 for f in files if f.endswith((".yaml", ".yml")))
    return total


def clone_or_update(vault_dir: str) -> bool:
    os.makedirs(vault_dir, exist_ok=True)
    print(f"[VAULT] Target directory: {vault_dir}", flush=True)
    any_ok = False

    for repo in REPOS:
        dest = os.path.join(vault_dir, repo["subdir"])
        git_dir = os.path.join(dest, ".git")
        print(f"\n[VAULT] -- {repo['name']} --", flush=True)
        print(f"  {repo['description']}", flush=True)

        if os.path.isdir(git_dir):
            print(f"  Updating existing clone in {dest}", flush=True)
            rc = _run(["git", "pull", "--depth=1", "--ff-only"], cwd=dest)
            if rc != 0:
                # Try a full fetch/reset if ff-only fails (diverged shallow)
                print(f"  Fast-forward failed; retrying with fetch+reset …", flush=True)
                _run(["git", "fetch", "--depth=1", "origin"], cwd=dest)
                rc = _run(["git", "reset", "--hard", "origin/HEAD"], cwd=dest)
            if rc == 0:
                count = _count_yaml(dest)
                print(f"  OK — {count} templates", flush=True)
                any_ok = True
            else:
                print(f"  [WARN] Update failed (rc={rc}); skipping {repo['name']}", flush=True)
        else:
            print(f"  Cloning into {dest}", flush=True)
            os.makedirs(dest, exist_ok=True)
            rc = _run(["git", "clone", "--depth=1", repo["url"], dest])
            if rc == 0:
                count = _count_yaml(dest)
                print(f"  OK — {count} templates", flush=True)
                any_ok = True
            else:
                print(f"  [WARN] Clone failed (rc={rc}); skipping {repo['name']}", flush=True)

    total = _count_yaml(vault_dir)
    print(f"\n[VAULT] Total templates in vault: {total}", flush=True)
    return any_ok


def rebuild_index(vault_dir: str) -> None:
    index_script = os.path.join(SCRIPT_DIR, "build_template_index.py")
    if not os.path.isfile(index_script):
        print(f"[INDEX] build_template_index.py not found at {index_script}, skipping.")
        return
    print(f"\n[INDEX] Rebuilding template index from {vault_dir} …", flush=True)
    rc = _run([sys.executable, index_script, "--dir", vault_dir])
    if rc == 0:
        print("[INDEX] Index rebuild complete.", flush=True)
    else:
        print(f"[INDEX] Index rebuild exited with code {rc}.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Clone/update Nuclei template repos into nucleivault.")
    parser.add_argument("--vault", default=None, help="Path to nucleivault directory (overrides env)")
    args = parser.parse_args()

    vault = args.vault or _default_vault_dir()
    ok = clone_or_update(vault)
    if ok:
        rebuild_index(vault)
    sys.exit(0 if ok else 1)
