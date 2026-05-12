"""
Technieum Recon Workflow — Configuration
Handles Windows ↔ WSL path conversion for tool execution.
Auto-detects WSL distro (Kali, Ubuntu, etc.)
"""
import os
import subprocess
import platform
from dotenv import load_dotenv

load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=True)

# ── Paths ──────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
SCRIPTS_DIR = os.path.join(BASE_DIR, "scripts")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATABASE_PATH = os.path.join(BASE_DIR, "recon.db")
TEMPLATES_DIR = os.getenv(
    "NUCLEI_TEMPLATES_DIR",
    os.path.join(os.path.dirname(BASE_DIR), "nucleivault"),
)

# ── AI API Keys ────────────────────────────────────────────────────────
# For true Phase 3 AI template selection, set OPENAI_API_KEY and OPENAI_MODEL
# in technieum-recon/.env, restart Flask, then verify /api/system-status or
# Settings -> Test AI connectivity reports OpenAI as configured.
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()

# ── Scan Defaults ──────────────────────────────────────────────────────
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "100"))
THREADS = int(os.getenv("THREADS", "50"))
TIMEOUT = int(os.getenv("TIMEOUT", "10"))

# When true: Phase 3 skips LLM tag selection and registers every template under TEMPLATES_DIR.
# Default off: Phase 3 uses recon + AI/heuristics to pick technology-aligned template tags.
# Phase 5 passes template paths via Nuclei -t <listfile> (one path per line).
NUCLEI_USE_ALL_TEMPLATES = os.getenv("NUCLEI_USE_ALL_TEMPLATES", "0").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)

# ── Flask ──────────────────────────────────────────────────────────────
_DEFAULT_SECRET = "technieum-secret-key-change-me"
SECRET_KEY = os.getenv("SECRET_KEY", _DEFAULT_SECRET)
DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

if SECRET_KEY == _DEFAULT_SECRET and not DEBUG:
    import warnings
    warnings.warn(
        "SECRET_KEY is set to the default placeholder. "
        "Set a strong random value in your .env before deploying.",
        stacklevel=2,
    )

# ── WSL Configuration ─────────────────────────────────────────────────
IS_WINDOWS = platform.system() == "Windows"

def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


USE_WSL = _env_bool("TECHNIEUM_USE_WSL", IS_WINDOWS)

# Detect which WSL distro to use (kali-linux, Ubuntu, etc.)
WSL_DISTRO = os.getenv("WSL_DISTRO", "")


def _detect_wsl_distro() -> str:
    """Auto-detect the installed WSL distribution."""
    if not IS_WINDOWS or not USE_WSL:
        return ""
    # If user explicitly set it in .env, use that
    if WSL_DISTRO:
        return WSL_DISTRO
    try:
        result = subprocess.run(
            ["wsl", "--list", "--quiet"],
            capture_output=True, text=True, timeout=10,
            encoding="utf-8", errors="replace",
        )
        if result.returncode == 0:
            distros = [
                line.strip().replace("\x00", "")
                for line in result.stdout.strip().split("\n")
                if line.strip().replace("\x00", "")
            ]
            # Prefer kali-linux, then Ubuntu, then whatever is first
            for preferred in ["kali-linux", "Kali", "Ubuntu"]:
                for d in distros:
                    if preferred.lower() in d.lower():
                        return d.strip()
            if distros:
                return distros[0].strip()
    except Exception:
        pass
    return ""


DETECTED_DISTRO = _detect_wsl_distro()


def win_to_wsl_path(win_path: str) -> str:
    """Convert a Windows path to WSL /mnt/... path."""
    if not IS_WINDOWS:
        return win_path
    try:
        cmd = ["wsl"]
        if DETECTED_DISTRO:
            cmd += ["-d", DETECTED_DISTRO]
        cmd += ["wslpath", "-u", win_path]
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=5,
            encoding="utf-8", errors="replace",
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    # Manual fallback: C:\Users\... → /mnt/c/Users/...
    path = win_path.replace("\\", "/")
    if len(path) >= 2 and path[1] == ":":
        drive = path[0].lower()
        path = f"/mnt/{drive}{path[2:]}"
    return path


# Pre-compute WSL paths for critical directories
WSL_BASE_DIR = win_to_wsl_path(BASE_DIR) if USE_WSL else BASE_DIR
WSL_SCRIPTS_DIR = win_to_wsl_path(SCRIPTS_DIR) if USE_WSL else SCRIPTS_DIR
WSL_REPORTS_DIR = win_to_wsl_path(REPORTS_DIR) if USE_WSL else REPORTS_DIR
WSL_TEMPLATES_DIR = win_to_wsl_path(TEMPLATES_DIR) if USE_WSL else TEMPLATES_DIR

# Ensure required directories exist
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(SCRIPTS_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

# Log WSL config on import
if USE_WSL:
    print(f"[CONFIG] WSL mode enabled")
    print(f"[CONFIG] WSL distro: {DETECTED_DISTRO or 'default'}")
    print(f"[CONFIG] WSL base dir: {WSL_BASE_DIR}")
    print(f"[CONFIG] Templates dir: {TEMPLATES_DIR}")
    print(f"[CONFIG] OpenAI API: {'configured' if OPENAI_API_KEY else 'not set'}")
