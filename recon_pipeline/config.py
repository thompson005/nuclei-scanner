import os

# Configuration for Recon Pipeline

# 1. Path Configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
OUTPUT_DIR = os.path.join(BASE_DIR, "results")
TEMPLATES_DIR = "c:\\Users\\Vimalatithyan\\OneDrive\\Desktop\\templates\\new templates"

# 2. Tool Commands (ensure they are in your PATH)
TOOLS = {
    "subfinder": "subfinder",
    "amass": "amass",
    "assetfinder": "assetfinder",
    "chaos": "chaos",
    "httpx": "httpx",
    "gau": "gau",
    "katana": "katana",
    "waybackurls": "waybackurls",
    "arjun": "arjun",
    "paramspider": "paramspider",
    "linkfinder": "linkfinder",
    "secretfinder": "SecretFinder",
    "nuclei": "nuclei",
    "wappalyzer": "wappalyzer-cli",
    "whatweb": "whatweb"
}

# 3. AI Selection (LLM Settings)
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "YOUR_API_KEY_HERE")
MODEL_NAME = "gpt-4"

# 4. Scanning Settings
RATE_LIMIT = 100
THREADS = 50
TIMEOUT = 10

# Ensure directories exist
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)
