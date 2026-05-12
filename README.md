# Technieum Nuclei Scanner

AI-assisted vulnerability reconnaissance platform. Runs a multi-phase pipeline:
subdomain enumeration → port scanning → endpoint crawling → AI template selection → Nuclei scan → AI triage → deduplicated findings.

---

## Quick Start (Docker — recommended)

```bash
git clone https://github.com/thompson005/nuclei-scanner.git
cd nuclei-scanner

# Copy and fill in your config
cp technieum-recon/.env.example technieum-recon/.env
# At minimum set: OPENAI_API_KEY and SECRET_KEY

# Build and start (takes ~5-10 min on first build — compiling Go tools)
docker compose up --build -d

# Pull latest nuclei templates (run once after first boot)
docker compose exec app nuclei -update-templates -ud /app/templates
```

Open **http://localhost:5000** in your browser.

> **Security warning:** This scanner can target any public domain. Never expose the UI to the public internet without enabling authentication (`BASIC_AUTH_USER` + `BASIC_AUTH_PASS` in `.env`) or placing the app behind a VPN / authenticated reverse proxy.

---

## Configuration

```bash
cp technieum-recon/.env.example technieum-recon/.env
```

| Variable | Required | Description |
|---|---|---|
| `OPENAI_API_KEY` | **Yes** | OpenAI key for AI template selection and finding triage |
| `SECRET_KEY` | **Yes** | Flask session secret — generate: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `BASIC_AUTH_USER` | Recommended | Username for HTTP Basic Auth (leave blank to disable) |
| `BASIC_AUTH_PASS` | Recommended | Password for HTTP Basic Auth |
| `NUCLEI_TEMPLATES_DIR` | No | Path to nuclei templates (default: `/app/templates` in Docker) |
| `OPENAI_MODEL` | No | OpenAI model to use (default: `gpt-4o-mini`) |
| `NUCLEI_USE_ALL_TEMPLATES` | No | `1` = scan with all templates without AI filtering (heavy) |
| `NUCLEI_MAX_TARGETS` | No | Cap URLs sent to nuclei per scan (default: `5000`) |
| `FLASK_DEBUG` | No | `1` for development hot-reload (default: `0`) |

See `technieum-recon/.env.example` for all available options.

---

## Local Development (without Docker)

**Prerequisites:** Python 3.11+, and the recon tools (nuclei, httpx, naabu, subfinder) in PATH.

```bash
cd technieum-recon
pip install -r requirements.txt
cp .env.example .env   # fill in values
python app.py
```

Runs on http://localhost:5000 using Flask's built-in dev server.

---

## Production Deployment (Linux VPS)

### With Docker Compose

```bash
# On your server
git clone https://github.com/thompson005/nuclei-scanner.git
cd nuclei-scanner
cp technieum-recon/.env.example technieum-recon/.env
# edit .env — set OPENAI_API_KEY, SECRET_KEY, BASIC_AUTH_USER, BASIC_AUTH_PASS

docker compose up -d --build

# One-time: download nuclei templates into the persistent volume
docker compose exec app nuclei -update-templates -ud /app/templates

# View logs
docker compose logs -f app
```

### Behind nginx (HTTPS)

```nginx
server {
    listen 443 ssl;
    server_name your-domain.com;

    # SSL config (certbot --nginx will fill this in)
    ssl_certificate     /etc/letsencrypt/live/your-domain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/your-domain.com/privkey.pem;

    location / {
        proxy_pass         http://127.0.0.1:5000;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_buffering    off;       # required for SSE log streaming
        proxy_read_timeout 3600s;     # scans can run for hours
    }
}
```

Set up with: `sudo certbot --nginx -d your-domain.com`

---

## Scan Pipeline

```
Phase 1  Subdomain discovery    subfinder, assetfinder  (+ amass/chaos in deep mode)
Phase 2  Live host probing       httpx, naabu port scan  (+ katana/gau/waybackurls in deep mode)
Phase 3  AI template selection   OpenAI picks nuclei tags from detected technologies
Phase 4  Target aggregation      Merges all discovered URLs
Phase 5  Nuclei scan             nuclei runs against all targets with selected templates
Phase 6  AI triage               OpenAI validates each finding, filters false positives
Phase 7  Storage                 Deduplicated findings stored in SQLite
```

**Scan modes:**
- **Quick** — href scraper only. Skips heavy crawlers. ~15–40 min.
- **Deep** — full crawl with Katana + GAU + Waybackurls. ~60–120 min.

---

## Recon Tools Included

| Tool | Purpose |
|---|---|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Vulnerability scanning |
| [httpx](https://github.com/projectdiscovery/httpx) | HTTP probing |
| [naabu](https://github.com/projectdiscovery/naabu) | Port scanning |
| [subfinder](https://github.com/projectdiscovery/subfinder) | Subdomain enumeration |
| [katana](https://github.com/projectdiscovery/katana) | Web crawler (deep mode) |
| [gau](https://github.com/lc/gau) | URL archive crawling (deep mode) |
| [waybackurls](https://github.com/tomnomnom/waybackurls) | Wayback Machine URLs (deep mode) |
| nmap | Service and version detection |

All tools are pre-installed in the Docker image.

---

## Important Notes

- **Single worker only:** Gunicorn runs with `--workers 1 --threads 8`. The app uses in-process state (scan semaphore, SSE log queues) that is not safe across multiple workers. Do not override this.
- **Persistent data:** Docker Compose mounts named volumes for `reports/`, the SQLite DB, and `templates/`. Scan history survives container restarts.
- **Ethical use:** Only scan domains you own or have explicit written authorisation to test.
