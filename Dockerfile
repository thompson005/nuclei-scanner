# ── Stage 1: Download Go security tools ───────────────────────────────
FROM golang:1.22-bookworm AS tools

RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*

# Install ProjectDiscovery tools + auxiliary crawlers
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/tomnomnom/waybackurls@latest && \
    go install -v github.com/tomnomnom/assetfinder@latest

# ── Stage 2: Runtime image ─────────────────────────────────────────────
FROM python:3.11-slim-bookworm

# System dependencies: nmap + weasyprint libs + runtime essentials
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    nmap \
    curl \
    ca-certificates \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libffi-dev \
    libcairo2 \
    libglib2.0-0 \
    shared-mime-info \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

# Copy compiled Go tools from stage 1
COPY --from=tools /go/bin/nuclei       /usr/local/bin/nuclei
COPY --from=tools /go/bin/httpx        /usr/local/bin/httpx
COPY --from=tools /go/bin/naabu        /usr/local/bin/naabu
COPY --from=tools /go/bin/subfinder    /usr/local/bin/subfinder
COPY --from=tools /go/bin/katana       /usr/local/bin/katana
COPY --from=tools /go/bin/gau          /usr/local/bin/gau
COPY --from=tools /go/bin/waybackurls  /usr/local/bin/waybackurls
COPY --from=tools /go/bin/assetfinder  /usr/local/bin/assetfinder

WORKDIR /app

# Install Python dependencies
COPY technieum-recon/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY technieum-recon/ .

# Create persistent data directories
RUN mkdir -p reports templates

# Non-root user for security
RUN useradd -m -u 1000 technieum && chown -R technieum:technieum /app
USER technieum

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -sf http://localhost:5000/api/health || exit 1

# Single worker — in-process scan state (semaphore, SSE queues) is not safe across workers
CMD ["gunicorn", "app:app", \
     "--bind", "0.0.0.0:5000", \
     "--workers", "1", \
     "--threads", "8", \
     "--timeout", "0", \
     "--access-logfile", "-", \
     "--error-logfile", "-"]
