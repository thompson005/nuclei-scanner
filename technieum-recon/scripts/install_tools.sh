#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════
#  TECHNIEUM — WSL Tool Installation Script
#  Installs ALL required security reconnaissance tools inside WSL
#  Usage: wsl bash scripts/install_tools.sh
# ═══════════════════════════════════════════════════════════════════════
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

log_info()    { echo -e "${CYAN}[INFO]${NC}  $1"; }
log_success() { echo -e "${GREEN}[✔]${NC}     $1"; }
log_warn()    { echo -e "${YELLOW}[⚠]${NC}     $1"; }
log_error()   { echo -e "${RED}[✘]${NC}     $1"; }
log_section() { echo -e "\n${YELLOW}━━━ $1 ━━━${NC}"; }

# ── Check if running inside WSL ──────────────────────────────────────
if ! grep -qiE "(microsoft|wsl)" /proc/version 2>/dev/null; then
    log_warn "This script is intended to run inside WSL."
    log_warn "Run it with: wsl bash scripts/install_tools.sh"
fi

# ── System Update ────────────────────────────────────────────────────
log_section "SYSTEM UPDATE"
log_info "Updating package lists..."
sudo apt-get update -y -qq
sudo apt-get upgrade -y -qq
log_success "System updated."

# ── Install System Dependencies ──────────────────────────────────────
log_section "SYSTEM DEPENDENCIES"
DEPS=(curl wget git unzip jq python3 python3-pip ruby build-essential libssl-dev libffi-dev nmap)
for dep in "${DEPS[@]}"; do
    if dpkg -s "$dep" &>/dev/null; then
        log_success "$dep already installed."
    else
        log_info "Installing $dep..."
        sudo apt-get install -y -qq "$dep"
        log_success "$dep installed."
    fi
done

# ── Install Go (required for most security tools) ───────────────────
log_section "GO LANGUAGE"
GO_VERSION="1.22.2"

if command -v go &>/dev/null; then
    CURRENT_GO=$(go version | awk '{print $3}' | sed 's/go//')
    log_success "Go already installed: v${CURRENT_GO}"
else
    log_info "Installing Go ${GO_VERSION}..."
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
    sudo rm -rf /usr/local/go
    sudo tar -C /usr/local -xzf /tmp/go.tar.gz
    rm /tmp/go.tar.gz

    # Add Go to PATH permanently
    if ! grep -q '/usr/local/go/bin' ~/.bashrc; then
        echo '' >> ~/.bashrc
        echo '# Go Language' >> ~/.bashrc
        echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
        echo 'export PATH=$PATH:$(go env GOPATH)/bin' >> ~/.bashrc
    fi

    export PATH=$PATH:/usr/local/go/bin
    export GOPATH=$(go env GOPATH)
    export PATH=$PATH:$GOPATH/bin

    log_success "Go ${GO_VERSION} installed."
fi

# Ensure GOPATH/bin is in current PATH
export PATH=$PATH:/usr/local/go/bin:$(go env GOPATH 2>/dev/null)/bin

# ── Helper: Install Go tool ──────────────────────────────────────────
install_go_tool() {
    local name="$1"
    local pkg="$2"

    if command -v "$name" &>/dev/null; then
        log_success "$name already installed."
    else
        log_info "Installing $name..."
        go install "$pkg" 2>/dev/null && log_success "$name installed." || log_error "Failed to install $name"
    fi
}

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 1 TOOLS — Subdomain Discovery
# ═══════════════════════════════════════════════════════════════════════
log_section "PHASE 1 — SUBDOMAIN DISCOVERY TOOLS"

# subfinder
install_go_tool "subfinder" "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"

# amass
install_go_tool "amass" "github.com/owasp-amass/amass/v4/...@master"

# assetfinder
install_go_tool "assetfinder" "github.com/tomnomnom/assetfinder@latest"

# chaos
install_go_tool "chaos" "github.com/projectdiscovery/chaos-client/cmd/chaos@latest"

# httpx
install_go_tool "httpx" "github.com/projectdiscovery/httpx/cmd/httpx@latest"

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 2 TOOLS — Endpoint & Technology Analysis
# ═══════════════════════════════════════════════════════════════════════
log_section "PHASE 2 — ENDPOINT & ANALYSIS TOOLS"

# gau (Get All URLs)
install_go_tool "gau" "github.com/lc/gau/v2/cmd/gau@latest"

# katana
install_go_tool "katana" "github.com/projectdiscovery/katana/cmd/katana@latest"

# waybackurls
install_go_tool "waybackurls" "github.com/tomnomnom/waybackurls@latest"

# arjun (Python-based parameter discovery)
log_info "Checking arjun..."
if command -v arjun &>/dev/null || pip3 show arjun &>/dev/null 2>&1; then
    log_success "arjun already installed."
else
    log_info "Installing arjun..."
    pip3 install arjun --quiet --break-system-packages 2>/dev/null || \
    pip3 install arjun --quiet 2>/dev/null && \
    log_success "arjun installed." || log_error "Failed to install arjun"
fi

# whatweb (Ruby-based tech detection)
log_info "Checking whatweb..."
if command -v whatweb &>/dev/null; then
    log_success "whatweb already installed."
else
    log_info "Installing whatweb..."
    sudo apt-get install -y -qq whatweb 2>/dev/null && \
    log_success "whatweb installed." || {
        log_warn "whatweb apt install failed. Trying from source..."
        cd /tmp
        git clone https://github.com/urbanadventurer/WhatWeb.git 2>/dev/null
        cd WhatWeb
        sudo make install 2>/dev/null && log_success "whatweb installed from source." || log_error "Failed to install whatweb"
        cd -
    }
fi

# ═══════════════════════════════════════════════════════════════════════
#  PHASE 5 TOOLS — Nuclei Scanner
# ═══════════════════════════════════════════════════════════════════════
log_section "PHASE 5 — NUCLEI SCANNER"

# nuclei
install_go_tool "nuclei" "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

# Update nuclei templates
if command -v nuclei &>/dev/null; then
    log_info "Updating Nuclei templates..."
    nuclei -update-templates -silent 2>/dev/null || log_warn "Template update skipped."
    log_success "Nuclei templates updated."
fi

# ═══════════════════════════════════════════════════════════════════════
#  ADDITIONAL UTILITIES
# ═══════════════════════════════════════════════════════════════════════
log_section "ADDITIONAL UTILITIES"

# anew (append new unique lines)
install_go_tool "anew" "github.com/tomnomnom/anew@latest"

# dnsx (DNS resolution)
install_go_tool "dnsx" "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"

# naabu (port scanner)
install_go_tool "naabu" "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"

# ═══════════════════════════════════════════════════════════════════════
#  VERIFICATION
# ═══════════════════════════════════════════════════════════════════════
log_section "VERIFICATION — CHECKING ALL TOOLS"

TOOLS=(subfinder amass assetfinder chaos httpx gau katana waybackurls nuclei jq whatweb dnsx naabu nmap)
INSTALLED=0
MISSING=0

for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        VERSION=$("$tool" -version 2>&1 | head -1 || echo "installed")
        log_success "$tool — $VERSION"
        ((INSTALLED++))
    else
        log_error "$tool — NOT FOUND"
        ((MISSING++))
    fi
done

# Check Python tools separately
for pytool in arjun; do
    if pip3 show "$pytool" &>/dev/null 2>&1 || command -v "$pytool" &>/dev/null; then
        log_success "$pytool — installed (Python)"
        ((INSTALLED++))
    else
        log_error "$pytool — NOT FOUND"
        ((MISSING++))
    fi
done

echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  TECHNIEUM — Tool Installation Summary${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "  Installed: ${GREEN}${INSTALLED}${NC}"
echo -e "  Missing:   ${RED}${MISSING}${NC}"
echo -e "  Total:     $((INSTALLED + MISSING))"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"

if [ "$MISSING" -gt 0 ]; then
    log_warn "Some tools failed to install. You may need to install them manually."
    log_warn "Check Go is in your PATH: export PATH=\$PATH:/usr/local/go/bin:\$(go env GOPATH)/bin"
    exit 1
else
    log_success "All tools installed successfully!"
    exit 0
fi
