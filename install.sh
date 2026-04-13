#!/bin/bash

# Recon Pipeline Installation Script
# This script installs all necessary tools for the discovery and analysis phases.

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${YELLOW}[*] Starting Recon Pipeline Installation...${NC}"

# 1. Update and install basic dependencies
echo -e "${GREEN}[+] Updating system and installing base dependencies...${NC}"
sudo apt-get update
sudo apt-get install -y git python3 python3-pip wget curl jq unzip build-essential libpcap-dev libxml2-dev libxslt1-dev zlib1g-dev libffi-dev libssl-dev

# 2. Install Go (if not installed)
if ! command -v go &> /dev/null; then
    echo -e "${GREEN}[+] Installing Go...${NC}"
    GO_VERSION="1.21.5"
    wget https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz
    sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz
    rm go${GO_VERSION}.linux-amd64.tar.gz
    echo "export PATH=\$PATH:/usr/local/go/bin:\$HOME/go/bin" >> ~/.bashrc
    source ~/.bashrc
fi

# 3. Install Project Discovery Tools (Go-based)
echo -e "${GREEN}[+] Installing Project Discovery tools...${NC}"
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest

# 4. Install other Go-based tools
echo -e "${GREEN}[+] Installing other Go tools...${NC}"
go install -v github.com/OWASP/Amass/v3/...@master
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest

# 5. Install Python-based tools
echo -e "${GREEN}[+] Installing Python tools...${NC}"
pip3 install arjun paramspider requests wappalyzer-python-cli

# Install LinkFinder
git clone https://github.com/GerbenJavado/LinkFinder.git /tmp/LinkFinder
cd /tmp/LinkFinder && sudo python3 setup.py install && cd -

# Install SecretFinder
git clone https://github.com/m4ll0k/SecretFinder.git /tmp/SecretFinder
cd /tmp/SecretFinder && pip3 install -r requirements.txt && cd -

# 6. Install WhatWeb
echo -e "${GREEN}[+] Installing WhatWeb...${NC}"
sudo apt-get install -y whatweb

# 7. Create directory structure for templates and results
mkdir -p ~/recon_results
mkdir -p ~/2L_templates

echo -e "${YELLOW}[!] Installation complete. Please restart your terminal or run 'source ~/.bashrc' to use Go tools.${NC}"
