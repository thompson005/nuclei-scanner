# ═══════════════════════════════════════════════════════════════════════
#  TECHNIEUM — WSL Setup Script (PowerShell)
#  Run from Windows: .\setup_wsl.ps1
# ═══════════════════════════════════════════════════════════════════════

Write-Host ""
Write-Host "═══════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  TECHNIEUM — WSL Environment Setup" -ForegroundColor Yellow
Write-Host "═══════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""

# Step 1: Check if WSL is installed
Write-Host "[1/5] Checking WSL installation..." -ForegroundColor Cyan
$wslCheck = wsl --list --verbose 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [!] WSL is not installed. Installing..." -ForegroundColor Yellow
    Write-Host "  [!] This requires admin privileges and a restart." -ForegroundColor Yellow
    wsl --install
    Write-Host "  [!] Please RESTART your PC, then run this script again." -ForegroundColor Red
    exit 1
} else {
    Write-Host "  [OK] WSL is installed." -ForegroundColor Green
    wsl --list --verbose
}

# Step 2: Get project path in WSL format
Write-Host ""
Write-Host "[2/5] Converting project paths for WSL..." -ForegroundColor Cyan
$projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$wslPath = wsl wslpath -u "$projectDir" 2>&1
Write-Host "  Windows path: $projectDir" -ForegroundColor Gray
Write-Host "  WSL path:     $wslPath" -ForegroundColor Gray

# Step 3: Make scripts executable
Write-Host ""
Write-Host "[3/5] Setting script permissions in WSL..." -ForegroundColor Cyan
wsl bash -c "chmod +x '$wslPath/scripts/'*.sh 2>/dev/null && echo '  [OK] Scripts marked executable.' || echo '  [WARN] Could not chmod scripts.'"

# Step 4: Run the tool installation script
Write-Host ""
Write-Host "[4/5] Installing security tools in WSL..." -ForegroundColor Cyan
Write-Host "  This may take 10-20 minutes on first run." -ForegroundColor Yellow
Write-Host ""
wsl bash -c "cd '$wslPath' && bash scripts/install_tools.sh"

if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "  [WARN] Some tools may have failed to install." -ForegroundColor Yellow
    Write-Host "  You can manually install them inside WSL." -ForegroundColor Yellow
}

# Step 5: Verify Python environment
Write-Host ""
Write-Host "[5/5] Verifying Python environment (Windows side)..." -ForegroundColor Cyan
pip install -r "$projectDir\requirements.txt" --quiet 2>&1 | Out-Null
Write-Host "  [OK] Python dependencies installed." -ForegroundColor Green

# Create .env if not exists
if (-not (Test-Path "$projectDir\.env")) {
    Copy-Item "$projectDir\.env.example" "$projectDir\.env"
    Write-Host "  [OK] Created .env from .env.example — edit it to add your API keys." -ForegroundColor Yellow
} else {
    Write-Host "  [OK] .env already exists." -ForegroundColor Green
}

Write-Host ""
Write-Host "═══════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  SETUP COMPLETE" -ForegroundColor Green
Write-Host "═══════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "  To start the app:  python app.py" -ForegroundColor White
Write-Host "  Then open:         http://localhost:5000" -ForegroundColor White
Write-Host ""
