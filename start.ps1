$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "CyberVault - Cryptographic Operations Platform"

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    Write-Host "[*] Python virtual environment not found. Creating .venv..."

    $basePython = $null
    foreach ($candidate in @("py", "python")) {
        if (Get-Command $candidate -ErrorAction SilentlyContinue) {
            $basePython = $candidate
            break
        }
    }

    if (-not $basePython) {
        throw "Python 3.10 or newer is required. Install Python and add it to PATH."
    }

    if ($basePython -eq "py") {
        & py -3 -m venv .venv
    } else {
        & python -m venv .venv
    }

    if (-not (Test-Path $python)) {
        throw "Failed to create the .venv virtual environment."
    }

    Write-Host "[*] Installing dependencies..."
    & $python -m pip install --upgrade pip
    & $python -m pip install -r requirements.txt
}

Write-Host "[*] Starting CyberVault at http://127.0.0.1:5000"
Start-Process "http://127.0.0.1:5000"
& $python app.py
