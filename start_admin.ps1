[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 5000
)

$ErrorActionPreference = "Stop"
$pythonPath = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$appPath = Join-Path $PSScriptRoot "app.py"

if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
    throw "CyberVault's existing Python virtual environment was not found at '$pythonPath'."
}

$username = (Read-Host "Administrator username").Trim()
if ([string]::IsNullOrWhiteSpace($username)) {
    throw "Administrator username cannot be empty."
}

$securePassword = Read-Host "Administrator password (minimum 12 characters)" -AsSecureString
if ($securePassword.Length -lt 12) {
    $securePassword.Dispose()
    throw "Administrator password must contain at least 12 characters."
}

$environmentNames = @("APP_ADMIN_USERNAME", "APP_ADMIN_PASSWORD", "PORT", "FLASK_DEBUG")
$previousEnvironment = @{}
foreach ($name in $environmentNames) {
    $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
}

$passwordPointer = [IntPtr]::Zero
$passwordText = $null
try {
    $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    $passwordText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)

    [Environment]::SetEnvironmentVariable("APP_ADMIN_USERNAME", $username, "Process")
    [Environment]::SetEnvironmentVariable("APP_ADMIN_PASSWORD", $passwordText, "Process")
    [Environment]::SetEnvironmentVariable("PORT", [string]$Port, "Process")
    [Environment]::SetEnvironmentVariable("FLASK_DEBUG", "0", "Process")

    Write-Host "Starting CyberVault on http://127.0.0.1:$Port/"
    Write-Host "Keep this terminal open while presenting. Press Ctrl+C to stop the server."
    & $pythonPath $appPath
    if ($LASTEXITCODE -ne 0) {
        throw "CyberVault exited with code $LASTEXITCODE."
    }
}
finally {
    $passwordText = $null
    if ($passwordPointer -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
    }
    $securePassword.Dispose()
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], "Process")
    }
    $previousEnvironment = $null
}
