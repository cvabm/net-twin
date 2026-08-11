# Build net-twin Windows GUI with PyInstaller
# Usage: .\scripts\build.ps1

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

Write-Host "==> Building net-twin (onefile, windowed)"

python -m PyInstaller `
  --noconfirm `
  --clean `
  --onefile `
  --windowed `
  --name net-twin `
  --paths . `
  --collect-all customtkinter `
  --collect-all darkdetect `
  --hidden-import scanner `
  --hidden-import scanner.engine `
  --hidden-import scanner.plain_language `
  --hidden-import scanner.local `
  --hidden-import scanner.lan `
  --hidden-import scanner.common `
  --hidden-import scanner.docker_scan `
  --hidden-import scanner.http_probe `
  --hidden-import scanner.shares_printers `
  --hidden-import scanner.topology `
  --hidden-import scanner.win_encoding `
  --hidden-import psutil `
  gui_app.py

if (-not (Test-Path "dist\net-twin.exe")) {
  throw "Build failed: dist\net-twin.exe not found"
}

$size = (Get-Item "dist\net-twin.exe").Length / 1MB
Write-Host ("==> OK: dist\net-twin.exe ({0:N1} MB)" -f $size)
