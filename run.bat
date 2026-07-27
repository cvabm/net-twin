@echo off
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 (
  echo [!] Python not found. Install Python 3.9+ and add it to PATH.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [*] Creating venv .venv ...
  python -m venv .venv
  if errorlevel 1 (
    echo [!] Failed to create venv.
    pause
    exit /b 1
  )
)

echo [*] Checking dependencies ...
".venv\Scripts\python.exe" -c "import psutil, customtkinter" 1>nul 2>nul
if errorlevel 1 (
  echo [*] Installing dependencies ...
  ".venv\Scripts\python.exe" -m pip install -U pip
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 (
    echo [!] pip install failed.
    pause
    exit /b 1
  )
)

echo.
echo  net-twin GUI starting ...
echo.
".venv\Scripts\python.exe" gui_app.py
if errorlevel 1 (
  echo [!] gui_app.py exited with error.
  pause
  exit /b 1
)
