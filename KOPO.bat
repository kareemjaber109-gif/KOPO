@echo off
rem Double-click to start KOPO on Windows. Everything else is handled by run_kopo.py.
setlocal
cd /d "%~dp0"
title KOPO

set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"

if not defined PY (
  echo.
  echo  Python is not installed.
  echo  1. Download it from https://www.python.org/downloads/
  echo  2. During setup tick "Add python.exe to PATH"
  echo  3. Double-click KOPO.bat again
  echo.
  start "" https://www.python.org/downloads/
  pause
  exit /b 1
)

%PY% run_kopo.py %*
if errorlevel 1 pause
