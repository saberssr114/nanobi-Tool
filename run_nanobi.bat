@echo off
title nanobi-scan
cd /d "%~dp0"
if exist "%~dp0dist\nanobi-scan.exe" (
  start "" "%~dp0dist\nanobi-scan.exe"
  exit /b 0
)
python nanobi.py
if errorlevel 1 (
  echo.
  echo nanobi-scan could not start. Install Python 3 or run build_setup.py.
  pause
)
