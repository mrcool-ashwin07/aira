@echo off
title AIRA V2 — Team NEXUS (Offline-First Live Launcher)
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo [AIRA V2] Creating local virtual environment...
    python -m venv .venv
)
echo [AIRA V2] Installing / verifying dependencies...
".venv\Scripts\pip.exe" install -q -r requirements.txt
echo [AIRA V2] Launching Live Telemetry Server (:8001) + Dashboard (:8501)...
".venv\Scripts\python.exe" start_aira.py
pause
