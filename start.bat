@echo off
setlocal
cd /d "%~dp0"
if not exist .venv py -m venv .venv
if errorlevel 1 exit /b 1
.venv\Scripts\python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
.venv\Scripts\python app.py
