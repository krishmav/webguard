@echo off
cd /d "%~dp0\.."
call scripts\setup.bat || exit /b 1
.venv\Scripts\python.exe run_lab.py --i-understand
