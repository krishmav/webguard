@echo off
cd /d "%~dp0\.."
call scripts\setup.bat || exit /b 1
.venv\Scripts\python.exe scripts\setup_mail.py
