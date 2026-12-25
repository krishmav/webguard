@echo off
cd /d "%~dp0"
call scripts\setup.bat || goto :fail
echo Open http://127.0.0.1:5000   (Ctrl+C to stop)
.venv\Scripts\python.exe run.py
goto :eof
:fail
echo Setup failed. Check that Python 3.10+ is installed and you are online.
pause
exit /b 1
