@echo off
cd /d "%~dp0\.."

rem Reuse .venv only if its Python really runs; otherwise rebuild it.
if exist .venv (
  .venv\Scripts\python.exe -c "import sys" >nul 2>nul || rmdir /s /q .venv
)
if exist .venv\Scripts\python.exe goto :install

rem Pick the first Python 3.10+ that actually starts.
set "CHECK=import sys, venv; sys.exit(sys.version_info < (3, 10))"
set "PY="
py -3 -c "%CHECK%" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "%CHECK%" >nul 2>nul && set "PY=python"
if not defined PY (
  echo No working Python 3.10+ was found. Run "py -0p" to see what is registered,
  echo then repair or reinstall Python from https://www.python.org/downloads/
  exit /b 1
)
%PY% -m venv .venv || exit /b 1

:install
.venv\Scripts\python.exe -m pip install --quiet --disable-pip-version-check -r requirements.txt
exit /b %errorlevel%
