@echo off
rem Optional. Install OWASP ZAP (needs Java), start WebGuard, then run this.
cd /d "%~dp0\.."
set "ZAP=%ProgramFiles%\ZAP\Zed Attack Proxy\zap.bat"
if not exist "%ZAP%" ( echo ZAP not found. Edit the ZAP path in this script. & exit /b 1 )
set "OUT=%cd%\zap_report.html"
pushd "%ProgramFiles%\ZAP\Zed Attack Proxy"
call zap.bat -cmd -quickurl http://127.0.0.1:5000 -quickout "%OUT%" -quickprogress
popd
