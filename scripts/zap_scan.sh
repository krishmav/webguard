#!/usr/bin/env bash
# Optional. Install OWASP ZAP, start WebGuard, then run this.
cd "$(dirname "$0")/.."
ZAP="${ZAP:-zap.sh}"
command -v "$ZAP" >/dev/null || { echo "ZAP not found. Set ZAP=/path/to/zap.sh"; exit 1; }
"$ZAP" -cmd -quickurl http://127.0.0.1:5000 -quickout "$PWD/zap_report.html" -quickprogress
