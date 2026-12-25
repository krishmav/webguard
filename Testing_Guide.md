# Testing guide

## Automated
`scripts\test.bat` or `bash scripts/test.sh`. CSRF protection stays enabled during tests.

At delivery: 67 passed, 0 failed (Linux, Python 3.12).

- `test_auth.py`: routes, registration, roles, lockout, database setup, production settings
- `test_security.py`: one or more checks per finding
- `test_otp.py`: email code storage, expiry, attempt and resend limits
- `test_lab.py`: flaws are present and the lab is contained

## Manual
1. Start both applications.
2. Run each payload on the lab home page.
3. Repeat it on the matching secured page: SQL text returns no hidden rows, and script appears as plain text.
4. Sign in as alice and open `/secure/idor/1`: expect 404.

## Optional OWASP ZAP
Install ZAP (and Java if required), start the secured app, then run `scripts\zap_scan.bat` or `bash scripts/zap_scan.sh` (on macOS set `ZAP` to the `zap.sh` inside the ZAP application bundle). The report is saved as `zap_report.html`.

The quick scan is unauthenticated, so it covers mainly the sign-in and registration pages. For wider coverage, configure an authenticated context in the ZAP desktop app. Scan only local targets. The recorded results in `docs/ZAP_Scan_Results.md` were produced on Linux with ZAP's command line; the Windows and shell wrapper scripts themselves have not been run.
