# OWASP ZAP scan results

Tool: ZAP 2.17.1 quick scan (spider plus active scan), run 2026-12-23 against the secured app on a local Linux development server with a throwaway database.
Not scanned: the vulnerable lab, a production deployment, HTTPS. The signed-in pass used a normal user (alice) with logout excluded.
A quick scan is not a penetration test and does not show the app is free of flaws.

## Signed out

| Risk (confidence) | Alert | Instances |
|---|---|---|
| Informational (High) | Authentication Request Identified | 1 |
| Informational (Medium) | Session Management Response Identified | 4 |
| Informational (Medium) | User Agent Fuzzer | 5 |

## Signed in

| Risk (confidence) | Alert | Instances |
|---|---|---|
| Informational (Medium) | Session Management Response Identified | 5 |
| Informational (Medium) | User Agent Fuzzer | 5 |

An earlier pass on the same day reported one Low alert (the Server header exposed version numbers). `run.py` now hides them; the tables above are the rescan.
