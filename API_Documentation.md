# HTTP interface

Authentication uses the session cookie. Every POST needs a `csrf_token` form field. Unauthenticated requests redirect (302) to `/login`.

| Method | Path | Access | Input / result |
|---|---|---|---|
| GET | `/healthz` | public | `{"status":"ok"}` |
| GET, POST | `/login` | public | `username`, `password`; 401 bad login, 429 locked |
| GET, POST | `/register` | public if enabled | `username`, `email`, `password`; 400 invalid |
| GET, POST | `/verify` | holder of a pending registration | `code`; 400 wrong code |
| POST | `/verify/resend` | same | new code; 429 too soon |
| POST | `/logout` | any | revokes the session |
| GET | `/dashboard`, `/testing`, `/remediation` | user | HTML |
| GET | `/findings/<slug>` | user | HTML; 404 unknown |
| GET | `/api/findings` | user | JSON, below |
| GET | `/admin/users` | admin | 403 otherwise |
| GET | `/secure/sqli?q=` | user | product search |
| GET | `/secure/reflected-xss?name=` | user | greeting |
| GET, POST | `/secure/stored-xss` | user | `body` |
| GET, POST | `/secure/csrf` | user | `email` |
| GET, POST | `/secure/idor` | user | `title`, `body` |
| GET | `/secure/idor/<id>` | owner | 404 otherwise |
| GET | `/secure/misconfig?fail=1` | user | generic 500 |
| GET | `/secure/session` | user | cookie settings |

`GET /api/findings` returns `{"findings":[{"id","slug","title","severity","owasp","cwe","fixed","testing","remediation_status"}]}`.
