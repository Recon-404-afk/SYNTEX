# SYNTEX security policy

SYNTEX and its demo lab are single-user, loopback-only development services. Keep the app on 127.0.0.1:5000 and the lab on 127.0.0.1:5001. Run with ordinary user privileges and use fictional data. Keep signing keys, database files, backups and reports private.

| Boundary | Implementation |
| --- | --- |
| Browser | Only localhost and 127.0.0.1 Host names are trusted by the main app. POST forms require a session CSRF token. Session cookies are HttpOnly and SameSite=Strict. Responses include a content security policy, frame protection, no-sniff, no-referrer and no-store headers. |
| Uploaded source | Accepts Python .py files of up to 256 KiB. The multipart request ceiling adds room for form metadata. Source is parsed without execution. Bandit receives a temporary file, runs without a shell with a 30-second timeout, and returns redacted finding metadata. |
| Passive scan | Accepts the local lab homepage only. The HTTP connection goes directly to a hardcoded loopback address, bypassing proxy and DNS configuration. It inspects headers without reading the body or following redirects. |
| Existing active scan | Accepts only the built-in loopback demo routes, with a single expected query field. Requests use a five-second timeout, no proxy settings or redirects, and a 64 KiB response body cap. |
| Storage and output | Jinja and PDF output escape finding data. Scan and review writes are transactional, and legacy database schema changes are backed up first. Avoid secrets in input and keep stored scan history private. |

## Interpretation

AST and Bandit results are heuristic and sometimes disagree about CWE or severity. Merged findings are candidates for review. Passive findings depend on the application context. SQL error and raw HTML reflection observations are indicators. Manual review determines their significance. Small, controlled benchmarks measure fixture outcomes and do not establish general scanner accuracy.
