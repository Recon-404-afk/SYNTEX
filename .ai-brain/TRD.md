# SYNTEX — Secure Code & Vulnerability Analyzer — TRD
## Technology
Windows, Python 3.12, Flask, requests, Bandit, SQLite, ReportLab, Jinja/CSS
## Implementation design
The root launchers app.py, demo.py and evaluation.py delegate to the syntex package. Its web module orchestrates scans and history, scanner modules implement analysis, lab.py serves the local lab, and the evaluation and PDF modules produce their reports. The UI uses syntex/templates and syntex/static. Local persistence lives under instance/.
## Engineering constraints
Preserve existing scan modes SAST, DAST, ACTIVE_DAST. Limit uploads to 256 KiB and Python source; never execute uploaded code. Run Bandit without shell, with timeout. Active tests restricted to exact local lab endpoints on 127.0.0.1:5001; no redirects/proxies; inert probes only. Protect CSRF and escape output.
Use environment variables for secrets/configuration, explicit dependency versions, safe error handling, and testable module boundaries. Inspect existing data contracts before changes. Avoid unnecessary framework rewrites.
## Verification
Benchmark AST, Bandit and merged engine separately using labeled safe/vulnerable fixtures; match expected CWE and location; report unexpected findings and missed findings; test four existing local DAST cases; test rejection of non-lab active URLs, timeouts, malformed uploads, CSRF, history, PDF/JSON, manual review and navigation.
## Delivery
Provide source, dependency manifest, example configuration without secrets, setup/run commands, test commands and documented limitations. Preserve existing project files.
