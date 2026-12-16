# SYNTEX — Secure Code & Vulnerability Analyzer — SRS
## Functional requirements
FR-01: Provide the core workflows: Python source upload; AST and Bandit findings aggregation; passive HTTP header/cookie inspection; local SQL error and unsafe HTML reflection indicators; CWE, severity, confidence, evidence, mitigation, manual review; scan history; PDF/JSON exports; evaluation dashboard.
FR-02: Validate inputs server-side and handle failures without exposing secrets or stack traces.
FR-03: Persist required records/results and provide usable feedback and appropriate reports.
FR-04: Provide repeatable local demonstration and test fixtures.
## Security requirements
SR-01: Preserve existing scan modes SAST, DAST, ACTIVE_DAST. Limit uploads to 256 KiB and Python source; never execute uploaded code. Run Bandit without shell, with timeout. Active tests restricted to exact local lab endpoints on 127.0.0.1:5001; no redirects/proxies; inert probes only. Protect CSRF and escape output.
SR-02: Four-case results are not general accuracy. HTML reflection does not prove executable XSS. SQL error is an indicator. Passive checks are contextual. AST merge is heuristic. No arbitrary remote active scanning; local-only deployment.
## Nonfunctional requirements
NFR-01: Responsive, consistent UI; clear errors and empty states.
NFR-02: Bounded resource usage, explicit timeouts for external tools, reliable cleanup.
NFR-03: Modular code, reproducible dependency installation and documented configuration.
NFR-04: No invented accuracy, security guarantees or compliance claims.
## Acceptance
Each requirement must map to an actual test or documented manual verification; record pass/fail/not run and evidence.
