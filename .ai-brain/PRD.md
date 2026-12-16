# SYNTEX — Secure Code & Vulnerability Analyzer — PRD
## Purpose
Deliver a demonstrable SSDD course project with clear security controls, usable UI, reproducible tests and evidence-based reporting.
## Scope
Python source upload; AST and Bandit findings aggregation; passive HTTP header/cookie inspection; local SQL error and unsafe HTML reflection indicators; CWE, severity, confidence, evidence, mitigation, manual review; scan history; PDF/JSON exports; evaluation dashboard.
## Users
Student developer, instructor/demo evaluator, and authorized local application users as appropriate.
## Success criteria
Core workflows operate end-to-end; documented security controls are verified; known limitations are visible; setup and demo are reproducible on a clean environment.
## Non-goals
Four-case results are not general accuracy. HTML reflection does not prove executable XSS. SQL error is an indicator. Passive checks are contextual. AST merge is heuristic. No arbitrary remote active scanning; local-only deployment.
## Priorities
P0: working core and security boundaries. P1: testing, reporting and usability. P2: optional enhancements only after P0/P1 pass.
