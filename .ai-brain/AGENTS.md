# SYNTEX repository instructions
- Inspect the repository, git status, dependencies, routes, schema and tests before edits. Read all handover documents. Existing code is authoritative where handover is stale; record discrepancies.
- Preserve user changes, existing data and working features. Never reset, force push, delete databases or overwrite secrets. Back up before migrations; ask before destructive actions or external publication.
- Work in small phases, implement and test each phase, maintain a progress log. Do not stop at a plan when implementation is feasible.
- Use existing conventions and minimal dependencies; pin compatible versions. No hardcoded secrets, shell interpolation or unsafe execution of untrusted inputs.
- Security boundary: Four-case results are not general accuracy. HTML reflection does not prove executable XSS. SQL error is an indicator. Passive checks are contextual. AST merge is heuristic. No arbitrary remote active scanning; local-only deployment.
- Run only authorized local tests; do not contact real targets. Do not claim tests passed without actual output. Report blockers and untested features explicitly.
- Update README, requirements, test instructions and PROJECT_STATUS.md. Do not commit generated databases, uploads, secrets, virtual environments or sensitive logs.
- Deliver a runnable local academic project, not a production certification. Ask only when a decision is essential or destructive.
