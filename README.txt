SYNTEX — Secure Code & Vulnerability Analyzer
BS Cyber Security SSDD academic project

SETUP (WINDOWS POWERSHELL)

Run these commands from the project directory with Python 3.12 available.

    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade "pip>=26.2"
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m pip check
    .\.venv\Scripts\python.exe app.py

Open http://127.0.0.1:5000. The first request creates instance/syntex.db
when it is missing. The app can also read the original root database if
there is no instance database. Before an older schema receives the
created_at column, the app writes a sibling syntex.db.<identifier>.bak
SQLite backup.
If an earlier SYNTEX server is running, stop it before starting the
updated application.

For the passive lab, start demo.py from a second PowerShell window in
the same project directory.

    .\.venv\Scripts\python.exe demo.py

Keep both services bound to 127.0.0.1. SYNTEX is a single-user lab with
no login and is unsuitable for shared machines or public deployment.

CONFIGURATION

The defaults run locally with no configuration. See
config/config.example.ps1 for optional PowerShell configuration.
SYNTEX_DB_PATH selects a SQLite file. Relative paths are resolved from
the project root. Prepare its writable parent directory if you choose a
location outside instance/. SYNTEX_SECRET_KEY may provide a private,
random Flask signing key. Otherwise the app generates a new key each
time it starts, and browser sessions are reset on restart.

INSTRUCTOR DEMO

1. Open the scan workspace and upload fixtures/sample.py through Static Analysis.
   Use it as a source fixture. The analyzer parses the file without
   executing it. Review the source line, engine, severity, CWE, evidence
   and mitigation. The sample is expected to yield three merged findings.
2. Change one finding's review status, save it, and revisit the report
   through Scan History. Export both JSON and PDF.
3. With demo.py running, choose Run Passive Scan. Inspect the contextual
   header and cookie findings from http://127.0.0.1:5001/.
4. Open Performance Evaluation and run the SAST benchmark. Compare
   SYNTEX AST, Bandit and Merged SAST over the same labeled fixtures.
   Inspect missed and unexpected findings and download the evaluation JSON.
5. Explain that Active Analysis belongs to the built-in loopback lab and
   reports possible SQL error and HTML reflection indicators.

Run the SAST evaluation directly from PowerShell with this command.

    .\.venv\Scripts\python.exe evaluation.py --sast

The CLI also saves the latest SAST results to instance/evaluation_results.json.
See .ai-brain/TEST_PLAN.md for the regression commands and
.ai-brain/PROJECT_STATUS.md for results from this delivery.

PROJECT STRUCTURE

    app.py, demo.py, evaluation.py  Local entry points
    syntex/                         Flask routes, scanners, reports and evaluation
      templates/                    Jinja views for the workspace and lab
      static/                       Stylesheets, scripts and branding assets
    config/                         Example environment configuration
    fixtures/                       Example input for the instructor demo
    instance/                       Local SQLite database and evaluation results
    tests/                          Isolated regression tests
    .ai-brain/                      Requirements, architecture and test evidence

SCOPE AND DATA

SAST accepts .py files up to 256 KiB, combines AST and Bandit findings
heuristically, and can miss or misclassify real weaknesses. Uploaded code
is never executed. SQLite keeps the filename and finding metadata. Bandit
works on a temporary copy that is cleaned up after analysis. Use fictional
fixtures and keep generated reports and databases private.

Passive scanning accepts only the built-in lab homepage. Its observations
are based on response headers and cookie attributes and need context.
Active scans are constrained to the existing built-in loopback routes.
SQL errors and raw HTML reflection are indicators that require manual
review. The small controlled benchmarks describe their own fixtures only.

SOURCE HANDOFF

The source release consists of Python code, pinned direct dependencies,
templates, static assets, tests and setup documentation. Keep database
files, backups, environments, generated benchmarks and private exports
out of version control. See .gitignore for the local exclusions.
