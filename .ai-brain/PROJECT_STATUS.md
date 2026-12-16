# SYNTEX project status

Verified on Windows with Python 3.12.8 on 2026-11-30. Setup and instructor demo are available in [README.txt](../README.txt).

## Changes and checkpoints

1. Read the root README and all .ai-brain handover files. The README described an earlier AST-only prototype. The baseline already had Bandit, both DAST modes, review and exports. Baseline home, evaluation and PDF/JSON routes returned 200. The sample produced three findings. A temporary database exposed a connection leak on Windows.
2. Fixed connection cleanup and serialized review updates. Added a legacy migration backup, bounded Python uploads and dashboard host validation. The passive scanner now connects only to the local lab homepage and reads response headers. The existing active lab path accepts one expected query field and caps returned data at 64 KiB.
3. Added strict scoring, an eight-fixture SAST benchmark, a dashboard comparison and atomic evaluation output. Saved legacy active results retain their original scoring. PDF and JSON include scan scope and finding metadata.
4. Ran regression and clean installation checks, then completed the instructor runbook, architecture diagrams, config example and release exclusions. The workspace has no .git metadata or Git executable, so a Git diff and publication were unavailable.
5. Ran a parallel backend, frontend and testing pass. The backend now recovers valid saved suites and handles damaged scan records and unavailable SQLite storage. Active-only exports keep the archived JSON shape. The frontend adds keyboard focus, form labels, clear page state and mobile table scrolling using the established styles. The regression suite covers these paths.
6. Redesigned the dashboard, evaluation, scan reports, browser error pages and lab landing page. Scan controls now sit near the top of the dashboard. Forms expose progress and validation feedback. Report and evaluation details can be opened on demand, and review saves return focus to the updated finding. Playwright was installed for browser inspection.
7. Moved application code and web assets into syntex/, the sample into fixtures/, the example configuration into config/, and the existing database and evaluation into instance/. Root launch commands remain valid. Both local services were restarted after cutover.

## Test results

- The initial unittest run passed all 16 tests in 12.401 seconds. The final integrated run passed all 22 tests in 14.558 seconds. Compileall exited 0. Exact commands and acceptance mapping are in [TEST_PLAN.md](TEST_PLAN.md).
- A temporary venv installed requirements.txt successfully. Pip check reported zero broken requirements. The sample produced three merged findings under that interpreter.
- The SAST CLI ran in an isolated project copy, exited 0, and saved three static reports while retaining the archived four-case active result. The dashboard and evaluation JSON download also passed integration tests.
- A loopback HTTP smoke check on a fresh application port used an isolated SQLite file. Dashboard, passive scan, report, history insert and PDF/JSON export passed. The lab homepage returned eight contextual findings.
- Two initial HTTP smoke requests reached an existing server on port 5000 and added two test rows to the live database. A SQLite backup was verified, only those two test rows were removed, and the original eight rows matched before and after cleanup. SQLite integrity passed. The backup remains in the local temp directory.
- A copy of the SQLite database confirmed that all eight archived scans still render and export as JSON and PDF. The original rows and evaluation file matched their starting digests. The saved active-only benchmark download retains its original four-case JSON structure.
- Pip-audit flagged pip 24.3.1 in the bundled environment. It reported no known vulnerabilities in a clean Python 3.12 environment with pip 26.3 and the pinned app dependencies. The bundled environment was also upgraded to pip 26.3 and passed pip check.
- Headless Chrome 158 passed all nine layout checks across the dashboard, evaluation and report pages at 320, 390 and 1280 px. The final run confirmed that content fits the viewport, wide tables scroll within their containers, and the skip link moves keyboard focus to the main content.
- After the redesign and package move, all 24 regression tests passed. Packaged Chrome verified the dashboard, evaluation and report at 1440, 390 and 320 px without page overflow. The dashboard's three inputs and scan buttons fit at 1280 × 720.
- A browser run with temporary data exercised keyboard skip, invalid file feedback and focus, real Bandit scanning, finding review and focus restoration, PDF and JSON exports, passive submission with mocked headers and a real SAST benchmark export with all three engines. Branded browser 400/404 pages and the lab stylesheet also passed.
- SQLite and the evaluation JSON were backed up before cutover. Both moved byte-for-byte, the eight scan records matched their pre-move row digest, and the relocated database passed its integrity check. The backup is under instance/backups/.

## SAST benchmark evidence

Each row covers the same eight labeled fixtures, with four expected positives and four expected negatives. All engines had zero execution errors.

| Engine | TP | TN | FP | FN | Strict fixture passes | Extra findings | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SYNTEX AST | 3 | 3 | 1 | 1 | 6/8 | 1 | 75.00% |
| Bandit | 3 | 4 | 0 | 1 | 7/8 | 1 | 85.71% |
| Merged SAST | 4 | 3 | 1 | 0 | 7/8 | 1 | 88.89% |

The AST engine missed the predictable reset code and flagged the non-security MD5 fixture. Bandit flagged dynamic evaluation under a different CWE from the label. The merged result matched all four positive fixtures and retained the MD5 false positive. These counts describe the controlled fixtures.

## Remaining limitations

- Active URL, parameter, redirect and size controls passed unit checks. The report integration and four-case evaluator used synthetic outcomes. Live active testing remains unverified. The saved four-case report predates these changes and retains the prior scoring.
- A full accessibility audit and load testing remain outstanding. Passive observations are contextual. SQL error and HTML reflection are indicators. The app is intended for a single-user academic lab.

## Changed files

- Launchers in app.py, demo.py and evaluation.py. Scan routes, analysis, reports, evaluation and data paths live in syntex/.
- Navigation, responsive layouts, scan actions, lab and error pages live in syntex/templates/ and syntex/static/.
- Dependencies and regression coverage in requirements.txt and tests/test_syntex.py.
- Setup and handoff in README.txt, config/config.example.ps1, fixtures/sample.py, .gitignore and .ai-brain/.
