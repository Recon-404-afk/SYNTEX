# SYNTEX test plan and acceptance evidence

Run from the project directory in Windows PowerShell using Python 3.12. The suite uses temporary SQLite databases and evaluation files.

~~~powershell
.\venv\Scripts\python.exe -m pip check
.\venv\Scripts\python.exe -m unittest discover -s tests -v
.\venv\Scripts\python.exe -m compileall -q app.py demo.py evaluation.py syntex tests
~~~

Use .venv in place of venv after following the clean installation in README.txt. A standalone SAST benchmark runs with python evaluation.py --sast and saves the result to instance/evaluation_results.json.

## Requirements traceability

| Requirement | Verification | Observed result |
| --- | --- | --- |
| FR-01 Static analysis | Multipart Latin-1 Python source, actual Bandit, merge, CWE, review, history and PDF/JSON | Pass. One combined finding for the test file. The bundled sample separately produced three findings. |
| FR-01 Passive analysis | Simulated URL rejection, redirect handling, cookie redaction and timeout. HTTP smoke against the local demo homepage | Pass. The live loopback request produced eight contextual findings and a viewable report. |
| FR-01 Active mode | Report/save/export route with a mocked finding, four labeled cases with mocked outcomes, validation and response-unit checks | Pass for mocked workflows and guards. Live active probes were not run. |
| FR-01 Evaluation and exports | Actual static engines over eight fixtures, CSRF-protected dashboard run, comparison and JSON export | Pass. Three reports were generated with misses and extra findings retained. |
| FR-02 Validation and failures | Invalid Python syntax and encoding, non-Python file, bad Host and CSRF, over-limit file, Bandit and passive timeouts, corrupted reports and unavailable SQLite | Pass. Rejected inputs and timeouts produced no clean scan record. Malformed evaluation suites are skipped while healthy siblings remain available. |
| FR-03 Persistence and review | Legacy migration, recoverable backup, simultaneous edits on separate findings and exports | Pass. Existing fields survived migration and both edits persisted. |
| FR-04 Local demo | Fresh venv setup and sample run, loopback passive workflow and isolated SAST CLI run | Pass. Install, dependency check, exports and CLI persistence succeeded. |
| SR-01 Input and output security | Upload boundary, subprocess flags and timeout, CSRF, trusted hosts, isolation and literal markup escaping | Pass. Exactly 256 KiB accepted, 256 KiB + 1 rejected. HTML escaped the text. JSON retained the original value. |
| SR-01 Network scope | Invalid hosts, paths and query fields, synthetic response size, encoding and redirect checks, fixed passive root | Pass for the tested controls. Live active probes were not run. |
| SR-02, NFR-04 Evidence scope | Review of dashboard, export metadata and methodology | Pass. Reports distinguish heuristic findings, controlled metrics, saved legacy results and execution errors. |
| NFR-01 UI consistency | Chrome on dashboard, evaluation and report at 320, 390 and 1440 px. Desktop dashboard controls at 1280 × 720 | Pass for all nine layouts, local table scrolling, long text wrapping and keyboard skip. Invalid upload and review feedback received focus. Full screen-reader and accessibility testing were not run. |
| NFR-02 Resources and cleanup | Timed subprocess, simulated HTTP timeout, bounded readers, connection cleanup, test DB removal | Pass for tested paths. Load and soak testing were not run. |
| NFR-03 Setup and structure | Clean Python 3.12 environment, requirements installation, pip check, pip-audit, compileall and documentation | Pass. After a pip upgrade, pip-audit reported no known vulnerabilities in the clean environment. |
| NFR-03 Packaged launch | Legacy entry points from an unrelated working directory, packaged assets, and pre/post relocation checks for local data | Pass. Both services start on their existing loopback ports. The database and evaluation matched the backup and the dashboard kept access to the eight scans. |

## Benchmark classification

The static benchmark has four positive and four negative fixtures. Each engine receives the same source. A positive fixture's first matching CWE and exact line give a true positive. A missing match is a false negative. A negative fixture is a true negative with zero findings and a false positive with one or more findings. Additional, wrong-CWE, and wrong-line findings are recorded as unexpected. Any unexpected finding fails the fixture, even alongside a true positive.

The active benchmark uses four fixed lab cases and evaluates expected CWE, with the same rules for negative cases and extras. Execution errors are reported separately. Accuracy divides correct classifications by completed fixtures. Precision uses TP + FP, recall uses TP + FN, specificity uses TN + FP, and F1 uses 2 TP + FP + FN. An undefined metric is displayed as N/A.

See the recorded counts in [PROJECT_STATUS.md](PROJECT_STATUS.md).
