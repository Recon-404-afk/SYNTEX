# SYNTEX architecture

The browser sends forms and reads scan reports through the local Flask app. The demo server is a separate Flask process bound to loopback. The diagrams show implemented components.

```mermaid
flowchart LR
    Browser["Browser and Jinja views"]
    App["syntex/web.py · Flask scan and report routes"]
    AST["SYNTEX AST · Python parser and heuristics"]
    Bandit["Bandit · timed subprocess"]
    Active["syntex/active_dast.py · existing local checks"]
    Lab["syntex/lab.py · loopback lab on port 5001"]
    Eval["syntex/evaluation.py and syntex/evaluation_routes.py"]
    EvalJSON[("instance/evaluation_results.json · latest evaluation")]
    DB[("instance/syntex.db · scan history and reviews")]
    PDF["syntex/pdf_report.py · ReportLab"]

    Browser --> App
    App --> AST
    App --> Bandit
    App -->|"Passive headers"| Lab
    App --> Active
    Active --> Lab
    App --> DB
    App --> PDF
    App --> Eval
    Eval --> AST
    Eval --> Bandit
    Eval --> Active
    Eval --> EvalJSON
```

## Scan and review data flow

```mermaid
flowchart TD
    Request["Browser submits scan form"] --> CSRF{"Session token valid?"}
    CSRF -->|No| BadRequest["HTTP 400"]
    CSRF -->|Yes| Validate{"Input within scanner scope?"}
    Validate -->|No| InputError["Input message or HTTP 413"]
    Validate -->|Yes| Scan["Parse Python source or inspect allowed loopback response"]
    Scan -->|Failure| ScanError["Show scan error"]
    Scan -->|Success| Persist["Commit scan data to SQLite"]
    Persist --> Report["Render report and link from history"]
    Report -->|JSON or PDF| Export["Download file with finding metadata"]
    Report -->|Submit review| Review["Validate session token, finding index and review status"]
    Review -->|Valid| Commit["Commit review in a write transaction"]
    Commit --> Report
```

## Data model

```mermaid
erDiagram
    SCANS ||--o{ FINDING_JSON_ENTRY : contains
    SCANS {
        integer id PK
        text kind
        text target
        text findings "JSON array"
        text created_at "UTC timestamp or null for legacy rows"
    }
    FINDING_JSON_ENTRY {
        string title
        string risk
        string cwe "when available"
        string confidence "when available"
        string engine "when available"
        string evidence "when available"
        string fix
        string status "manual review state"
    }
```

Finding entries are embedded in the scans table's JSON column. They have no separate table or primary key. Finding position identifies the form's review target. Evaluation results live separately in a JSON file.

The entry points at the project root keep existing launch commands working. Templates and static files live inside the syntex package. Data defaults to instance/ with fallback for a legacy root file when the corresponding instance file is absent.

## Trust boundaries and failure handling

- The browser submits untrusted form data. Flask validates CSRF tokens on POST requests and accepts only local hostnames. Jinja escapes displayed data and PDF generation escapes rich-text input.
- Uploaded source is capped at 256 KiB. The scanner only parses source text. Bandit receives a temporary file in a separate process with a timeout and no shell, and the app removes the file when analysis finishes. Reviews and exports work from saved finding metadata.
- Passive checks use a direct loopback HTTP connection to the lab homepage and inspect response headers. The active transport is scoped to the existing lab routes on the same port, with one expected query field, response limits and no proxies or redirects.
- SQLite backs up legacy tables before adding the timestamp column. Scan and review writes use transactions. A failed scan surfaces an error and does not become a clean result. Evaluator errors are excluded from classification metrics.
- The evaluation dashboard validates saved suites independently and retains usable results when another suite is malformed. Active-only downloads retain the original flat JSON format.
- Both services run as the local user. There is no authentication for shared access. The README and example PowerShell configuration describe the optional database path and session key.

The local source release includes the implemented components shown above. Public or shared deployment is outside the project scope.
