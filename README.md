# SYNTEX
### Local Security Testing & Vulnerability Analysis Workbench

SYNTEX is a Python-based security testing workbench designed to help developers and cybersecurity students identify common security weaknesses in Python applications and web environments.

It combines Static Application Security Testing (SAST), Passive Dynamic Application Security Testing, and controlled Active DAST testing in a single local dashboard.

## Features

- **Static Analysis (SAST):** Python AST-based checks and Bandit integration.
- **Passive DAST:** Checks HTTP security headers and cookie security attributes.
- **Active DAST:** Controlled testing against predefined vulnerable and secure lab endpoints.
- **Local Vulnerability Lab:** Intentionally vulnerable and secure SQL and XSS examples.
- **Scan History:** Stores scan records and findings using SQLite.
- **Finding Review:** Supports manual review of identified findings.
- **Reports:** Export findings in PDF and JSON formats.

## Technology Stack

- Python
- Flask
- SQLite
- Bandit
- HTML, CSS, JavaScript
- ReportLab

## Project Architecture

```text
SYNTEX/
├── app.py
├── demo.py
├── evaluation.py
├── requirements.txt
├── syntex/
│   ├── web.py
│   ├── static_analysis.py
│   ├── passive_dast.py
│   ├── active_dast.py
│   ├── lab.py
│   ├── pdf_report.py
│   ├── templates/
│   └── static/
├── tests/
├── fixtures/
└── .ai-brain/
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Recon-404-afk/SYNTEX.git
cd SYNTEX
```

Create a virtual environment:

```bash
py -3.12 -m venv venv
```

Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running SYNTEX

Start the main dashboard:

```bash
python app.py
```

Start the local testing lab in a second terminal:

```bash
python demo.py
```

Open the dashboard:

`http://127.0.0.1:5050`

Local lab:

`http://127.0.0.1:5001`

## Security Notice

SYNTEX is intended for educational and controlled local security testing.

- Keep the testing lab bound to localhost.
- Only test systems you own or have explicit authorization to assess.
- Active DAST testing is restricted to predefined local lab endpoints.

## Current Limitations

- Detection results depend on implemented rules and test cases.
- Static analysis may produce false positives or miss vulnerabilities.
- The benchmark uses a small controlled fixture set and should not be treated as a measure of real-world detection accuracy.
- Live Active DAST functionality should be validated against the local lab before being presented as fully verified.

## Author

**Zain Ul Abdeen**  
BS Cyber Security  
Shifa Tameer-e-Millat University

## Disclaimer

This project was developed for academic and cybersecurity learning purposes.