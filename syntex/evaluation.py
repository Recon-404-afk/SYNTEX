import argparse
import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

import requests

from .active_dast import ALLOWED_HOST, ALLOWED_PORT, active_scan
from .paths import instance_file, prepare_instance_dir
from .static_analysis import ast_scan, bandit_scan, sast


TEST_CASES = [
    {
        "name": name,
        "target": f"http://{ALLOWED_HOST}:{ALLOWED_PORT}{endpoint}",
        "cwe": cwe,
        "expected": expected,
    }
    for name, endpoint, cwe, expected in (
        ("SQL error indicator", "/vulnerable/sql?id=1", "CWE-89", True),
        ("Parameterized SQL", "/secure/sql?id=1", "CWE-89", False),
        ("HTML reflection indicator", "/vulnerable/xss?q=hello", "CWE-79", True),
        ("Escaped HTML", "/secure/xss?q=hello", "CWE-79", False),
    )
]

# Fictional source fixtures are parsed, never run. Labels are independent of the engines.
SAST_CASES = [
    ("Literal password", "password = 'fixture-only'\n", "CWE-259", 1, True),
    ("Environment password", "import os\npassword = os.environ['APP_PASSWORD']\n", "CWE-259", 2, False),
    ("Dynamic evaluation", "def calculate(text):\n    return eval(text)\n", "CWE-95", 2, True),
    ("Literal parsing", "import ast\ndef calculate(text):\n    return ast.literal_eval(text)\n", "CWE-95", 3, False),
    ("Predictable reset code", "import random\ndef reset_code():\n    return random.randint(100000, 999999)\n", "CWE-330", 3, True),
    ("Cryptographic reset code", "import secrets\ndef reset_code():\n    return secrets.randbelow(900000) + 100000\n", "CWE-330", 3, False),
    ("MD5 for integrity", "import hashlib\ndef verify(data):\n    return hashlib.md5(data).hexdigest()\n", "CWE-327", 3, True),
    ("MD5 for a non-security cache key", "import hashlib\ndef cache_key(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n", "CWE-327", 3, False),
]

RESULTS_FILE = instance_file("evaluation_results.json")
_results_lock = Lock()
CLASSIFICATIONS = {
    (True, True): "true_positive",
    (True, False): "false_negative",
    (False, True): "false_positive",
    (False, False): "true_negative",
}


def calculate_metrics(tp, tn, fp, fn):
    denominators = {
        "accuracy": (tp + tn, tp + tn + fp + fn),
        "precision": (tp, tp + fp),
        "recall": (tp, tp + fn),
        "specificity": (tn, tn + fp),
        "f1_score": (2 * tp, 2 * tp + fp + fn),
    }
    return {
        metric: round(100 * numerator / denominator, 2) if denominator else None
        for metric, (numerator, denominator) in denominators.items()
    }


def score_case(case, findings):
    match = None
    if case["expected"]:
        match = next((
            i for i, finding in enumerate(findings)
            if case["cwe"] in (finding.get("cwe"), finding.get("bandit_cwe"))
            and ("line" not in case or finding.get("line") == case["line"])
        ), None)

    unexpected = [finding for i, finding in enumerate(findings) if i != match]
    detected = match is not None if case["expected"] else bool(findings)
    classification = CLASSIFICATIONS[case["expected"], detected]
    return {
        "detected": detected,
        "classification": classification.replace("_", " ").title(),
        "status": "PASS" if case["expected"] == detected and not unexpected else "FAIL",
        "findings": len(findings),
        "unexpected_findings": unexpected,
        "missed_finding": case["expected"] and match is None,
    }


def evaluate_cases(engine, cases, analyze, limitations):
    matrix = dict.fromkeys(CLASSIFICATIONS.values(), 0)
    results = []
    start = time.perf_counter()
    for case in cases:
        case_start = time.perf_counter()
        result = {key: value for key, value in case.items() if key != "source"}
        result["test"] = result.pop("name")
        try:
            result.update(score_case(case, analyze(case)))
            matrix[CLASSIFICATIONS[case["expected"], result["detected"]]] += 1
        except (ValueError, OSError, requests.RequestException):
            result.update(status="ERROR", error="Analysis could not complete. Check local dependencies.")
        result["duration"] = round(time.perf_counter() - case_start, 4)
        results.append(result)

    return {
        "project": "SYNTEX",
        "engine": engine,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_tests": len(results),
        "completed_tests": sum(matrix.values()),
        "passed_tests": sum(r["status"] == "PASS" for r in results),
        "failed_tests": sum(r["status"] == "FAIL" for r in results),
        "errors": sum(r["status"] == "ERROR" for r in results),
        "unexpected_findings": sum(len(r.get("unexpected_findings", ())) for r in results),
        "missed_findings": matrix["false_negative"],
        "confusion_matrix": matrix,
        "metrics": calculate_metrics(*(matrix[key] for key in (
            "true_positive", "true_negative", "false_positive", "false_negative"
        ))),
        "duration": round(time.perf_counter() - start, 4),
        "results": results,
        "limitations": limitations,
    }


def evaluate():
    return evaluate_cases(
        "Active DAST", TEST_CASES, lambda case: active_scan(case["target"]),
        "Four local lab cases measure SQL error and HTML reflection indicators. "
        "This small dataset cannot estimate real-world scanner accuracy.",
    )


def evaluate_sast():
    cases = [
        {"name": name, "source": source, "cwe": cwe, "line": line, "expected": expected}
        for name, source, cwe, line, expected in SAST_CASES
    ]
    return [
        evaluate_cases(
            engine, cases, lambda case: scan(case["source"]),
            "Eight labeled Python fixtures compare reported CWE and exact source line. "
            "Results depend on the fixture labels and do not generalize beyond this dataset.",
        )
        for engine, scan in (("SYNTEX AST", ast_scan), ("Bandit", bandit_scan), ("Merged SAST", sast))
    ]


def _valid_number(value):
    return type(value) in (int, float) and 0 <= value < float("inf")


def _valid_evaluation(report):
    if not isinstance(report, dict):
        return False
    if not all(isinstance(report.get(key), str) for key in ("engine", "timestamp", "limitations")):
        return False
    if not all(type(report.get(key)) is int for key in (
        "total_tests", "completed_tests", "passed_tests", "failed_tests", "errors"
    )):
        return False
    metrics = report.get("metrics")
    if not isinstance(metrics, dict) or not all(
        value is None or _valid_number(value) for value in metrics.values()
    ):
        return False
    matrix = report.get("confusion_matrix")
    if not isinstance(matrix, dict) or not all(
        type(matrix.get(key)) is int for key in CLASSIFICATIONS.values()
    ):
        return False
    if not _valid_number(report.get("duration")) or not isinstance(report.get("results"), list):
        return False

    for result in report["results"]:
        if not isinstance(result, dict) or result.get("status") not in ("PASS", "FAIL", "ERROR"):
            return False
        if result["status"] != "ERROR" and not _valid_number(result.get("duration")):
            return False
        findings = result.get("unexpected_findings", [])
        if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
            return False
    return True


def load_reports(path):
    """Return usable reports and whether any saved suite was malformed."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}, False
    except RecursionError as error:
        raise ValueError("Invalid evaluation report.") from error
    if not isinstance(raw, dict):
        raise ValueError("Invalid evaluation report.")
    if raw.get("engine") == "Active DAST":
        raw = {"active_dast": raw}

    reports = {}
    active = raw.get("active_dast")
    if _valid_evaluation(active):
        reports["active_dast"] = active
    static = raw.get("sast")
    if isinstance(static, list) and static and all(_valid_evaluation(item) for item in static):
        reports["sast"] = static
    return reports, raw.keys() != reports.keys()


def save_report(report, key="active_dast", path=RESULTS_FILE):
    with _results_lock:
        prepare_instance_dir(path)
        try:
            reports, _ = load_reports(path)
        except ValueError:
            reports = {}
        reports[key] = report
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, delete=False
            ) as stream:
                temporary = Path(stream.name)
                json.dump(reports, stream, indent=2)
            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Run a local SYNTEX evaluation.")
    parser.add_argument("--sast", action="store_true", help="Evaluate the static engines.")
    args = parser.parse_args()
    if args.sast:
        reports = evaluate_sast()
        save_report(reports, "sast")
    else:
        reports = [evaluate()]
        save_report(reports[0])
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
