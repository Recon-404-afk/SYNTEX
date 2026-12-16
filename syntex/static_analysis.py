"""Parse and merge static findings from SYNTEX AST rules and Bandit."""

import ast
import json
import subprocess
import sys
import tempfile
from collections import defaultdict, deque
from pathlib import Path


# ==========================================
# CUSTOM AST SECURITY ENGINE
# ==========================================

def ast_scan(code):

    tree = ast.parse(code)
    out = []

    def add(n, title, risk, fix, category, cwe):

        out.append({
            "line": n.lineno,
            "evidence": (
                f"AST node: {type(n).__name__}; "
                f"source line {n.lineno}"
            ),
            "title": title,
            "risk": risk,
            "fix": fix,
            "category": category,
            "cwe": cwe,
            "confidence": "Not rated",
            "engine": "SYNTEX AST",
            "status": "Unreviewed"
        })

    for n in ast.walk(tree):

        if isinstance(n, ast.Call):

            f = ""
            if isinstance(n.func, ast.Name):
                f = n.func.id
            elif isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name):
                f = f"{n.func.value.id}.{n.func.attr}"

            # Unsafe function detection

            unsafe = {
                "eval": ("eval", "CWE-95"),
                "exec": ("exec", "CWE-95"),
                "os.system": ("command", "CWE-78"),
                "pickle.loads": ("pickle", "CWE-502"),
                "pickle.load": ("pickle", "CWE-502"),
                "subprocess.getoutput": ("command", "CWE-78")
            }

            if f in unsafe:

                category, cwe = unsafe[f]

                add(
                    n,
                    "Potential unsafe call: " + f,
                    "High",
                    "Avoid executing or deserializing untrusted input.",
                    category,
                    cwe
                )

            # Weak cryptography detection

            if f in ("hashlib.md5", "hashlib.sha1"):

                add(
                    n,
                    "Weak hash: " + f,
                    "Medium",
                    "Use SHA-256 for integrity or a password KDF for passwords.",
                    "weak_hash",
                    "CWE-327"
                )

            # Potential SQL injection

            if (
                isinstance(n.func, ast.Attribute)
                and n.func.attr == "execute"
                and n.args
                and isinstance(
                    n.args[0],
                    (ast.JoinedStr, ast.BinOp)
                )
            ):

                add(
                    n,
                    "Potential SQL injection",
                    "High",
                    "Use parameterized SQL queries.",
                    "sql_injection",
                    "CWE-89"
                )

            # Shell execution detection

            if any(
                k.arg == "shell"
                and isinstance(k.value, ast.Constant)
                and k.value.value is True
                for k in n.keywords
            ):

                add(
                    n,
                    "Shell execution enabled",
                    "High",
                    "Use argument lists and shell=False.",
                    "shell",
                    "CWE-78"
                )

        # Hardcoded credentials detection

        if (
            isinstance(n, ast.Assign)
            and isinstance(n.value, ast.Constant)
            and isinstance(n.value.value, str)
            and n.value.value
        ):

            if any(
                isinstance(t, ast.Name)
                and any(
                    s in t.id.lower()
                    for s in (
                        "password",
                        "secret",
                        "api_key"
                    )
                )
                for t in n.targets
            ):

                add(
                    n,
                    "Potential hardcoded secret",
                    "High",
                    "Load secrets from environment variables.",
                    "hardcoded_secret",
                    "CWE-259"
                )

    return sorted(
        out,
        key=lambda x: x["line"]
    )


# ==========================================
# BANDIT SECURITY ENGINE
# ==========================================

def bandit_scan(code, source_bytes=None):

    findings = []

    categories = {
        "B102": "exec",
        "B105": "hardcoded_secret",
        "B106": "hardcoded_secret",
        "B107": "hardcoded_secret",
        "B301": "pickle",
        "B303": "weak_hash",
        "B307": "eval",
        "B324": "weak_hash",
        "B602": "shell",
        "B605": "command",
        "B608": "sql_injection"
    }

    recommendations = {
        "B102": "Avoid executing untrusted Python code.",
        "B105": "Store passwords in environment variables or a secret manager.",
        "B106": "Avoid passing hardcoded passwords to functions.",
        "B107": "Avoid hardcoded default passwords.",
        "B301": "Avoid deserializing untrusted pickle data.",
        "B303": "Replace weak hashes with appropriate modern algorithms.",
        "B307": "Avoid eval(). Consider ast.literal_eval() for literal data.",
        "B324": "Avoid MD5 and SHA-1 for security-sensitive operations.",
        "B602": "Disable shell=True and use argument lists.",
        "B605": "Avoid executing untrusted shell commands.",
        "B608": "Use parameterized SQL queries."
    }

    with tempfile.TemporaryDirectory() as folder:

        source = Path(folder) / "source.py"

        source.write_bytes(code.encode("utf-8") if source_bytes is None else source_bytes)

        command = [
            sys.executable,
            "-I",
            "-m",
            "bandit",
            "-f",
            "json",
            "-q",
            str(source)
        ]

        try:

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                shell=False,
                cwd=folder
            )

        except subprocess.TimeoutExpired:

            raise ValueError(
                "Bandit scan exceeded the 30-second time limit."
            )

        if result.returncode not in (0, 1):

            raise ValueError(
                "Bandit execution failed. Check its installation."
            )

        try:

            data = json.loads(result.stdout)

        except json.JSONDecodeError:

            raise ValueError(
                "Bandit returned an invalid report."
            )

        if data.get("errors"):

            raise ValueError(
                "Bandit could not completely analyze the source file."
            )

        for issue in data.get("results", []):

            test_id = issue.get(
                "test_id",
                "Unknown"
            )

            line = issue.get(
                "line_number",
                0
            )

            severity = issue.get(
                "issue_severity",
                "Undefined"
            ).title()

            confidence = issue.get(
                "issue_confidence",
                "Undefined"
            ).title()

            cwe_data = issue.get(
                "issue_cwe"
            ) or {}

            cwe_id = cwe_data.get("id")

            cwe = (
                f"CWE-{cwe_id}"
                if cwe_id
                else "Not available"
            )

            test_name = issue.get(
                "test_name",
                "Security finding"
            )

            title = test_name.replace(
                "_", " "
            ).title()

            # Avoid exposing hardcoded secrets

            evidence = (
                f"Bandit test: {test_id}; "
                f"source line {line}"
            )

            findings.append({
                "line": line,
                "title": title,
                "risk": severity,
                "confidence": confidence,
                "cwe": cwe,
                "test_id": test_id,
                "engine": "Bandit",
                "category": categories.get(
                    test_id,
                    test_id
                ),
                "evidence": evidence,
                "fix": recommendations.get(
                    test_id,
                    "Review the flagged code and apply secure coding practices."
                ),
                "reference": issue.get(
                    "more_info",
                    ""
                ),
                "status": "Unreviewed"
            })

    return findings


# ==========================================
# DUAL ENGINE RESULT AGGREGATION
# ==========================================

def merge_findings(ast_results, bandit_results):

    severity_rank = {
        "Undefined": 0,
        "Low": 1,
        "Medium": 2,
        "High": 3
    }

    merged = [
        dict(f)
        for f in ast_results
    ]

    candidates = defaultdict(deque)
    for existing in merged:
        candidates[existing["line"], existing["category"]].append(existing)

    for finding in bandit_results:
        matches = candidates.get((finding["line"], finding["category"]))
        match = matches.popleft() if matches else None

        if match is not None:

            match["engine_severities"] = {
                "SYNTEX AST": match["risk"],
                "Bandit": finding["risk"]
            }

            match["engine"] = "SYNTEX AST + Bandit"

            match["confidence"] = finding["confidence"]

            match["test_id"] = finding["test_id"]

            match["bandit_cwe"] = finding["cwe"]

            match["reference"] = finding["reference"]

            old_rank = severity_rank.get(
                match["risk"],
                0
            )

            new_rank = severity_rank.get(
                finding["risk"],
                0
            )

            if new_rank > old_rank:

                match["risk"] = finding["risk"]

            match["evidence"] += (
                " | " + finding["evidence"]
            )

        else:

            merged.append(
                dict(finding)
            )

    # Include engine metadata in evidence

    for finding in merged:

        finding["evidence"] += (
            f' | Engine: {finding["engine"]}'
            f' | Confidence: {finding["confidence"]}'
            f' | CWE: {finding["cwe"]}'
        )

        if finding.get("engine_severities"):

            levels = finding["engine_severities"]

            finding["evidence"] += (
                f' | AST severity: {levels["SYNTEX AST"]}'
                f' | Bandit severity: {levels["Bandit"]}'
            )

        if (
            finding.get("bandit_cwe")
            and finding["bandit_cwe"] != finding["cwe"]
        ):

            finding["evidence"] += (
                f' | Bandit CWE: {finding["bandit_cwe"]}'
            )

    return sorted(
        merged,
        key=lambda x: x["line"]
    )


# ==========================================
# HYBRID SAST SCAN CONTROLLER
# ==========================================

def sast(code, source_bytes=None):

    ast_results = ast_scan(code)

    bandit_results = bandit_scan(code, source_bytes)

    return merge_findings(
        ast_results,
        bandit_results
    )
