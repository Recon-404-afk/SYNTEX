import secrets
from types import SimpleNamespace

from urllib.parse import urlsplit, parse_qs

import requests


# ==========================================
# ACTIVE SCAN CONFIGURATION
# ==========================================

ALLOWED_HOST = "127.0.0.1"
ALLOWED_PORT = 5001

TIMEOUT = 5
MAX_TARGET_LENGTH = 2048
MAX_RESPONSE_BYTES = 64 * 1024

ALLOWED_PATHS = {
    "/vulnerable/sql",
    "/secure/sql",
    "/vulnerable/xss",
    "/secure/xss"
}


# ==========================================
# TARGET VALIDATION
# ==========================================

def validate_target(target):

    if len(target) > MAX_TARGET_LENGTH or any(ord(char) <= 32 for char in target):
        raise ValueError("Invalid local lab URL.")
    parsed = urlsplit(target)

    if (
        parsed.scheme != "http"
        or parsed.netloc != f"{ALLOWED_HOST}:{ALLOWED_PORT}"
        or "#" in target
        or parsed.path not in ALLOWED_PATHS
    ):

        raise ValueError(
            "Active scanning is restricted to the SYNTEX local lab."
        )

    return parsed


# ==========================================
# ACTIVE DAST ENGINE
# ==========================================

def validate_parameters(target):
    parsed = validate_target(target)
    parameters = parse_qs(
        parsed.query,
        keep_blank_values=True,
        strict_parsing=True,
        max_num_fields=1
    )
    required = "id" if parsed.path.endswith("/sql") else "q"
    if set(parameters) != {required}:
        raise ValueError(f"The local lab endpoint requires one {required} parameter.")
    return parsed, parameters


def _bound_response(response):
    with response:
        if response.is_redirect:
            raise ValueError("The local lab returned a redirect.")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("The local lab returned an unsupported content encoding.")
        body = bytearray()
        for chunk in response.iter_content(8192):
            body.extend(chunk)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError("The local lab response exceeded 64 KiB.")
        try:
            text = body.decode(response.encoding or "utf-8", errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        return SimpleNamespace(
            text=text, status_code=response.status_code, headers=response.headers
        )


def active_scan(target):
    parsed, parameters = validate_parameters(target)
    findings = []

    endpoint = (
        f"http://{ALLOWED_HOST}:{ALLOWED_PORT}"
        f"{parsed.path}"
    )

    def add(title, risk, confidence, cwe,
            evidence, impact, fix, response_status):

        findings.append({

            "title": title,
            "risk": risk,
            "confidence": confidence,
            "cwe": cwe,
            "engine": "SYNTEX Active DAST",
            "line": "N/A",
            "evidence": evidence,
            "impact": impact,
            "fix": fix,
            "status": "Unreviewed",
            "response_status": response_status

        })

    with requests.Session() as session:

        session.trust_env = False

        def send(params):

            checked = session.get(
                endpoint,
                params=params,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers={"Accept-Encoding": "identity"},
                hooks={"response": capture_response}
            )
            return checked.bounded_response

        def capture_response(response, *args, **kwargs):
            response.bounded_response = _bound_response(response)
            return response

        # ==================================
        # BASELINE RESPONSE
        # ==================================

        baseline = send(parameters)

        if baseline.status_code != 200:

            raise ValueError(
                "Baseline request was unsuccessful."
            )

        # ==================================
        # PARAMETER TESTING
        # ==================================

        for parameter in parameters:

            original = parameters[parameter][0]

            # ==============================
            # SQL INJECTION INDICATOR
            # ==============================

            sql_params = parameters.copy()

            sql_params[parameter] = original + "'"

            sql_response = send(sql_params)

            if (
                sql_response.status_code == 500
                and "SQLite error:" in sql_response.text
                and "SQLite error:" not in baseline.text
            ):

                add(

                    title="Potential SQL Injection",

                    risk="High",

                    confidence="High",

                    cwe="CWE-89",

                    evidence=(
                        f"Parameter: {parameter} | "
                        f"Baseline HTTP: {baseline.status_code} | "
                        f"Test HTTP: {sql_response.status_code} | "
                        "SQLite error detected after quote input."
                    ),

                    impact=(
                        "Input may interfere with SQL query syntax."
                    ),

                    fix=(
                        "Use parameterized SQL queries and "
                        "avoid constructing queries from user input."
                    ),

                    response_status=sql_response.status_code

                )

            # ==============================
            # UNSAFE HTML REFLECTION
            # ==============================

            marker = secrets.token_hex(6)

            probe = (
                f"<span>SYNTEX-{marker}</span>"
            )

            xss_params = parameters.copy()

            xss_params[parameter] = probe

            xss_response = send(xss_params)

            content_type = xss_response.headers.get(
                "Content-Type", ""
            ).lower()

            if (
                xss_response.status_code == 200
                and "text/html" in content_type
                and probe in xss_response.text
                and probe not in baseline.text
            ):

                add(

                    title="Potential Reflected XSS",

                    risk="Medium",

                    confidence="Medium",

                    cwe="CWE-79",

                    evidence=(
                        f"Parameter: {parameter} | "
                        "Unique HTML marker reflected without encoding."
                    ),

                    impact=(
                        "Untrusted input may be interpreted "
                        "as HTML by the browser."
                    ),

                    fix=(
                        "Apply context-aware output encoding "
                        "and use automatic template escaping."
                    ),

                    response_status=xss_response.status_code

                )

    return findings


# ==========================================
# STANDALONE TESTING
# ==========================================

if __name__ == "__main__":

    import json

    target = input("Enter local lab URL: ").strip()

    try:

        results = active_scan(target)

        print("\n===== SYNTEX ACTIVE DAST =====")

        print(
            json.dumps(
                results,
                indent=4
            )
        )

        print(
            f"\nTotal findings: {len(results)}"
        )

    except (ValueError, requests.RequestException) as e:

        print(f"Scan failed: {e}")
