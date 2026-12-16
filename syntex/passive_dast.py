"""Inspect response headers and cookies from the fixed local lab homepage."""

from contextlib import closing
from http.client import HTTPConnection


PASSIVE_TARGET = "http://127.0.0.1:5001/"


# ==========================================
# PASSIVE DYNAMIC SECURITY TESTING
# ==========================================

def dast(target):
    if target not in {PASSIVE_TARGET, PASSIVE_TARGET.removesuffix("/")}:
        raise ValueError(f"Passive scanning is restricted to {PASSIVE_TARGET}")

    out = []

    def add(title, risk, fix, evidence, impact, cwe):

        out.append({
            "line": "N/A",
            "title": title,
            "risk": risk,
            "fix": fix,
            "evidence": evidence,
            "impact": impact,
            "status": "Unreviewed",
            "engine": "SYNTEX DAST",
            "cwe": cwe,
            "confidence": "Not rated",
            "response_status": r.status
        })

    with closing(HTTPConnection("127.0.0.1", 5001, timeout=5)) as conn:
        conn.request("GET", "/")
        with closing(conn.getresponse()) as r:

            # Security header analysis

            checks = {
                "Content-Security-Policy": (
                    "Define a restrictive CSP.",
                    "Reduced defense against script injection.",
                    "CWE-693"
                ),

                "X-Content-Type-Options": (
                    "Set X-Content-Type-Options: nosniff.",
                    "Potential MIME sniffing.",
                    "CWE-693"
                ),

                "X-Frame-Options": (
                    "Use DENY, SAMEORIGIN or CSP frame-ancestors.",
                    "Potential clickjacking.",
                    "CWE-1021"
                )
            }

            for h, (fix, impact, cwe) in checks.items():

                if (
                    h == "X-Frame-Options"
                    and "frame-ancestors" in r.headers.get(
                        "Content-Security-Policy",
                        ""
                    ).lower()
                ):

                    continue

                if h not in r.headers:

                    add(
                        "Missing " + h,
                        "Medium",
                        fix,
                        h + ": absent",
                        impact,
                        cwe
                    )

            # Cookie security analysis

            for cookie in r.headers.get_all("Set-Cookie", []):

                name = (
                    cookie.split(";", 1)[0]
                    .split("=", 1)[0]
                    .strip()[:100]
                )

                attrs = {
                    p.split("=", 1)[0].strip().lower()
                    for p in cookie.split(";")[1:]
                }

                for flag, cwe in (
                    ("httponly", "CWE-1004"),
                    ("secure", "CWE-614"),
                    ("samesite", "CWE-1275")
                ):

                    if flag not in attrs:

                        add(
                            "Cookie missing " + flag,
                            "Medium",
                            "Review cookie purpose and configure appropriate flags.",
                            f"Cookie {name}: {flag} absent; value redacted",
                            "Potentially weaker cookie protection; depends on cookie purpose.",
                            cwe
                        )

            # Server information disclosure

            if r.headers.get("Server"):

                add(
                    "Server banner exposed",
                    "Low",
                    "Minimize unnecessary server disclosure.",
                    "Server: " + r.headers["Server"][:200],
                    "May reveal server technology.",
                    "CWE-200"
                )

            # HTTP transport security

            add(
                "HTTP transport observed",
                "Low",
                "Use HTTPS in production.",
                "URL scheme: HTTP",
                "Traffic is not protected by TLS.",
                "CWE-319"
            )

    return out
