"""Flask routes, scan orchestration and local scan history."""

import json
import os
import secrets
import sqlite3
import tokenize
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from http.client import HTTPException
from io import BytesIO
from pathlib import Path, PureWindowsPath

import requests
from flask import Flask, Response, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.exceptions import SecurityError
from werkzeug.exceptions import RequestEntityTooLarge

from .active_dast import active_scan
from .evaluation_routes import evaluation_bp
from .passive_dast import PASSIVE_TARGET, dast
from .paths import INSTANCE_DIR, PROJECT_ROOT, asset_dir, instance_file, prepare_instance_dir
from .pdf_report import SCAN_SCOPES, build_pdf
from .static_analysis import sast


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(
    __name__,
    template_folder=str(asset_dir("templates")),
    static_folder=str(asset_dir("static")),
    instance_path=str(INSTANCE_DIR),
)
app.register_blueprint(evaluation_bp)
app.secret_key = os.environ.get("SYNTEX_SECRET_KEY") or secrets.token_hex(32)

MAX_SOURCE_BYTES = 256 * 1024
app.config.update(
    MAX_CONTENT_LENGTH=MAX_SOURCE_BYTES + 16 * 1024,
    TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict"
)

database_override = os.environ.get("SYNTEX_DB_PATH")
DB = PROJECT_ROOT / Path(database_override).expanduser() if database_override else instance_file("syntex.db")


# ==========================================
# DATABASE
# ==========================================

@contextmanager
def db():
    try:
        prepare_instance_dir(DB)
    except OSError as error:
        raise sqlite3.OperationalError("Unable to initialize scan storage") from error
    with closing(sqlite3.connect(DB)) as c, c:
        c.row_factory = sqlite3.Row
        c.execute("""
            CREATE TABLE IF NOT EXISTS scans(
                id INTEGER PRIMARY KEY,
                kind TEXT,
                target TEXT,
                findings TEXT,
                created_at TEXT
            )
        """)
        if "created_at" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
            c.execute("BEGIN IMMEDIATE")
            if "created_at" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
                backup = DB.with_name(f"{DB.name}.{secrets.token_hex(8)}.bak")
                with closing(sqlite3.connect(DB)) as source, closing(sqlite3.connect(backup)) as destination:
                    source.backup(destination)
                c.execute("ALTER TABLE scans ADD COLUMN created_at TEXT")
            c.commit()
        yield c


# ==========================================
# CSRF PROTECTION
# ==========================================

@app.before_request
def csrf():

    if "token" not in session:

        session["token"] = secrets.token_hex(24)

    if request.method == "POST":

        submitted_token = request.form.get(
            "token",
            ""
        )

        if not secrets.compare_digest(
            submitted_token.encode(),
            session["token"].encode()
        ):

            abort(400)


# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def headers(r):

    r.headers["X-Content-Type-Options"] = "nosniff"

    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Cache-Control"] = "no-store"

    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )

    return r


@app.errorhandler(sqlite3.Error)
def scan_storage_error(error):
    app.logger.warning(
        "Scan storage unavailable (%s)", getattr(error, "sqlite_errorname", type(error).__name__)
    )
    if accepts_browser_html():
        return render_template("error.html", heading="Scan storage is unavailable",
                               guidance="Try again in a moment. If this continues, check the database path."), 503
    return Response("Scan storage is temporarily unavailable.", status=503, mimetype="text/plain")


def accepts_browser_html():
    return any(
        mime == "text/html" and quality > 0
        for mime, quality in request.accept_mimetypes
    )


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(500)
def browser_error(error):
    if isinstance(error, SecurityError) or not accepts_browser_html():
        return error
    heading, guidance = {
        400: ("The request could not be accepted", "Reopen the workspace and submit the form again."),
        404: ("Page not found", "Return to the workspace to open a scan from your history."),
        413: ("The upload is too large", "Choose a Python file that is 256 KiB or smaller."),
        500: ("This page is unavailable", "Return to the workspace and try opening the page again."),
    }[error.code]
    return render_template("error.html", heading=heading, guidance=guidance), error.code


# ==========================================
# HOME PAGE AND SCAN CONTROLLER
# ==========================================

@app.route("/", methods=["GET", "POST"])
def home():

    error = None
    status = 200
    kind = None

    if request.method == "POST":

        try:

            kind = request.form.get("kind")

            # ==============================
            # MODULE 01: DUAL ENGINE SAST
            # ==============================

            if kind == "SAST":

                f = request.files.get("source")

                if not f or not f.filename:

                    raise ValueError(
                        "Please select a Python file."
                    )

                target = PureWindowsPath(f.filename).name

                if not target.lower().endswith(".py"):

                    raise ValueError(
                        "Upload a Python .py file."
                    )

                source = f.read(MAX_SOURCE_BYTES + 1)
                if len(source) > MAX_SOURCE_BYTES:
                    raise RequestEntityTooLarge
                encoding, _ = tokenize.detect_encoding(BytesIO(source).readline)
                findings = sast(source.decode(encoding), source)

            # ==============================
            # MODULE 02: PASSIVE DAST
            # ==============================

            elif kind == "DAST":

                target = request.form.get(
                    "target",
                    ""
                ).strip()

                if not target:

                    raise ValueError(
                        "Please enter a target URL."
                    )

                findings = dast(target)
                target = PASSIVE_TARGET

            # ==============================
            # MODULE 03: ACTIVE DAST
            # ==============================

            elif kind == "ACTIVE_DAST":

                target = request.form.get(
                    "target",
                    ""
                ).strip()

                if not target:

                    raise ValueError(
                        "Please enter a local lab URL."
                    )

                findings = active_scan(target)

            # Invalid scan mode

            else:

                raise ValueError(
                    "Invalid scan type."
                )

            # ==============================
            # SAVE SCAN RESULTS
            # ==============================

            with db() as c:

                sid = c.execute(
                    """
                    INSERT INTO scans(
                        kind,
                        target,
                        findings,
                        created_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        kind,
                        target,
                        json.dumps(findings),
                        datetime.now(
                            timezone.utc
                        ).isoformat()
                    )
                ).lastrowid

            return redirect(
                url_for("report", sid=sid)
            )

        except RequestEntityTooLarge:
            error = "Upload a Python file no larger than 256 KiB."
            status = 413
        except (SyntaxError, UnicodeError, LookupError, RecursionError):
            error = "The upload must contain valid Python source with a supported encoding."
        except ValueError as e:
            error = str(e)
        except (requests.RequestException, HTTPException, OSError):
            error = "The scan could not complete. Check that its local dependencies are available."

    # Retrieve scan history

    with db() as c:

        rows = c.execute(
            """
            SELECT id, kind, target
            FROM scans
            ORDER BY id DESC
            """
        ).fetchall()

    return render_template(
        "index.html",
        rows=rows,
        error=error,
        failed_kind=kind if error and kind in {"SAST", "DAST", "ACTIVE_DAST"} else None,
        passive_target=PASSIVE_TARGET
    ), status


# ==========================================
# RETRIEVE SCAN RESULTS
# ==========================================

def get(sid):

    with db() as c:
        return get_scan(c, sid)


def get_scan(c, sid):
    row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)

    try:
        findings = json.loads(row["findings"])
    except (TypeError, ValueError, RecursionError):
        abort(500, description="This saved scan is unavailable.")
    if not isinstance(findings, list) or not all(isinstance(finding, dict) for finding in findings):
        abort(500, description="This saved scan is unavailable.")
    for finding in findings:
        finding.setdefault("status", "Unreviewed")
    return row, findings


# ==========================================
# REPORT AND FALSE POSITIVE MANAGEMENT
# ==========================================

@app.route(
    "/report/<int:sid>",
    methods=["GET", "POST"]
)
def report(sid):

    if request.method == "POST":

        i = request.form.get(
            "index",
            type=int
        )

        status = request.form.get("status")

        valid_statuses = (
            "Confirmed",
            "False positive",
            "Unreviewed"
        )

        if (
            i is None
            or i < 0
            or status not in valid_statuses
        ):

            abort(400)

        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            _, findings = get_scan(c, sid)
            if i >= len(findings):
                abort(400)
            findings[i]["status"] = status
            c.execute(
                """
                UPDATE scans
                SET findings=?
                WHERE id=?
                """,
                (
                    json.dumps(findings),
                    sid
                )
            )

        flash("Review saved.", "success")
        return redirect(url_for("report", sid=sid, _anchor=f"finding-{i + 1}"))

    row, findings = get(sid)
    return render_template(
        "report.html",
        row=row,
        findings=findings,
        scope=SCAN_SCOPES.get(row["kind"])
    )


# ==========================================
# JSON REPORT EXPORT
# ==========================================

@app.get("/export/<int:sid>")
def export(sid):

    row, findings = get(sid)

    report_data = {
        "scan": sid,
        "kind": row["kind"],
        "target": row["target"],
        "scope": SCAN_SCOPES.get(row["kind"]),
        "created_at": row["created_at"],
        "findings": findings
    }

    return Response(
        json.dumps(
            report_data,
            indent=2
        ),
        mimetype="application/json",
        headers={
            "Content-Disposition":
            f"attachment; filename=syntex-{sid}.json"
        }
    )


# ==========================================
# PDF REPORT EXPORT
# ==========================================

@app.get("/export/<int:sid>/pdf")
def export_pdf(sid):

    row, findings = get(sid)

    return Response(
        build_pdf(
            dict(row),
            findings
        ),
        mimetype="application/pdf",
        headers={
            "Content-Disposition":
            f"attachment; filename=syntex-{sid}.pdf"
        }
    )


# ==========================================
# START SYNTEX APPLICATION
# ==========================================

def main():
    app.run(
        host="127.0.0.1",
        port=5050,
        debug=False
    )


if __name__ == "__main__":
    main()
