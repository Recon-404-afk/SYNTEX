import json

from flask import Blueprint, Response, abort, redirect, render_template, request, url_for

from .evaluation import RESULTS_FILE, evaluate, evaluate_sast, load_reports, save_report


evaluation_bp = Blueprint("evaluation", __name__)


@evaluation_bp.route("/evaluation", methods=["GET", "POST"])
def dashboard():
    error = None
    if request.method == "POST":
        suite = request.form.get("suite", "active_dast")
        if suite not in {"sast", "active_dast"}:
            abort(400)
        try:
            report = evaluate_sast() if suite == "sast" else evaluate()
            save_report(report, suite, RESULTS_FILE)
            return redirect(url_for("evaluation.dashboard"), code=303)
        except OSError:
            error = "Evaluation results could not be saved."

    try:
        reports, malformed = load_reports(RESULTS_FILE)
    except (OSError, ValueError):
        reports, malformed = {}, True
    if malformed:
        error = error or "Saved evaluation results are unavailable. Run an evaluation to refresh them."
    return render_template("evaluation.html", reports=reports, error=error)


@evaluation_bp.get("/evaluation/export")
def export_results():
    try:
        reports, _ = load_reports(RESULTS_FILE)
    except (OSError, ValueError):
        abort(404)
    if not reports:
        abort(404)
    payload = reports["active_dast"] if reports.keys() == {"active_dast"} else reports
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=SYNTEX_Evaluation.json"},
    )
