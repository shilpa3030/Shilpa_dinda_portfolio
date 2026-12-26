"""REST API. Scan, history and stats endpoints keep their paths and response shapes; they require an authenticated session."""
import logging
import re
import sqlite3

from flask import Blueprint, Response, current_app, jsonify, request

from backend import database as db
from backend import reports
from backend.analyzer import analyze_upload
from backend.auth import current_user, login_required, roles_required
from backend.file_validation import SUPPORTED_SUMMARY
from backend.security import ApiError, rate_limit
from backend.static_analysis import rules_catalog

api = Blueprint("api", __name__, url_prefix="/api")
log = logging.getLogger("trojanscan")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _int_arg(name, default, lo, hi):
    try:
        return max(lo, min(int(request.args.get(name, default)), hi))
    except ValueError:
        raise ApiError(f"Query parameter '{name}' must be an integer", 400, "invalid_parameter")


def _date_arg(name):
    value = request.args.get(name, "").strip()
    if value and not DATE_RE.match(value):
        raise ApiError(f"Query parameter '{name}' must be YYYY-MM-DD", 400, "invalid_parameter")
    return value


def _filters():
    risk = request.args.get("risk", "").lower()
    if risk and risk not in db.RISK_BANDS:
        raise ApiError("risk must be one of: low, medium, high", 400, "invalid_parameter")
    return dict(q=request.args.get("q", "")[:128], label=request.args.get("label", ""),
                date_from=_date_arg("date_from"), date_to=_date_arg("date_to"), risk=risk,
                sort=request.args.get("sort", "id"), order=request.args.get("order", "desc"))


def _scan_or_404(scan_id):
    r = db.get_scan(scan_id)
    if not r:
        raise ApiError("Scan not found", 404, "not_found")
    return r


@api.get("/health")
def health():
    model = current_app.extensions["trojanscan_model"].load()
    try:
        db.ping()
        db_ok = True
    except sqlite3.Error:
        db_ok = False
    status = "ok" if db_ok and model["status"] == "ready" else ("degraded" if db_ok else "error")
    return jsonify(status=status, app=current_app.config["APP_NAME"], version=current_app.config["APP_VERSION"],
                   database="ok" if db_ok else "error", model=model["status"]), (200 if db_ok else 503)


@api.get("/config")
@login_required
def public_config():
    c = current_app.config
    return jsonify(app=c["APP_NAME"], tagline=c["APP_TAGLINE"], version=c["APP_VERSION"],
                   max_upload_mb=c["MAX_UPLOAD_MB"], supported=SUPPORTED_SUMMARY,
                   analysis_timeout_seconds=c["ANALYSIS_TIMEOUT_SECONDS"], isolated_worker=c["ISOLATED_WORKER"],
                   keep_uploads=c["KEEP_UPLOADS"], model_weight=c["MODEL_WEIGHT"],
                   registration_open=c["ALLOW_REGISTRATION"],
                   threat_intel={"local_blocklist": bool(c["INTEL_LOCAL_HASH_FILE"]),
                                 "virustotal_enabled": bool(c["INTEL_VT_ENABLED"] and c["VT_API_KEY"])},
                   pdf_reports=reports.pdf_available())


@api.post("/scan")
@roles_required("admin", "analyst")
@rate_limit("scan", "RATE_LIMIT_SCANS_PER_MINUTE")
def scan():
    f = request.files.get("file")
    if f is None:
        raise ApiError("No file part named 'file' in request", 400, "missing_file")
    report = analyze_upload(f)
    try:
        report["id"] = db.insert_scan(report, user_id=current_user()["id"])
    except sqlite3.Error:
        log.exception("database insert failed")
        raise ApiError("Database error while saving the scan", 500, "database_error")
    log.info("scan completed", extra={"event": "scan", "scan_id": report["id"], "verdict": report["prediction"],
                                      "duration_ms": report["duration_ms"], "user": current_user()["username"]})
    return jsonify(report), 201


@api.get("/scans")
@login_required
def scans():
    rows, total = db.search_scans(**_filters(), limit=_int_arg("limit", 200, 1, 500),
                                  offset=_int_arg("offset", 0, 0, 10 ** 9))
    resp = jsonify(rows)
    resp.headers["X-Total-Count"] = str(total)
    return resp


@api.get("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    return jsonify(_scan_or_404(scan_id))


@api.delete("/scans/<int:scan_id>")
@roles_required("admin")
def scan_delete(scan_id):
    if not db.delete_scan(scan_id):
        raise ApiError("Scan not found", 404, "not_found")
    log.info("scan deleted", extra={"event": "scan_delete", "scan_id": scan_id, "user": current_user()["username"]})
    return jsonify(ok=True)


@api.get("/scans/<int:scan_id>/report.json")
@login_required
def report_json(scan_id):
    resp = jsonify(reports.json_report(_scan_or_404(scan_id), current_user()["username"]))
    resp.headers["Content-Disposition"] = f'attachment; filename="trojanscan-ai-report-{scan_id}.json"'
    return resp


@api.get("/scans/<int:scan_id>/report.pdf")
@login_required
def report_pdf(scan_id):
    report = _scan_or_404(scan_id)
    if not reports.pdf_available():
        raise ApiError("PDF export needs the 'reportlab' package (pip install reportlab)", 501, "pdf_unavailable")
    return Response(reports.pdf_report(report, current_user()["username"]), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="trojanscan-ai-report-{scan_id}.pdf"'})


@api.get("/scans/export.csv")
@login_required
def export_csv():
    rows, _ = db.search_scans(**_filters(), limit=500)
    return Response(reports.csv_export(rows), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="trojanscan-ai-history.csv"'})


@api.get("/stats")
@login_required
def stats():
    data = db.get_stats(days=_int_arg("days", 30, 1, 365))
    model = current_app.extensions["trojanscan_model"]
    status = model.load()
    data["model"] = {"status": status["status"], "version": status.get("version"),
                     "synthetic": status.get("synthetic_training_data"),
                     "metrics": {k: model.card.get("metrics", {}).get(k) for k in ("accuracy", "macro_f1")}
                     if status["status"] == "ready" else None}
    return jsonify(data)


@api.get("/insights")
@login_required
def insights():
    return jsonify({**db.get_insights(), **rules_catalog()})


@api.get("/model")
@login_required
def model_info():
    service = current_app.extensions["trojanscan_model"]
    status = service.load()
    card = service.card if status["status"] == "ready" else {}
    return jsonify(status=status, card=card,
                   runtime=db.model_runtime_stats(status.get("version")) if status.get("version") else {"scans": 0},
                   scoring={"model_weight": current_app.config["MODEL_WEIGHT"],
                            "thresholds": {"suspicious": 30, "malicious": 70}})
