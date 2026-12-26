"""Scan orchestration: validate -> store safely -> isolated static analysis -> rules -> ML -> threat intel -> risk.
Uploaded files are never executed and are deleted after analysis unless KEEP_UPLOADS=true."""
import json
import logging
import os
import subprocess
import sys
import threading
import time
from datetime import datetime

from flask import current_app

from backend import file_validation as fv
from backend import static_analysis, threat_intel
from backend.risk import assess, summary_sentence
from backend.security import ApiError

AnalysisError = ApiError
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_BYTES = 20 * 1024 * 1024  # default; the effective limit is MAX_UPLOAD_BYTES in the app config
log = logging.getLogger("trojanscan")
_slots = threading.BoundedSemaphore(2)

METHODOLOGY = ("Files are read as bytes and never executed. The file signature (magic bytes) selects the analysis "
               "mode. Parsing runs in a separate time-limited worker process. Windows PE files are parsed for headers, "
               "sections, imports and entropy; scripts and text are matched against documented detection rules. "
               "Indicator weights are summed per category with caps to avoid double-counting, giving a heuristic "
               "score. For PE files a calibrated Random Forest provides a model score; the final risk score is a "
               "weighted average of both, with guard rules for confirmed threat intelligence and strong evidence.")


def run_worker(path, name, mode, cfg):
    timeout = cfg["ANALYSIS_TIMEOUT_SECONDS"]
    if not cfg["ISOLATED_WORKER"]:
        from backend import worker
        try:
            return worker.run(path, name, mode)
        except ValueError as e:
            raise ApiError(f"Feature extraction failed: {e}", 422, "extraction_failed")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run([sys.executable, "-m", "backend.worker", path, name, mode], cwd=ROOT,
                              capture_output=True, timeout=timeout, creationflags=flags)
    except subprocess.TimeoutExpired:
        raise ApiError(f"Analysis exceeded the {timeout} s time limit (the file may be crafted to stall parsers). "
                       "No verdict was produced.", 422, "analysis_timeout")
    try:
        out = json.loads(proc.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        log.error("worker returned invalid output", extra={"event": "worker_error", "status": proc.returncode})
        raise ApiError("Analysis worker failed unexpectedly", 500, "worker_failed")
    if not out.get("ok"):
        error = out.get("error", "unknown error")
        if error.startswith("Cannot read file"):
            error += " - host antivirus may have quarantined the upload (which itself suggests it is malicious)"
        raise ApiError(f"Feature extraction failed: {error}", 422, "extraction_failed")
    return out


def _trim_details(d):
    keep = {k: d.get(k) for k in ("extension", "suspicious_strings", "pe_parsed", "pe_error", "section_flags")}
    keep.update(urls=d.get("urls", [])[:20], ips=d.get("ips", [])[:20], sections=d.get("sections", []),
                imports=d.get("imports", [])[:200], exports=d.get("exports", [])[:100],
                import_count=len(d.get("imports", [])))
    apis = set(d.get("api_names", []))
    keep["suspicious_imports"] = sorted(apis & (static_analysis.INJECTION_APIS | static_analysis.HOOK_APIS |
                                                static_analysis.KEYSTATE_APIS | static_analysis.ANTI_DEBUG_APIS |
                                                static_analysis.DOWNLOAD_APIS | {"winexec"}))
    return keep


def analyze_upload(file_storage, cfg=None, model_service=None):
    cfg = cfg or current_app.config
    model_service = model_service or current_app.extensions["trojanscan_model"]
    name, ext = fv.validate_name(file_storage.filename)
    if not _slots.acquire(timeout=cfg["ANALYSIS_TIMEOUT_SECONDS"]):
        raise ApiError("Scanner is busy; please retry shortly.", 503, "busy")
    stored = None
    t_start = time.perf_counter()
    try:
        stored, size, hashes, head = fv.save_upload(file_storage, cfg["UPLOAD_DIR"], cfg["MAX_UPLOAD_BYTES"])
        fmt, fmt_label = fv.detect_signature(head)
        mode = fv.analysis_mode(ext, fmt, fmt_label)

        t0 = time.perf_counter()
        raw = run_worker(stored, name, mode, cfg)
        static_ms = (time.perf_counter() - t0) * 1000
        feats, details = raw["features"], raw["details"]
        indicators = static_analysis.evaluate(mode, feats, details, name, raw["text_matches"])

        if mode == "pe":
            model = model_service.predict(feats)
        else:
            model = {"applied": False, "status": "not_applicable", "version": model_service.status.get("version"),
                     "reliable": False, "message": "The ML model is trained on Windows PE features and is not applied "
                                                   "to scripts or text files."}

        t0 = time.perf_counter()
        intel = threat_intel.lookup(hashes["sha256"], cfg)
        intel_ms = (time.perf_counter() - t0) * 1000

        result = assess(indicators, model, intel, cfg["MODEL_WEIGHT"], mode, details)
        duration = (time.perf_counter() - t_start) * 1000
        pe_info = details.get("pe_info") or {}
        type_names = {"pe": "PE executable", "script": f"{ext.upper()} script", "text": f"{ext.upper()} text file"}
        report = {
            "schema": 2, "app": cfg["APP_NAME"], "app_version": cfg["APP_VERSION"], "status": "completed",
            "filename": name, "extension": ext, "sha256": hashes["sha256"],
            "hashes": {**hashes, "imphash": pe_info.get("imphash")},
            "file_size": size, "file_type": type_names[mode], "detected_format": fmt_label, "analysis_mode": mode,
            **result,
            "confidence": model.get("confidence"),
            "probabilities": model.get("probabilities", {}),
            "model": model, "indicators": indicators, "features": feats, "details": _trim_details(details),
            "pe_info": pe_info, "threat_intel": intel,
            "explanation": summary_sentence(result["verdict"], result["risk_score"], indicators,
                                            result["assessment_confidence"]),
            "disclaimer": "Static, indicator-based analysis. Not a guarantee of detecting unknown/zero-day malware, "
                          "and not a production certification.",
            "methodology": METHODOLOGY,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration_ms": round(duration, 1),
            "timings": {"static_ms": round(static_ms, 1), "model_ms": model.get("latency_ms"),
                        "intel_ms": round(intel_ms, 1), "isolated_worker": cfg["ISOLATED_WORKER"]},
        }
        return report
    finally:
        _slots.release()
        if stored and not cfg.get("KEEP_UPLOADS"):
            fv.remove_quietly(stored)
