"""Structured (JSON lines) logging with a per-request id. Never log file contents, secrets or full paths."""
import json
import logging
import sys
import time
import uuid

from flask import g, has_request_context, request


class JsonFormatter(logging.Formatter):
    def format(self, record):
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if has_request_context():
            entry["request_id"] = getattr(g, "request_id", None)
            entry["method"] = request.method
            entry["path"] = request.path
        for key in ("event", "scan_id", "user", "status", "duration_ms", "verdict"):
            if hasattr(record, key):
                entry[key] = getattr(record, key)
        if record.exc_info:
            entry["exc_type"] = record.exc_info[0].__name__
        return json.dumps(entry)


def setup_logging(app):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handlers = [handler]
    if app.config.get("LOG_FILE"):
        fh = logging.FileHandler(app.config["LOG_FILE"], encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        handlers.append(fh)
    logger = logging.getLogger("trojanscan")
    logger.handlers = handlers
    logger.setLevel(app.config.get("LOG_LEVEL", "INFO"))
    logger.propagate = False
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    @app.before_request
    def _assign_request_id():
        g.request_id = uuid.uuid4().hex[:12]
        g.started = time.perf_counter()

    @app.after_request
    def _log_request(response):
        if request.path.startswith("/api/"):
            logger.info("request", extra={"event": "http", "status": response.status_code,
                                          "duration_ms": round((time.perf_counter() - g.get("started", time.perf_counter())) * 1000, 1)})
        response.headers["X-Request-ID"] = g.get("request_id", "")
        return response

    return logger
