"""Request hardening: consistent JSON errors, CSRF header check, rate limiting and security headers."""
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import current_app, g, jsonify, request, session

CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "TrojanScan-AI"


class ApiError(Exception):
    def __init__(self, message, status=400, code="bad_request"):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def error_response(message, status=400, code="bad_request"):
    # "error" stays a plain string so clients written for the original API keep working.
    return jsonify(error=message, code=code, request_id=g.get("request_id")), status


class RateLimiter:
    """In-memory sliding-window limiter (per process). Good enough for a single-node lab deployment."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, limit, window=60.0):
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window:
                hits.popleft()
            if len(hits) >= limit:
                return False, int(window - (now - hits[0])) + 1
            hits.append(now)
            return True, 0

    def reset(self):
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()


def rate_limit(bucket, config_key):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            limit = current_app.config.get(config_key, 0)
            if limit:
                key = f"{bucket}:{request.remote_addr}:{session.get('uid', '-')}"
                ok, retry = limiter.allow(key, limit)
                if not ok:
                    resp = error_response(f"Too many requests. Try again in {retry} s.", 429, "rate_limited")
                    resp[0].headers["Retry-After"] = str(retry)
                    return resp
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def init_security(app):
    @app.before_request
    def _csrf_guard():
        # Browsers cannot attach custom headers to cross-site form posts, so requiring one on
        # state-changing API calls blocks CSRF in combination with the SameSite session cookie.
        if request.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
                return error_response(f"Missing {CSRF_HEADER} header", 403, "csrf_failed")

    @app.after_request
    def _security_headers(response):
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Content-Security-Policy",
                     "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                     "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
        if request.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return response

    @app.errorhandler(ApiError)
    def _api_error(e):
        return error_response(e.message, e.status, e.code)
