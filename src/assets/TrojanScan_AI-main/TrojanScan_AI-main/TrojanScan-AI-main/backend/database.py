"""SQLite persistence with lightweight versioned migrations.
The original `scans` table is kept as-is and extended, so existing records remain readable."""
import json
import os
import sqlite3
from datetime import date, datetime, timedelta

from flask import current_app

LABELS = ("SAFE", "SUSPICIOUS", "MALICIOUS")
RISK_BANDS = {"low": (0, 30), "medium": (30, 70), "high": (70, 100.01)}
SORTABLE = {"id", "scan_time", "filename", "risk_score", "prediction", "file_size", "duration_ms"}


def _path():
    return current_app.config["DATABASE_PATH"]


def _conn(path=None):
    c = sqlite3.connect(path or _path(), timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c


def _columns(c, table):
    return {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}


def _add_column(c, table, column, ddl):
    if column not in _columns(c, table):
        c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _m1_initial(c):
    c.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
        file_size INTEGER, file_type TEXT, prediction TEXT NOT NULL, risk_score REAL,
        scan_time TEXT NOT NULL, report_json TEXT)""")


def _m2_accounts(c):
    for col, ddl in [("status", "TEXT DEFAULT 'completed'"), ("duration_ms", "REAL"), ("model_version", "TEXT"),
                     ("heuristic_score", "REAL"), ("model_score", "REAL"), ("indicator_count", "INTEGER DEFAULT 0"),
                     ("intel_hit", "INTEGER DEFAULT 0"), ("user_id", "INTEGER"), ("analysis_mode", "TEXT")]:
        _add_column(c, "scans", col, ddl)
    c.execute("UPDATE scans SET model_version = 'legacy-powerguard' WHERE model_version IS NULL")
    c.executescript("""
        CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scan_time);
        CREATE INDEX IF NOT EXISTS idx_scans_prediction ON scans(prediction);
        CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
        CREATE INDEX IF NOT EXISTS idx_scans_risk ON scans(risk_score);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst', active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, last_login TEXT);
        CREATE TABLE IF NOT EXISTS scan_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            code TEXT NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, weight REAL);
        CREATE INDEX IF NOT EXISTS idx_ind_scan ON scan_indicators(scan_id);
        CREATE INDEX IF NOT EXISTS idx_ind_code ON scan_indicators(code);
        CREATE TABLE IF NOT EXISTS intel_cache (
            sha256 TEXT NOT NULL, source TEXT NOT NULL, result_json TEXT NOT NULL, retrieved_at TEXT NOT NULL,
            PRIMARY KEY (sha256, source));
    """)


MIGRATIONS = [_m1_initial, _m2_accounts]


def init_db(path=None):
    path = path or _path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _conn(path) as c:
        c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        row = c.execute("SELECT version FROM schema_version").fetchone()
        current = row["version"] if row else 0
        for number, migration in enumerate(MIGRATIONS, start=1):
            if number > current:
                migration(c)
                current = number
        c.execute("DELETE FROM schema_version")
        c.execute("INSERT INTO schema_version (version) VALUES (?)", (current,))
    return current


def schema_version():
    with _conn() as c:
        row = c.execute("SELECT version FROM schema_version").fetchone()
    return row["version"] if row else 0


def ping():
    with _conn() as c:
        c.execute("SELECT 1").fetchone()
    return True


# ---------------------------------------------------------------- scans

def insert_scan(r, user_id=None):
    with _conn() as c:
        cur = c.execute(
            """INSERT INTO scans (filename, sha256, file_size, file_type, prediction, risk_score, scan_time, report_json,
                                  status, duration_ms, model_version, heuristic_score, model_score, indicator_count,
                                  intel_hit, user_id, analysis_mode)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (r["filename"], r["sha256"], r["file_size"], r["file_type"], r["prediction"], r["risk_score"],
             r["scan_time"], json.dumps(r), r.get("status", "completed"), r.get("duration_ms"),
             r.get("model", {}).get("version"), r.get("scores", {}).get("heuristic"),
             r.get("scores", {}).get("model"), len(r.get("indicators", [])),
             int(bool(r.get("threat_intel", {}).get("confirmed"))), user_id, r.get("analysis_mode")))
        scan_id = cur.lastrowid
        c.executemany(
            "INSERT INTO scan_indicators (scan_id, code, title, category, severity, weight) VALUES (?,?,?,?,?,?)",
            [(scan_id, i["code"], i["title"], i["category"], i["severity"], i.get("weight", 0))
             for i in r.get("indicators", []) if isinstance(i, dict)])
        return scan_id


def _filters(q="", label="", date_from="", date_to="", risk=""):
    sql, args = " WHERE 1=1", []
    if q:
        sql += " AND (filename LIKE ? OR sha256 LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    if label and label.upper() in LABELS:
        sql += " AND prediction = ?"
        args.append(label.upper())
    if date_from:
        sql += " AND substr(scan_time, 1, 10) >= ?"
        args.append(date_from)
    if date_to:
        sql += " AND substr(scan_time, 1, 10) <= ?"
        args.append(date_to)
    if risk in RISK_BANDS:
        lo, hi = RISK_BANDS[risk]
        sql += " AND risk_score >= ? AND risk_score < ?"
        args += [lo, hi]
    return sql, args


def search_scans(q="", label="", date_from="", date_to="", risk="", sort="id", order="desc", limit=200, offset=0):
    where, args = _filters(q, label, date_from, date_to, risk)
    sort = sort if sort in SORTABLE else "id"
    order = "ASC" if str(order).lower() == "asc" else "DESC"
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    cols = ("id, filename, sha256, file_size, file_type, prediction, risk_score, scan_time, status, duration_ms, "
            "model_version, indicator_count, intel_hit, analysis_mode")
    with _conn() as c:
        total = c.execute("SELECT COUNT(*) FROM scans" + where, args).fetchone()[0]
        rows = [dict(r) for r in c.execute(
            f"SELECT {cols} FROM scans{where} ORDER BY {sort} {order}, id DESC LIMIT ? OFFSET ?", args + [limit, offset])]
    return rows, total


def list_scans(q="", label="", limit=200, **kwargs):
    return search_scans(q=q, label=label, limit=limit, **kwargs)[0]


def get_scan(scan_id):
    with _conn() as c:
        row = c.execute("SELECT id, report_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    rep = normalize_legacy_report(json.loads(row["report_json"] or "{}"))
    rep["id"] = row["id"]
    return rep


def delete_scan(scan_id):
    with _conn() as c:
        return c.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0


def normalize_legacy_report(rep):
    """Reports stored by an earlier version lack the current fields; fill them so the UI can render."""
    if rep.get("schema") == 2:
        return rep
    rep["schema"] = 1
    rep["indicators"] = [i if isinstance(i, dict) else
                         {"code": "legacy", "title": str(i), "category": "Legacy finding", "severity": "info",
                          "weight": 0, "description": "Recorded by an earlier version of TrojanScan-AI."}
                         for i in rep.get("indicators", [])]
    rep.setdefault("verdict", {"SAFE": "Likely Safe", "SUSPICIOUS": "Suspicious",
                               "MALICIOUS": "Likely Malicious"}.get(rep.get("prediction"), rep.get("prediction")))
    rep.setdefault("scores", {"final": rep.get("risk_score"), "heuristic": None, "model": None})
    rep.setdefault("model", {"status": "legacy", "version": "legacy-powerguard", "applied": True,
                             "probabilities": rep.get("probabilities", {})})
    rep.setdefault("reasons", [rep.get("explanation", "")] if rep.get("explanation") else [])
    rep.setdefault("recommendations", [])
    rep.setdefault("limitations", [rep.get("disclaimer", "")] if rep.get("disclaimer") else [])
    rep.setdefault("hashes", {"sha256": rep.get("sha256")})
    rep.setdefault("threat_intel", {"checked_sources": [], "matches": [], "confirmed": False, "errors": []})
    rep.setdefault("status", "completed")
    return rep


# ---------------------------------------------------------------- statistics

def get_stats(days=30):
    days = max(1, min(int(days), 365))
    with _conn() as c:
        counts = {r["prediction"]: r["n"] for r in
                  c.execute("SELECT prediction, COUNT(*) n FROM scans GROUP BY prediction")}
        agg = c.execute("""SELECT SUM(CASE WHEN risk_score >= 70 THEN 1 ELSE 0 END) high_risk,
                                  AVG(duration_ms) avg_ms, SUM(intel_hit) intel_hits FROM scans""").fetchone()
        start = (date.today() - timedelta(days=days - 1)).isoformat()
        trend_rows = c.execute("""SELECT substr(scan_time, 1, 10) d, prediction, COUNT(*) n FROM scans
                                  WHERE substr(scan_time, 1, 10) >= ? GROUP BY d, prediction""", (start,)).fetchall()
        formats = [dict(r) for r in c.execute(
            "SELECT COALESCE(file_type, 'unknown') file_type, COUNT(*) n FROM scans GROUP BY file_type ORDER BY n DESC LIMIT 8")]
    trend = {(date.today() - timedelta(days=i)).isoformat(): dict.fromkeys(LABELS, 0) for i in range(days - 1, -1, -1)}
    for r in trend_rows:
        if r["d"] in trend and r["prediction"] in LABELS:
            trend[r["d"]][r["prediction"]] = r["n"]
    return {
        "total": sum(counts.values()),
        "safe": counts.get("SAFE", 0), "suspicious": counts.get("SUSPICIOUS", 0),
        "malicious": counts.get("MALICIOUS", 0),
        "high_risk": agg["high_risk"] or 0,
        "avg_duration_ms": round(agg["avg_ms"], 1) if agg["avg_ms"] is not None else None,
        "intel_hits": agg["intel_hits"] or 0,
        "trend": [{"date": d, **v} for d, v in trend.items()],
        "formats": formats,
        "recent": list_scans(limit=5),
    }


def get_insights():
    with _conn() as c:
        top = [dict(r) for r in c.execute(
            """SELECT code, title, category, severity, COUNT(DISTINCT scan_id) scans FROM scan_indicators
               GROUP BY code ORDER BY scans DESC LIMIT 15""")]
        categories = [dict(r) for r in c.execute(
            "SELECT category, COUNT(DISTINCT scan_id) scans FROM scan_indicators GROUP BY category ORDER BY scans DESC")]
        severities = {r["severity"]: r["n"] for r in c.execute(
            "SELECT severity, COUNT(*) n FROM scan_indicators GROUP BY severity")}
        riskiest = [dict(r) for r in c.execute(
            "SELECT id, filename, sha256, prediction, risk_score, scan_time FROM scans ORDER BY risk_score DESC, id DESC LIMIT 5")]
        intel = [dict(r) for r in c.execute(
            "SELECT id, filename, sha256, risk_score, scan_time FROM scans WHERE intel_hit = 1 ORDER BY id DESC LIMIT 10")]
        modes = [dict(r) for r in c.execute(
            "SELECT COALESCE(analysis_mode, 'legacy') mode, COUNT(*) n, AVG(risk_score) avg_risk FROM scans GROUP BY mode")]
    return {"top_indicators": top, "categories": categories, "severities": severities,
            "riskiest": riskiest, "intel_matches": intel, "modes": modes}


def model_runtime_stats(version):
    with _conn() as c:
        rows = [json.loads(r["report_json"]).get("model", {}).get("latency_ms") for r in c.execute(
            "SELECT report_json FROM scans WHERE model_version = ? ORDER BY id DESC LIMIT 200", (version,))]
    rows = sorted(x for x in rows if isinstance(x, (int, float)))
    if not rows:
        return {"scans": 0}
    return {"scans": len(rows), "avg_latency_ms": round(sum(rows) / len(rows), 2),
            "p95_latency_ms": round(rows[min(len(rows) - 1, int(len(rows) * 0.95))], 2)}


# ---------------------------------------------------------------- users

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def count_users():
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username, password_hash, role):
    with _conn() as c:
        return c.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                         (username, password_hash, role, _now())).lastrowid


def get_user(user_id=None, username=None):
    with _conn() as c:
        if user_id is not None:
            row = c.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        else:
            row = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def list_users():
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT id, username, role, active, created_at, last_login FROM users ORDER BY id")]


def update_user(user_id, **fields):
    allowed = {k: v for k, v in fields.items() if k in ("role", "active", "password_hash", "last_login")}
    if not allowed:
        return False
    sets = ", ".join(f"{k} = ?" for k in allowed)
    with _conn() as c:
        return c.execute(f"UPDATE users SET {sets} WHERE id = ?", [*allowed.values(), user_id]).rowcount > 0


def count_admins():
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1").fetchone()[0]


# ---------------------------------------------------------------- threat-intel cache

def intel_cache_get(sha256, source, max_age_hours):
    with _conn() as c:
        row = c.execute("SELECT result_json, retrieved_at FROM intel_cache WHERE sha256 = ? AND source = ?",
                        (sha256, source)).fetchone()
    if not row:
        return None
    age = datetime.now() - datetime.strptime(row["retrieved_at"], "%Y-%m-%d %H:%M:%S")
    if age > timedelta(hours=max_age_hours):
        return None
    result = json.loads(row["result_json"])
    result["cached"] = True
    return result


def intel_cache_put(sha256, source, result):
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO intel_cache (sha256, source, result_json, retrieved_at) VALUES (?,?,?,?)",
                  (sha256, source, json.dumps(result), result.get("retrieved_at", _now())))
