import hashlib
import io
import json
import sqlite3
import urllib.error

from backend import reports
from tests.conftest import ADMIN, register, upload
from tests.pe_builder import benign_pe

LEGACY_REPORT = {"filename": "old.exe", "sha256": "ab" * 32, "file_size": 10, "file_type": "PE executable",
                 "prediction": "SUSPICIOUS", "risk_score": 55.0, "confidence": 0.6, "probabilities": {"SUSPICIOUS": 0.6},
                 "indicators": ["High overall entropy (7.5) - possible packing/encryption"],
                 "explanation": "File classified as Suspicious.", "scan_time": "2026-01-02 10:00:00",
                 "disclaimer": "Static analysis only.", "features": {}, "details": {}}


def make_legacy_db(path):
    c = sqlite3.connect(path)
    c.execute("""CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
                 file_size INTEGER, file_type TEXT, prediction TEXT NOT NULL, risk_score REAL, scan_time TEXT NOT NULL,
                 report_json TEXT)""")
    c.execute("INSERT INTO scans (filename, sha256, file_size, file_type, prediction, risk_score, scan_time, report_json) "
              "VALUES (?,?,?,?,?,?,?,?)", ("old.exe", "ab" * 32, 10, "PE executable", "SUSPICIOUS", 55.0,
                                           "2026-01-02 10:00:00", json.dumps(LEGACY_REPORT)))
    c.commit()
    c.close()


def test_migration_preserves_powerguard_records(make_app, tmp_path):
    db = str(tmp_path / "powerguard.db")
    make_legacy_db(db)
    app = make_app(DATABASE_PATH=db)
    cols = {r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(scans)")}
    assert {"model_version", "duration_ms", "status", "intel_hit"} <= cols
    assert sqlite3.connect(db).execute("SELECT version FROM schema_version").fetchone()[0] == 2
    client = app.test_client()
    register(client, **ADMIN)
    rows = client.get("/api/scans").get_json()
    assert rows[0]["filename"] == "old.exe" and rows[0]["model_version"] == "legacy-powerguard"
    rep = client.get("/api/scans/1").get_json()
    assert rep["schema"] == 1 and rep["verdict"] == "Suspicious"
    assert rep["indicators"][0]["category"] == "Legacy finding" and rep["indicators"][0]["title"].startswith("High")
    assert client.get("/api/scans/1/report.pdf").data[:5] == b"%PDF-"


def test_init_db_is_idempotent(make_app):
    app = make_app()
    from backend import database
    with app.app_context():
        assert database.init_db() == 2 and database.init_db() == 2


def test_indicators_stored_and_cascade_deleted(admin_client, app):
    sid = upload(admin_client, "a.exe", b"MZ" + b"\x00" * 300).get_json()["id"]
    db = sqlite3.connect(app.config["DATABASE_PATH"])
    assert db.execute("SELECT COUNT(*) FROM scan_indicators WHERE scan_id=?", (sid,)).fetchone()[0] >= 1
    admin_client.delete(f"/api/scans/{sid}", headers={"X-Requested-With": "TrojanScan-AI"})
    assert db.execute("SELECT COUNT(*) FROM scan_indicators WHERE scan_id=?", (sid,)).fetchone()[0] == 0


def test_json_and_pdf_reports(admin_client):
    sid = upload(admin_client, "agent.exe", benign_pe()).get_json()["id"]
    r = admin_client.get(f"/api/scans/{sid}/report.json")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    body = r.get_json()
    assert body["scan"]["id"] == sid and body["generated_by"] == ADMIN["username"] and "not a production" in body["notice"]
    pdf = admin_client.get(f"/api/scans/{sid}/report.pdf")
    assert pdf.status_code == 200 and pdf.mimetype == "application/pdf" and pdf.data[:5] == b"%PDF-"
    assert admin_client.get("/api/scans/999/report.pdf").status_code == 404


def test_report_never_contains_file_bytes(admin_client):
    marker = b"UNIQUE-FILE-CONTENT-MARKER-1234567890"
    sid = upload(admin_client, "notes.txt", b"hello\n" + marker).get_json()["id"]
    body = admin_client.get(f"/api/scans/{sid}/report.json").data
    assert marker.lower() not in body.lower()


def test_csv_export_guards_formula_injection(admin_client):
    upload(admin_client, "=cmd.ps1", b"Write-Host 1")
    r = admin_client.get("/api/scans/export.csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "'=cmd.ps1" in r.data.decode() or "cmd.ps1" in r.data.decode()   # secure_filename may strip '='
    assert reports.csv_export([{"filename": "=HYPERLINK(1)", "id": 1}]).splitlines()[1].split(",")[2] == "'=HYPERLINK(1)"


def test_local_blocklist_confirms_malicious(make_app, tmp_path):
    data = benign_pe()
    blocklist = tmp_path / "blocklist.csv"
    blocklist.write_text("# comment\nsha256,name,source,added_on\n"
                         f"{hashlib.sha256(data).hexdigest()},Trojan.Test,CERT advisory,2026-10-01\nnot-a-hash,x,y,z\n",
                         encoding="utf-8")
    client = make_app(INTEL_LOCAL_HASH_FILE=str(blocklist)).test_client()
    register(client, **ADMIN)
    j = upload(client, "agent.exe", data).get_json()
    assert j["threat_intel"]["confirmed"] and j["prediction"] == "MALICIOUS" and j["risk_score"] >= 95
    assert j["threat_intel"]["matches"][0]["source"] == "local blocklist"
    assert client.get("/api/stats").get_json()["intel_hits"] == 1


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_virustotal_lookup_hash_only_and_cached(make_app, monkeypatch):
    calls = []

    def fake_urlopen(req, timeout):
        calls.append(req.full_url)
        assert req.data is None and timeout == 8              # GET by hash only; never uploads the file
        payload = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40, "suspicious": 1, "undetected": 20},
                                           "meaningful_name": "evil.exe"}}}
        return FakeResponse(json.dumps(payload).encode())
    monkeypatch.setattr("backend.threat_intel.urllib.request.urlopen", fake_urlopen)
    client = make_app(INTEL_VT_ENABLED=True, VT_API_KEY="test-key").test_client()
    register(client, **ADMIN)
    j = upload(client, "a.exe", benign_pe()).get_json()
    vt = j["threat_intel"]["matches"][0]
    assert vt["source"] == "VirusTotal" and vt["confirmed"] and "40 of 61" in vt["detail"]
    assert j["prediction"] == "MALICIOUS" and calls[0].endswith(j["sha256"])
    j2 = upload(client, "a.exe", benign_pe()).get_json()
    assert len(calls) == 1 and j2["threat_intel"]["matches"][0]["cached"] is True


def test_virustotal_failure_does_not_break_scan(make_app, monkeypatch):
    def quota(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, None)
    monkeypatch.setattr("backend.threat_intel.urllib.request.urlopen", quota)
    client = make_app(INTEL_VT_ENABLED=True, VT_API_KEY="test-key").test_client()
    register(client, **ADMIN)
    r = upload(client, "a.exe", benign_pe())
    assert r.status_code == 201
    assert r.get_json()["threat_intel"]["errors"] == ["VirusTotal: rate limit or quota exceeded"]
