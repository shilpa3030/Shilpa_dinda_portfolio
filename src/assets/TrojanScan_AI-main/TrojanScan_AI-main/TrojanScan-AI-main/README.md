# TrojanScan-AI — AI-Powered Malware Detection for Critical Power Infrastructure

**Intelligent Malware Detection. Stronger Power Infrastructure.**

TrojanScan-AI is a defensive **static-analysis** web application for checking software used in the power sector (SCADA tools, HES/MDMS agents, billing utilities, maintenance scripts) before it is deployed. A file is uploaded, inspected without ever being executed, scored by a layered rule engine plus a calibrated machine-learning model, and returned as an explainable report with a 0–100 risk score and one of three verdicts: **Likely Safe**, **Suspicious** or **Likely Malicious**.

> TrojanScan-AI is a decision-support tool for analysts. It cannot guarantee detection of new (zero-day) malware, and its verdicts are not a certification that software is safe. Do not connect it to live SCADA, HES, MDMS or billing production systems.

---

## Contents
1. [Features](#features)
2. [Architecture](#architecture)
3. [Quick start (Windows / VS Code)](#quick-start-windows--vs-code)
4. [Configuration](#configuration)
5. [How detection works](#how-detection-works)
6. [Machine-learning model and dataset](#machine-learning-model-and-dataset)
7. [API reference](#api-reference)
8. [Testing](#testing)
9. [Security and responsible use](#security-and-responsible-use)
10. [Troubleshooting](#troubleshooting)
11. [Limitations and future work](#limitations-and-future-work)

---

## Features
- **Safe upload pipeline** – extension allow-list *and* magic-byte signature check, streamed save with size cap, random server-side file name outside the web root, SHA-256/SHA-1/MD5, deletion after analysis.
- **Isolated analysis worker** – parsing runs in a separate Python process with a timeout (and a memory limit on Linux/macOS); at most two analyses run concurrently.
- **Layered detection** – 40 documented static rules (PE structure, imports, packing, scripts, LOLBins, ransomware/credential-theft markers, ICS context) + calibrated Random Forest + optional hash-based threat intelligence.
- **Explainable risk score** – every point of the score can be traced to an indicator or the model's contribution; per-category caps prevent double counting.
- **Web UI** – landing page, login/register, dashboard, scan, results, history, threat insights, reports, model performance, settings & help. Light/dark mode, responsive, keyboard accessible.
- **Reports** – per-scan PDF and JSON, CSV export of history (spreadsheet-formula-injection safe).
- **Accounts and roles** – `admin`, `analyst` (can scan), `viewer` (read-only). The first registered account becomes admin.
- **Operations** – `/api/health`, JSON structured logs with request IDs, environment-based config, versioned DB migrations, rate limiting, security headers.

## Architecture
```
Browser SPA (frontend/: ES modules, SVG charts, no CDN)
        │  fetch / XHR  (session cookie + X-Requested-With header)
        ▼
Flask app factory (backend/app_factory.py)
  ├─ security.py      CSRF guard, rate limiter, security headers, JSON errors
  ├─ auth.py          /api/auth/*, /api/admin/*  (scrypt hashes, RBAC)
  └─ routes.py        /api/scan, /api/scans, reports, stats, insights, model, health
        │
        ▼
analyzer.py ── file_validation.py (name, signature, streamed save, hashes)
        │
        ├─ worker.py (subprocess) ── ml/feature_extraction.py + static_analysis.py text rules
        ├─ static_analysis.py   indicators + capped heuristic score
        ├─ ml_inference.py      verified model load, schema check, calibrated probabilities
        ├─ threat_intel.py      local blocklist, optional VirusTotal hash lookup (cached)
        └─ risk.py              final score, verdict, reasons, recommendations, limitations
        │
        ▼
database.py (SQLite + migrations) ── reports.py (PDF / JSON / CSV)
```

### Project structure
```
TrojanScan-AI/
├── app.py                    # entry point: python app.py
├── manage.py                 # CLI: init-db, create-user, model-status
├── requirements.txt / requirements-dev.txt / pyproject.toml / .env.example
├── backend/                  # Flask application (see architecture above)
├── ml/
│   ├── feature_extraction.py # 11 model features + PE/script details
│   ├── train_model.py        # cleaning, split, calibrated RF, model card
│   ├── dataset.csv           # SYNTHETIC demo dataset
│   ├── dataset.meta.json     # dataset documentation
│   ├── model.pkl             # trained model bundle
│   └── model_card.json       # metrics, hash, versions
├── data/threat_intel/known_bad_hashes.csv
├── frontend/                 # index.html, css/style.css, js/{app,api,ui,charts}.js, js/pages/*
├── tests/                    # pytest suite (synthetic PE builder, no real malware)
├── database/                 # SQLite database (created on first run)
└── instance/                 # secret key + temporary uploads (created on first run)
```

## Quick start (Windows / VS Code)
Open the folder in VS Code, then in the PowerShell terminal:

```powershell
cd "C:\Rohit Files\PowerGuard"
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements-dev.txt

copy .env.example .env                # optional - defaults work without it
python -m ml.train_model              # only needed if model status is not "ready" (see below)
python manage.py init-db              # optional - also happens automatically on start
python app.py
```

Open <http://127.0.0.1:5000>, click **Create account** – the first account becomes the administrator – and scan a file.

In VS Code, select the interpreter `.venv\Scripts\python.exe` (*Python: Select Interpreter*) and use the **Run and Debug** panel: *TrojanScan-AI: run server*, *run tests* or *retrain model*.

Useful commands:
```powershell
python manage.py model-status                     # is the model loadable?
python manage.py create-user ops.lead --role admin  # prompts for the password
python -m pytest                                  # run the test suite
```

The model file is tied to the scikit-learn version that produced it (recorded in `ml/model_card.json`). If you install a different scikit-learn version, the app refuses to load the model (status `incompatible`) and falls back to rule-only scoring until you run `python -m ml.train_model`.

## Configuration
All settings come from environment variables or a `.env` file in the project root (see [`.env.example`](.env.example)). Important ones:

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_KEY` | auto-generated | Session signing key (stored in `instance/secret_key` if unset) |
| `MAX_UPLOAD_MB` | 20 | Upload size limit |
| `ANALYSIS_TIMEOUT_SECONDS` | 30 | Worker timeout |
| `ISOLATED_WORKER` | true | Run parsing in a subprocess |
| `MODEL_WEIGHT` | 0.4 | Share of the final score from the ML model |
| `ALLOW_REGISTRATION` / `DEFAULT_ROLE` | true / analyst | Self-registration policy |
| `RATE_LIMIT_SCANS_PER_MINUTE` / `RATE_LIMIT_LOGIN_PER_MINUTE` | 10 / 10 | Per-user / per-IP limits (0 disables) |
| `INTEL_VT_ENABLED` / `VT_API_KEY` | false / empty | Optional VirusTotal hash lookup |
| `KEEP_UPLOADS` | false | Keep samples after analysis |
| `SESSION_COOKIE_SECURE` | false | Set true behind HTTPS |

## How detection works
**Supported input** (anything else is refused with HTTP 415 and a clear message):

| Mode | Extensions | Analysis |
|---|---|---|
| PE | exe, dll, sys, ocx, scr, cpl, drv, efi (and any file that starts with a valid PE header) | PE structure, sections, imports, strings + ML model |
| Script | ps1, psm1, bat, cmd, vbs, js, py, sh, hta | Script rules (obfuscation, download cradles, tampering…) |
| Text | txt, log, csv, ini, cfg, conf, xml, json, bin, dat | Text rules + disguised-executable check |

Archives, PDFs, Office documents, installers (MSI), Java archives, ELF and Mach-O binaries are refused: they need dedicated analysers which are not implemented, and accepting them would produce misleading "safe" results.

**Scoring**
1. **Heuristic score H (0–100)** – each indicator has a documented weight; weights are summed per category and each category is capped (e.g. packing ≤ 30, injection ≤ 30), so the same evidence cannot be counted twice.
2. **Model score M (0–100)** – `100 × (P(malicious) + 0.5 × P(suspicious))` from the calibrated model; PE files only.
3. **Final score** – `F = 0.6 × H + 0.4 × M` (or `F = H` when the model is unavailable or not applicable).
4. **Verdict** – < 30 Likely Safe, 30–69 Suspicious, ≥ 70 Likely Malicious, with guard rails:
   - a confirmed threat-intel match raises the score to at least 95;
   - any high/critical indicator keeps the file at least Suspicious;
   - *Likely Malicious* requires strong static evidence (H ≥ 50), a confirmed intel match, or a model trained on real data with M ≥ 80 — the bundled synthetic-data model alone can never produce it.
5. **Assessment confidence** (low/medium/high) reflects agreement between evidence sources, not a probability of correctness.

The full rule catalogue is visible in the UI (**Threat Insights**) and via `GET /api/insights`.

## Machine-learning model and dataset
- `ml/train_model.py` deduplicates rows, removes label conflicts and invalid values, trains on PE rows only, uses a stratified 80/20 split (no test rows are used for fitting or calibration), a `class_weight="balanced"` Random Forest (200 trees) wrapped in sigmoid calibration (5-fold), and writes `ml/model_card.json` with precision/recall/F1, confusion matrix, false-positive/false-negative rates, log-loss, Brier score, latency and feature importance.
- The model file's SHA-256 is stored in the card and verified before loading; the scikit-learn version and feature list must match too. Otherwise the app runs in rule-only mode and says so.
- **The bundled `ml/dataset.csv` is synthetic demonstration data** (documented in `ml/dataset.meta.json`). The current model's held-out metrics (accuracy 0.997, malicious false-positive rate 0.5 %, false-negative rate 0 %, 294 test rows) only show the pipeline works on that synthetic data; **they say nothing about real-world detection quality.** The UI and reports flag this.
- To use real data: build a CSV with the 11 columns in `ml/feature_extraction.FEATURES` plus `label` (`SAFE`/`SUSPICIOUS`/`MALICIOUS`) by running `extract_features()` over an authorised, labelled corpus, update `dataset.meta.json` (set `"synthetic": false`), then run `python -m ml.train_model --dataset your.csv --meta your.meta.json`.

## API reference
All endpoints are under `/api` and return JSON. Errors look like `{"error": "...", "code": "...", "request_id": "..."}`. Everything except `/api/health` requires a session; state-changing requests (POST/PATCH/DELETE) must send the header `X-Requested-With: TrojanScan-AI`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/health` | public | Status, version, model state, DB state |
| POST | `/auth/register` · `/auth/login` · `/auth/logout` | – | Account/session (`{"username","password"}`) |
| GET | `/auth/me` | – | Current user, registration state |
| POST | `/auth/password` | any | Change password |
| GET/POST | `/admin/users` | admin | List / create users |
| PATCH | `/admin/users/<id>` | admin | Change role or disable (`{"role"}`, `{"active"}`) |
| GET | `/config` | any | Limits, supported types, intel/model settings (no secrets) |
| POST | `/scan` | admin, analyst | Multipart field `file` → full report (201) |
| GET | `/scans` | any | History. Query: `q`, `label`, `risk` (low/medium/high), `date_from`, `date_to` (YYYY-MM-DD), `sort` (scan_time/risk_score/filename/file_size), `order`, `limit`, `offset`. Total in `X-Total-Count` |
| GET | `/scans/<id>` | any | Stored report |
| DELETE | `/scans/<id>` | admin | Delete scan |
| GET | `/scans/<id>/report.json` · `/report.pdf` | any | Downloadable report |
| GET | `/scans/export.csv` | any | History export (same filters as `/scans`) |
| GET | `/stats?days=14` | any | Dashboard totals, trend, formats, recent scans |
| GET | `/insights` | any | Top indicators, categories, rule catalogue |
| GET | `/model` | any | Model status, model card, runtime stats |

Status codes: 400 invalid input, 401 not logged in, 403 forbidden/CSRF, 404 not found, 409 duplicate user, 413 too large, 415 unsupported type, 422 analysis failed/timed out, 429 rate limited, 500 server error.

Example with `curl.exe` in PowerShell:
```powershell
$h = "X-Requested-With: TrojanScan-AI"
curl.exe -c jar.txt -H $h -H "Content-Type: application/json" -d '{\"username\":\"ops.lead\",\"password\":\"Long-Password-1\"}' http://127.0.0.1:5000/api/auth/login
curl.exe -b jar.txt -H $h -F "file=@C:\path\to\tool.exe" http://127.0.0.1:5000/api/scan
curl.exe -b jar.txt "http://127.0.0.1:5000/api/scans?label=MALICIOUS&sort=risk_score&order=desc"
curl.exe -b jar.txt -o report.pdf http://127.0.0.1:5000/api/scans/1/report.pdf
```

## Testing
```powershell
python -m pytest
```
111 tests cover file validation and signatures, feature extraction (including malformed and packed PE files built synthetically in `tests/pe_builder.py`), every rule family, risk-score formula and guard rails, model loading/tampering/version mismatch/schema validation, upload API errors (empty, oversized, unsupported, missing), worker isolation and timeout, filters/sorting/pagination, RBAC, rate limiting, migrations from an earlier database, PDF/JSON/CSV reports and threat intel (VirusTotal is mocked). No real malware is used or executed.

## Security and responsible use
- Uploaded files are **never executed**; they are parsed as bytes in a separate process, stored under a random name in `instance/uploads` (not web-accessible) and deleted after analysis.
- Run TrojanScan-AI on an isolated analyst workstation or VM, never on operational OT/SCADA hosts. Do not point it at live SCADA, HES, MDMS or billing systems.
- Threat intel sends **only the SHA-256 hash** and only when `INTEL_VT_ENABLED=true`. Never upload confidential power-sector software to third-party services without explicit authorisation.
- Secrets live in environment variables / `.env` (git-ignored). Logs contain no secrets, file contents or internal paths.
- Antivirus software may quarantine samples while they are being analysed; use a dedicated, approved analysis folder if your policy allows.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Model status `incompatible` or `unavailable` | `python -m ml.train_model` inside the `.venv` |
| Model status `integrity_failed` | `model.pkl` and `model_card.json` don't match – retrain |
| "Cannot read file" error | Antivirus probably quarantined the upload; check its history |
| 415 Unsupported | The format is deliberately not analysed (see the supported-input table) |
| 429 Too many requests | Wait a minute or raise `RATE_LIMIT_*` in `.env` |
| Forgot admin password | `python manage.py create-user newadmin --role admin` |
| `Activate.ps1` blocked | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |

## Limitations and future work
**Limitations:** static analysis only (no sandbox/behavioural analysis); the bundled model is trained on synthetic data; legitimate system DLLs that import injection-capable APIs (e.g. `kernel32.dll`) can be marked Suspicious; packed legitimate software raises scores; no Authenticode signature *verification* (only presence is detected); archive, PDF, Office, MSI and non-Windows binaries are not analysed; the in-memory rate limiter is per process; SQLite suits a single-node deployment.

**Future work:** train on an authorised real corpus (e.g. EMBER-style features), YARA rule support, Authenticode verification, archive/Office/PDF analysers, ICS-specific project-file parsers, PostgreSQL + Redis-backed rate limiting, Docker deployment, SSO/LDAP, scheduled re-scans when intel updates.
