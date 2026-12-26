"""Optional threat intelligence. Only the file HASH is ever sent to an external service - never the file.

Sources:
  * Local blocklist CSV (offline, authoritative for your organisation): data/threat_intel/known_bad_hashes.csv
  * VirusTotal v3 hash lookup (disabled by default; needs INTEL_VT_ENABLED=true and VT_API_KEY)
Results record their source and retrieval time, are cached in SQLite, and failures never stop a scan."""
import csv
import json
import os
import re
import threading
import urllib.error
import urllib.request
from datetime import datetime

from backend import database as db

HEX64 = re.compile(r"^[0-9a-f]{64}$")
_local_cache = {"path": None, "mtime": None, "entries": {}}
_local_lock = threading.Lock()


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_local_blocklist(path):
    if not path or not os.path.exists(path):
        return {}
    mtime = os.path.getmtime(path)
    with _local_lock:
        if _local_cache["path"] == path and _local_cache["mtime"] == mtime:
            return _local_cache["entries"]
        entries = {}
        with open(path, encoding="utf-8", newline="") as fh:
            rows = csv.DictReader(line for line in fh if line.strip() and not line.lstrip().startswith("#"))
            for row in rows:
                sha = (row.get("sha256") or "").strip().lower()
                if HEX64.match(sha):
                    entries[sha] = {"name": (row.get("name") or "").strip()[:120],
                                    "source": (row.get("source") or "local list").strip()[:120],
                                    "added_on": (row.get("added_on") or "").strip()[:20]}
        _local_cache.update(path=path, mtime=mtime, entries=entries)
        return entries


def _virustotal(sha256, cfg):
    cached = db.intel_cache_get(sha256, "virustotal", cfg["INTEL_CACHE_HOURS"])
    if cached:
        return cached
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha256}",
                                 headers={"x-apikey": cfg["VT_API_KEY"], "accept": "application/json"})
    result = {"source": "VirusTotal", "retrieved_at": _now(), "found": False}
    try:
        with urllib.request.urlopen(req, timeout=cfg["INTEL_TIMEOUT_SECONDS"]) as resp:
            attrs = json.loads(resp.read().decode("utf-8")).get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        result.update(found=True, malicious=int(stats.get("malicious", 0)), suspicious=int(stats.get("suspicious", 0)),
                      total=int(sum(v for v in stats.values() if isinstance(v, int))),
                      name=str(attrs.get("meaningful_name", ""))[:120],
                      link=f"https://www.virustotal.com/gui/file/{sha256}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["found"] = False
        else:
            reason = {401: "invalid API key", 403: "access denied", 429: "rate limit or quota exceeded"}.get(
                e.code, f"HTTP {e.code}")
            return {"source": "VirusTotal", "error": reason, "retrieved_at": _now()}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return {"source": "VirusTotal", "error": f"unavailable ({type(e).__name__})", "retrieved_at": _now()}
    db.intel_cache_put(sha256, "virustotal", result)
    return result


def lookup(sha256, cfg):
    sha256 = sha256.lower()
    out = {"checked_sources": [], "matches": [], "confirmed": False, "errors": [], "external_lookups": False}
    local_path = cfg.get("INTEL_LOCAL_HASH_FILE")
    if local_path and os.path.exists(local_path):
        out["checked_sources"].append("local blocklist")
        try:
            hit = load_local_blocklist(local_path).get(sha256)
        except (OSError, csv.Error) as e:
            hit = None
            out["errors"].append(f"local blocklist unreadable ({type(e).__name__})")
        if hit:
            out["matches"].append({"source": "local blocklist", "type": "confirmed", "confirmed": True,
                                   "detail": f"{hit['name'] or 'known malicious file'} (listed by {hit['source']})",
                                   "retrieved_at": datetime.fromtimestamp(os.path.getmtime(local_path))
                                   .strftime("%Y-%m-%d %H:%M:%S")})
    if cfg.get("INTEL_VT_ENABLED") and cfg.get("VT_API_KEY"):
        out["checked_sources"].append("VirusTotal (hash only)")
        out["external_lookups"] = True
        vt = _virustotal(sha256, cfg)
        if vt.get("error"):
            out["errors"].append(f"VirusTotal: {vt['error']}")
        elif vt.get("found"):
            confirmed = vt["malicious"] >= cfg["VT_MALICIOUS_THRESHOLD"]
            out["matches"].append({
                "source": "VirusTotal", "type": "multi-engine reputation", "confirmed": confirmed,
                "detail": f"{vt['malicious']} of {vt['total']} engines flag this hash as malicious"
                          + (f" ({vt['name']})" if vt.get("name") else ""),
                "link": vt.get("link"), "retrieved_at": vt["retrieved_at"], "cached": vt.get("cached", False)})
    out["confirmed"] = any(m["confirmed"] for m in out["matches"])
    return out
