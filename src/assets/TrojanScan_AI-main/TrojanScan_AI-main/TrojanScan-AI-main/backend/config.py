"""Environment-based configuration. Values come from real environment variables first,
then from an optional `.env` file in the project root, then from the defaults below."""
import os
import secrets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

APP_NAME = "TrojanScan-AI"
APP_TAGLINE = "Intelligent Malware Detection. Stronger Power Infrastructure."
APP_VERSION = "2.0.0"


def load_dotenv(path=os.path.join(ROOT, ".env")):
    """Minimal KEY=VALUE parser; never overrides variables already set in the environment."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _bool(name, default):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _path(name, default):
    value = os.environ.get(name) or default
    return value if os.path.isabs(value) else os.path.join(ROOT, value)


def _secret_key(instance_dir):
    """Use SECRET_KEY from the environment, otherwise a random key persisted in instance/."""
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    os.makedirs(instance_dir, exist_ok=True)
    key_file = os.path.join(instance_dir, "secret_key")
    if os.path.exists(key_file):
        with open(key_file, encoding="utf-8") as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


def _database_path():
    explicit = os.environ.get("DATABASE_PATH")
    if explicit:
        return _path("DATABASE_PATH", explicit)
    preferred = os.path.join(ROOT, "database", "trojanscan.db")
    # Keep an existing database from an earlier name so scan records are preserved.
    for older in ("sentinelarc.db", "powerguard.db"):
        path = os.path.join(ROOT, "database", older)
        if os.path.exists(path) and not os.path.exists(preferred):
            return path
    return preferred


def load_config(overrides=None):
    load_dotenv()
    instance_dir = _path("INSTANCE_DIR", "instance")
    cfg = {
        "APP_NAME": APP_NAME,
        "APP_TAGLINE": APP_TAGLINE,
        "APP_VERSION": APP_VERSION,
        "INSTANCE_DIR": instance_dir,
        "SECRET_KEY": _secret_key(instance_dir),
        "DATABASE_PATH": _database_path(),
        "UPLOAD_DIR": _path("UPLOAD_DIR", os.path.join("instance", "uploads")),
        "KEEP_UPLOADS": _bool("KEEP_UPLOADS", False),
        "MAX_UPLOAD_MB": _int("MAX_UPLOAD_MB", 20),
        "ANALYSIS_TIMEOUT_SECONDS": _int("ANALYSIS_TIMEOUT_SECONDS", 30),
        "ISOLATED_WORKER": _bool("ISOLATED_WORKER", True),
        "MODEL_PATH": _path("MODEL_PATH", os.path.join("ml", "model.pkl")),
        "MODEL_CARD_PATH": _path("MODEL_CARD_PATH", os.path.join("ml", "model_card.json")),
        "MODEL_WEIGHT": min(max(_float("MODEL_WEIGHT", 0.4), 0.0), 1.0),
        "ALLOW_REGISTRATION": _bool("ALLOW_REGISTRATION", True),
        "DEFAULT_ROLE": os.environ.get("DEFAULT_ROLE", "analyst"),
        "RATE_LIMIT_SCANS_PER_MINUTE": _int("RATE_LIMIT_SCANS_PER_MINUTE", 10),
        "RATE_LIMIT_LOGIN_PER_MINUTE": _int("RATE_LIMIT_LOGIN_PER_MINUTE", 10),
        "CORS_ORIGINS": [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()],
        "INTEL_LOCAL_HASH_FILE": _path("INTEL_LOCAL_HASH_FILE", os.path.join("data", "threat_intel", "known_bad_hashes.csv")),
        "INTEL_VT_ENABLED": _bool("INTEL_VT_ENABLED", False),
        "VT_API_KEY": os.environ.get("VT_API_KEY", ""),
        "VT_MALICIOUS_THRESHOLD": _int("VT_MALICIOUS_THRESHOLD", 5),
        "INTEL_TIMEOUT_SECONDS": _int("INTEL_TIMEOUT_SECONDS", 8),
        "INTEL_CACHE_HOURS": _int("INTEL_CACHE_HOURS", 24),
        "LOG_LEVEL": os.environ.get("LOG_LEVEL", "INFO").upper(),
        "LOG_FILE": os.environ.get("LOG_FILE", ""),
        "HOST": os.environ.get("HOST", "127.0.0.1"),
        "PORT": _int("PORT", 5000),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": _bool("SESSION_COOKIE_SECURE", False),
        "SESSION_LIFETIME_HOURS": _int("SESSION_LIFETIME_HOURS", 8),
    }
    cfg.update(overrides or {})
    cfg["MAX_UPLOAD_BYTES"] = cfg["MAX_UPLOAD_MB"] * 1024 * 1024
    cfg["MAX_CONTENT_LENGTH"] = cfg["MAX_UPLOAD_BYTES"] + 1024 * 1024
    return cfg
