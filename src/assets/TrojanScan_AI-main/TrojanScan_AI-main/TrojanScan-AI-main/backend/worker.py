"""Isolated static-analysis worker.

Parsing untrusted files is the riskiest step, so it runs in a separate short-lived process:
    python -m backend.worker <stored_path> <sanitised_name> <mode>
It prints one JSON object to stdout. The parent enforces a timeout and kills the process if needed.
The file is only read; nothing in it is ever executed."""
import json
import os
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.static_analysis import scan_text_rules  # noqa: E402
from ml.feature_extraction import extract_features  # noqa: E402


def run(path, name, mode):
    features, details, text = extract_features(path, name, return_text=True)
    return {"features": features, "details": details, "text_matches": scan_text_rules(text, mode)}


def _limit_resources():
    try:
        import resource  # POSIX only; on Windows the parent's timeout and the upload size cap apply
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    except (ImportError, ValueError, OSError):
        pass


def main(argv):
    if len(argv) != 3:
        print(json.dumps({"ok": False, "error": "usage: worker <path> <name> <mode>"}))
        return 2
    _limit_resources()
    try:
        out = {"ok": True, **run(*argv)}
    except ValueError as e:
        out = {"ok": False, "error": str(e)}
    except Exception as e:  # never leak tracebacks or paths to the caller
        out = {"ok": False, "error": f"internal analysis error ({type(e).__name__})"}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
