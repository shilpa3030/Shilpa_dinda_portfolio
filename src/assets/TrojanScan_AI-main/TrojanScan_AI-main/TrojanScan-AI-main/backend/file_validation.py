"""Upload policy: filename sanitising, extension allow-list, magic-byte signature detection, safe storage, hashing.
The extension only decides whether an upload is *accepted*; the analysis mode is chosen from the file signature."""
import hashlib
import os
import struct
import uuid

from werkzeug.utils import secure_filename

from backend.config import APP_NAME
from backend.security import ApiError

PE_EXTS = {"exe", "dll", "sys", "ocx", "scr", "cpl", "drv", "efi"}
SCRIPT_EXTS = {"ps1", "psm1", "bat", "cmd", "vbs", "js", "py", "sh", "hta"}
TEXT_EXTS = {"txt", "log", "csv", "ini", "cfg", "conf", "xml", "json"}
GENERIC_EXTS = {"bin", "dat"}  # accepted, but analysed only if the signature is PE or text
ALLOWED_EXT = PE_EXTS | SCRIPT_EXTS | TEXT_EXTS | GENERIC_EXTS

# Recognised but not analysable by this engine -> rejected with an explicit message, never a guessed verdict.
UNSUPPORTED_SIGNATURES = [
    (b"PK\x03\x04", "zip", "ZIP archive / Office Open XML document"),
    (b"%PDF", "pdf", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE compound file (legacy Office document or MSI installer)"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"\x1f\x8b", "gzip", "GZIP archive"),
    (b"\x7fELF", "elf", "Linux ELF executable"),
    (b"\xcf\xfa\xed\xfe", "macho", "macOS Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "java", "Java class / Mach-O universal binary"),
]

SUPPORTED_SUMMARY = {
    "pe": sorted(PE_EXTS),
    "script": sorted(SCRIPT_EXTS),
    "text": sorted(TEXT_EXTS),
    "generic": sorted(GENERIC_EXTS),
    "unsupported_formats": [label for _, _, label in UNSUPPORTED_SIGNATURES],
}


def validate_name(raw_name):
    name = secure_filename(raw_name or "")  # strips directory parts, "..", and unsafe characters
    if not name:
        raise ApiError("Invalid or missing filename", 400, "invalid_filename")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXT:
        raise ApiError(f"Unsupported file type '.{ext}'. Supported: Windows executables "
                       f"({', '.join(sorted(PE_EXTS))}), scripts ({', '.join(sorted(SCRIPT_EXTS))}) "
                       f"and text files ({', '.join(sorted(TEXT_EXTS))}).", 415, "unsupported_type")
    return name, ext


def _is_pe(head):
    if len(head) < 64 or head[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    return e_lfanew + 4 <= len(head) and head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def _looks_text(head):
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True  # UTF-16 with BOM (common for PowerShell scripts)
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start >= len(head) - 4:  # multi-byte character cut by the sample boundary
            return True
    printable = sum(32 <= b < 127 or b in (9, 10, 13) or b >= 160 for b in head)
    return printable / max(len(head), 1) > 0.95


def detect_signature(head):
    """Return (format_code, human_label) from the first bytes of a file."""
    if head[:2] == b"MZ":
        return ("pe", "Windows PE executable") if _is_pe(head) else ("mz", "MZ/DOS executable (no valid PE header)")
    for magic, code, label in UNSUPPORTED_SIGNATURES:
        if head.startswith(magic):
            return code, label
    if not head:
        return "empty", "Empty file"
    if _looks_text(head):
        return "text", "Text / script"
    return "unknown", "Unrecognised binary data"


def analysis_mode(ext, fmt, label):
    """Decide how a file is analysed. Raises ApiError(415) for formats the engine cannot genuinely analyse."""
    if fmt in ("pe", "mz"):
        return "pe"
    if fmt == "text":
        return "script" if ext in SCRIPT_EXTS else "text"
    claimed = " (named as a Windows executable)" if ext in PE_EXTS else ""
    raise ApiError(f"Detected format: {label}{claimed}. {APP_NAME} currently analyses Windows PE executables "
                   f"and script/text files only, so no verdict was produced for this file.", 415, "unsupported_format")


def save_upload(file_storage, upload_dir, max_bytes):
    """Stream the upload to a random, non-executable name, enforcing the size limit while writing.
    Returns (stored_path, size, hashes, head_bytes)."""
    os.makedirs(upload_dir, exist_ok=True)
    stored = os.path.join(upload_dir, uuid.uuid4().hex + ".upload")
    hashers = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size, head = 0, b""
    try:
        with open(stored, "wb") as out:
            while True:
                chunk = file_storage.stream.read(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise ApiError(f"File too large (max {max_bytes // (1024 * 1024)} MB)", 413, "file_too_large")
                if len(head) < 8192:
                    head += chunk[:8192 - len(head)]
                for h in hashers.values():
                    h.update(chunk)
                out.write(chunk)
    except Exception:
        remove_quietly(stored)
        raise
    if size == 0:
        remove_quietly(stored)
        raise ApiError("Uploaded file is empty", 400, "empty_file")
    return stored, size, {k: h.hexdigest() for k, h in hashers.items()}, head


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def remove_quietly(path):
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass
