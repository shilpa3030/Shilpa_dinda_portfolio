"""Static feature extraction. Files are only READ as bytes - never executed.
The SAME function produces the training-data columns (FEATURES) and the live-scan features.
Only stdlib + pefile are imported here so the isolated analysis worker starts quickly."""
import math
import os
import re
from collections import Counter

try:
    import pefile  # optional: used for PE header parsing
except ImportError:
    pefile = None

# Order matters: the model is trained and queried with exactly this column order.
FEATURES = ["file_size", "entropy", "is_pe", "num_sections", "num_exec_sections",
            "max_section_entropy", "num_imports", "num_exports",
            "suspicious_string_count", "url_ip_count", "extension_mismatch"]

# Keywords commonly found in malicious binaries/scripts (detection indicators only)
SUSPICIOUS_STRINGS = ["virtualalloc", "writeprocessmemory", "createremotethread", "setwindowshookex",
                      "getasynckeystate", "powershell -enc", "cmd.exe /c", "regsetvalue", "urldownloadtofile",
                      "winexec", "shellexecute", "isdebuggerpresent", "keylog", "mimikatz", "ransom",
                      "base64_decode", "eval(", "wscript.shell", "schtasks", "netsh"]

PE_EXTS = {"exe", "dll", "sys", "ocx", "scr", "cpl", "drv", "efi"}

URL_RE = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9\-]+\.)+[a-z]{2,24}(?![a-z.\-]))"
                    r"(?::\d{1,5})?(?:/[a-z0-9._~%!$&()*+,;=:@/?#\-]{0,150})?")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
# Hosts that appear in nearly every signed binary (certificate revocation/OCSP, XML schemas); not counted as indicators.
NOISE_HOSTS = ("microsoft.com", "windowsupdate.com", "digicert.com", "verisign.com", "symcd.com", "symcb.com",
               "sectigo.com", "comodoca.com", "usertrust.com", "globalsign.com", "globalsign.net", "thawte.com",
               "entrust.net", "godaddy.com", "letsencrypt.org", "w3.org", "xmlsoap.org", "openssl.org")

MAX_DETAIL_ITEMS = 500
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
STANDARD_SECTIONS = {".text", ".data", ".rdata", ".idata", ".edata", ".pdata", ".rsrc", ".reloc", ".bss",
                     ".tls", ".crt", ".didat", ".gfids", ".00cfg", ".xdata", "code", "data", ".code", "init",
                     "page", ".orpc", ".sdata", ".srdata", ".text$mn", ".retplne", ".voltbl", "fothk", ".fptable"}
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".nsp0", ".nsp1", ".petite", ".themida",
                   ".vmp0", ".vmp1", ".mpress1", ".mpress2", "pec2", ".packed", ".enigma1", ".enigma2"}


def shannon_entropy(data: bytes) -> float:
    """0 (uniform/empty) .. 8 (random/encrypted/packed)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def searchable_text(data: bytes) -> str:
    """Lowercased text view used for string/rule matching. For binaries, a NUL-stripped copy is appended
    so UTF-16LE strings (common in Windows executables) are matched too."""
    if data[:2] == b"MZ":
        return data.decode("latin-1").lower() + "\n" + data.replace(b"\x00", b"").decode("latin-1").lower()
    return decode_text(data).lower()


def _plausible_ip(octets):
    a, b, c, d = (int(x) for x in octets)
    if max(a, b, c, d) > 255 or a in (0, 127, 255) or d in (0, 255):
        return False  # invalid, loopback/broadcast, or "6.0.0.0"-style version strings
    return not (a in (1, 2) and b < 40)  # ASN.1 OIDs from certificates (e.g. 2.5.29.14, 1.3.6.1)


def network_indicators(text: str):
    urls = sorted({m.group(0) for m in URL_RE.finditer(text)
                   if not m.group(1).endswith(NOISE_HOSTS)})
    ips = sorted({m.group(0) for m in IP_RE.finditer(text) if _plausible_ip(m.groups())})
    return urls, ips


def _pe_details(pe, data):
    info = {"machine": hex(pe.FILE_HEADER.Machine), "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
            "subsystem": getattr(pe.OPTIONAL_HEADER, "Subsystem", None),
            "is_64bit": pe.OPTIONAL_HEADER.Magic == 0x20b}
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sections, ep_section, last_end = [], None, 0
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        ch = s.Characteristics
        sec = {"name": name, "entropy": round(s.get_entropy(), 3), "executable": bool(ch & IMAGE_SCN_MEM_EXECUTE),
               "writable": bool(ch & IMAGE_SCN_MEM_WRITE), "size": s.SizeOfRawData, "virtual_size": s.Misc_VirtualSize}
        sections.append(sec)
        if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            ep_section = name
        last_end = max(last_end, s.PointerToRawData + s.SizeOfRawData)
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else None
    signature_size = sec_dir.Size if sec_dir else 0
    overlay = max(0, len(data) - last_end - (signature_size if sec_dir and sec_dir.VirtualAddress >= last_end else 0))
    info.update(entry_point=ep, entry_point_section=ep_section, signature_present=signature_size > 0,
                overlay_size=overlay, has_tls=hasattr(pe, "DIRECTORY_ENTRY_TLS"))
    try:
        info["imphash"] = pe.get_imphash() or None
    except Exception:
        info["imphash"] = None
    imports, api_names = [], set()
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = e.dll.decode("latin-1", errors="replace")
        for imp in e.imports:
            fn = imp.name.decode("latin-1", errors="replace") if imp.name else f"ordinal_{imp.ordinal}"
            imports.append(f"{dll}:{fn}")
            api_names.add(fn.lower())
    exports = [sym.name.decode("latin-1", errors="replace") if sym.name else "ordinal"
               for sym in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])]
    return info, sections, imports, exports, api_names


def extract_features(path: str, original_name: str = "", return_text: bool = False):
    """Returns (features_dict, details_dict), plus the searchable text when return_text=True.
    Raises ValueError for unreadable files."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise ValueError(f"Cannot read file: {e.strerror or 'I/O error'}")
    if not data:
        raise ValueError("File is empty")

    ext = original_name.rsplit(".", 1)[-1].lower() if "." in original_name else ""
    has_mz = data[:2] == b"MZ"
    text = searchable_text(data)
    found = sorted({s for s in SUSPICIOUS_STRINGS if s in text})
    urls, ips = network_indicators(text)

    feats = dict.fromkeys(FEATURES, 0)
    feats.update(file_size=len(data), entropy=round(shannon_entropy(data), 4),
                 suspicious_string_count=len(found), url_ip_count=len(urls) + len(ips),
                 extension_mismatch=int((ext in PE_EXTS) != has_mz))
    details = {"extension": ext, "suspicious_strings": found, "urls": urls[:50], "ips": ips[:50],
               "sections": [], "imports": [], "exports": [], "api_names": [], "pe_parsed": False,
               "pe_error": None, "pe_info": {}}

    if has_mz and pefile:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[d] for d in (
                "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_TLS")])
            info, secs, imports, exports, api_names = _pe_details(pe, data)
            feats["is_pe"] = 1
            feats.update(num_sections=len(secs), num_exec_sections=sum(s["executable"] for s in secs),
                         max_section_entropy=max([s["entropy"] for s in secs], default=0),
                         num_imports=len(imports), num_exports=len(exports))
            details.update(pe_parsed=True, pe_info=info, sections=secs[:64], imports=imports[:MAX_DETAIL_ITEMS],
                           exports=exports[:MAX_DETAIL_ITEMS], api_names=sorted(api_names))
            details["section_flags"] = {
                "wx_sections": [s["name"] for s in secs if s["executable"] and s["writable"]],
                "packer_sections": [s["name"] for s in secs if s["name"].lower() in PACKER_SECTIONS],
                "nonstandard_sections": [s["name"] for s in secs
                                         if s["name"].lower() not in STANDARD_SECTIONS | PACKER_SECTIONS],
                "virtual_gap_sections": [s["name"] for s in secs if s["size"] == 0 and s["virtual_size"] > 65536],
            }
        except Exception as e:  # corrupted / malformed PE
            details["pe_error"] = type(e).__name__ + ": " + str(e)[:120]
    return (feats, details, text) if return_text else (feats, details)
