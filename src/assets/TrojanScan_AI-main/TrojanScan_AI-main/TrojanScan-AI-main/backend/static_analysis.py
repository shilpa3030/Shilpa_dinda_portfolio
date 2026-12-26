"""Rule-based static analysis. Every indicator is evidence, not proof.

Weights are expert heuristics (not statistically fitted). To avoid double-counting correlated evidence,
indicator weights are summed per category and each category is capped; the heuristic score is the
capped sum, clamped to 0..100. Only stdlib imports: this module is also used inside the isolated worker."""
import re
import time

CATEGORY_CAPS = {
    "Packing & obfuscation": 30, "Script obfuscation": 25, "Process injection": 30, "Download & execute": 30,
    "Defense evasion": 30, "Ransomware behaviour": 40, "Credential theft": 40, "Remote access": 30,
    "Persistence": 20, "Spying": 20, "Anti-analysis": 10, "Masquerading": 30, "Malformed structure": 15,
    "Structure anomalies": 10, "Network": 10, "Script execution": 15, "Context": 0,
}

# (code, title, category, severity, weight, pattern, description, modes)
TEXT_RULES = [
    ("ps_encoded_command", "PowerShell encoded command", "Script obfuscation", "high", 25,
     r"-(?:enc|encodedcommand|ec)\s+[a-z0-9+/=]{16,}",
     "Base64-encoded PowerShell commands hide their content from reviewers and simple filters.", None),
    ("download_cradle", "Download-and-execute cradle", "Download & execute", "high", 30,
     r"(?:iex|invoke-expression)[\s(]+.{0,80}(?:downloadstring|downloadfile|invoke-webrequest|net\.webclient)"
     r"|(?:downloadstring|net\.webclient|invoke-webrequest).{0,120}(?:\biex\b|invoke-expression)",
     "Fetches remote code and executes it in memory - a common malware loader pattern.", None),
    ("certutil_abuse", "certutil used to download/decode", "Download & execute", "high", 20,
     r"certutil(?:\.exe)?\s+.{0,40}(?:-urlcache|-decode|-decodehex)",
     "certutil is a signed Windows tool frequently abused to download or decode payloads.", None),
    ("bitsadmin_transfer", "bitsadmin file transfer", "Download & execute", "medium", 15,
     r"bitsadmin(?:\.exe)?\s+.{0,40}/transfer", "BITS transfers can fetch payloads while evading proxies.", None),
    ("lolbin_remote_script", "Remote script via mshta/regsvr32", "Download & execute", "high", 25,
     r"regsvr32(?:\.exe)?\s+.{0,60}/i:\s*https?://|mshta(?:\.exe)?\s+(?:https?|vbscript|javascript):",
     "Signed Windows binaries used to run remote scripts (living-off-the-land technique).", None),
    ("defender_tamper", "Attempts to weaken Microsoft Defender", "Defense evasion", "high", 30,
     r"set-mppreference\s+.{0,60}-disable|add-mppreference\s+.{0,40}-exclusion|disableantispyware",
     "Disabling or excluding antivirus scanning is rarely needed by legitimate software.", None),
    ("hidden_window", "Hidden PowerShell window", "Defense evasion", "medium", 15,
     r"-w(?:indowstyle)?\s+hidden", "Running scripts with a hidden window conceals activity from the user.", None),
    ("execution_policy_bypass", "Execution policy bypass", "Defense evasion", "low", 8,
     r"-ex(?:ecutionpolicy)?\s+bypass", "Bypasses PowerShell execution policy; also used by some admin tooling.", None),
    ("shadow_copy_delete", "Backup / shadow copy deletion", "Ransomware behaviour", "critical", 35,
     r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.{0,40}recoveryenabled\s+no"
     r"|wbadmin\s+delete\s+catalog", "Deleting recovery data is a hallmark of ransomware.", None),
    ("ransom_note", "Ransom note text", "Ransomware behaviour", "critical", 35,
     r"your (?:important )?files (?:have been|are) encrypted|decrypt(?:ion)? key.{0,60}bitcoin|send .{0,30}bitcoin",
     "Text typical of ransom notes demanding payment for decryption.", None),
    ("credential_tools", "Credential-theft tooling", "Credential theft", "critical", 35,
     r"mimikatz|sekurlsa::|lsadump::|procdump.{0,40}lsass|comsvcs\.dll.{0,20}minidump",
     "References to tools or techniques that dump Windows credentials.", None),
    ("reverse_shell", "Reverse shell pattern", "Remote access", "high", 30,
     r"/dev/tcp/\d|\bnc(?:\.exe)?\s+-e\s|bash\s+-i\s+>&|socket\.socket\(.{0,200}subprocess"
     r"|new-object\s+system\.net\.sockets\.tcpclient",
     "Connects a command shell to a remote host, giving an attacker interactive control.", None),
    ("run_key_persistence", "Autorun registry key reference", "Persistence", "medium", 10,
     r"software\\microsoft\\windows\\currentversion\\run(?:once)?\b",
     "Run keys start programs at logon; used by installers and by malware for persistence.", None),
    ("scheduled_task_create", "Scheduled task creation", "Persistence", "medium", 10,
     r"schtasks(?:\.exe)?\s+/create", "Scheduled tasks provide persistence; legitimate updaters also use them.", None),
    ("wscript_exec", "WScript.Shell command execution", "Script execution", "medium", 15,
     r"wscript\.shell.{0,200}\.(?:run|exec)\b", "Script spawns system commands through WScript.Shell.", None),
    ("char_obfuscation", "Character-code obfuscation", "Script obfuscation", "medium", 12,
     r"(?:\[char\]\s*\d+\s*[+,]\s*){8,}|(?:chr\(\d+\)\s*[&+]\s*){8,}|string\.fromcharcode\([\d,\s]{30,}\)",
     "Builds strings from character codes to hide commands.", None),
    ("js_eval_obfuscation", "Obfuscated eval()", "Script obfuscation", "medium", 15,
     r"eval\s*\(\s*(?:unescape|atob|function\s*\(p,a,c,k,e)", "Evaluates decoded or packed code at runtime.", None),
    ("long_base64_blob", "Large embedded Base64 blob", "Script obfuscation", "low", 8,
     r"[a-z0-9+/]{400,}={0,2}", "Long encoded blobs can hide embedded payloads.", {"script", "text"}),
    ("keylogger_terms", "Keylogger references", "Spying", "medium", 10,
     r"\bkeylog(?:ger|ging)?\b", "Mentions of keylogging functionality.", None),
    ("ics_protocols", "Industrial protocol references", "Context", "info", 0,
     r"\b(?:modbus|dnp3|iec[\s-]?60870|iec[\s-]?104\b|iec[\s-]?61850|opc[\s-]?(?:ua|da)|s7comm|profinet|bacnet)\b",
     "Expected in legitimate SCADA/OT software; review carefully when combined with other indicators "
     "(ICS malware such as Industroyer abused IEC-104).", None),
]
_COMPILED = [(r, re.compile(r[5])) for r in TEXT_RULES]

INJECTION_APIS = {"virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex",
                  "ntcreatethreadex", "queueuserapc", "setthreadcontext", "ntunmapviewofsection", "zwunmapviewofsection"}
HOOK_APIS = {"setwindowshookexa", "setwindowshookexw"}
KEYSTATE_APIS = {"getasynckeystate", "getkeyboardstate"}
ANTI_DEBUG_APIS = {"checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa",
                   "ntsetinformationthread"}
DOWNLOAD_APIS = {"urldownloadtofilea", "urldownloadtofilew", "urldownloadtocachefilea", "urldownloadtocachefilew"}
DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "csv"}
EXEC_EXTS = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "hta", "dll", "cpl"}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def scan_text_rules(text, mode):
    """Run text rules over lowercased file text. Returns [{code, evidence}] with short, sanitised evidence."""
    matches = []
    for rule, rx in _COMPILED:
        if rule[7] and mode not in rule[7]:
            continue
        m = rx.search(text)
        if m:
            snippet = re.sub(r"[^\x20-\x7e]", ".", m.group(0))[:80]
            matches.append({"code": rule[0], "evidence": snippet})
    return matches


def _ind(code, title, category, severity, weight, description, evidence=""):
    return {"code": code, "title": title, "category": category, "severity": severity, "weight": weight,
            "description": description, "evidence": evidence}


def _pe_indicators(f, d, now=None):
    out, flags, info = [], d.get("section_flags", {}), d.get("pe_info", {})
    apis = set(d.get("api_names", []))
    if f["entropy"] > 7.2:
        out.append(_ind("pe_high_entropy", "High overall entropy", "Packing & obfuscation", "medium", 15,
                        "Data close to random suggests compression or encryption (packing).", f"entropy {f['entropy']}"))
    if f["max_section_entropy"] > 7.0:
        out.append(_ind("pe_section_entropy", "High-entropy section", "Packing & obfuscation", "medium", 15,
                        "A PE section with near-random content often holds a packed payload.",
                        f"max section entropy {f['max_section_entropy']}"))
    if f["num_exec_sections"] > 0 and f["num_imports"] < 10:
        out.append(_ind("pe_few_imports", "Very few imports", "Packing & obfuscation", "low", 10,
                        "Packed programs resolve APIs at runtime and import very little.", f"{f['num_imports']} imports"))
    if flags.get("wx_sections"):
        out.append(_ind("pe_wx_section", "Writable + executable section", "Packing & obfuscation", "high", 20,
                        "Sections that are both writable and executable allow self-modifying code.",
                        ", ".join(flags["wx_sections"][:5])))
    if flags.get("packer_sections"):
        out.append(_ind("pe_packer_section", "Known packer section names", "Packing & obfuscation", "medium", 15,
                        "Section names of common packers (UPX, MPRESS, VMProtect...). Packers are also used by "
                        "legitimate vendors.", ", ".join(flags["packer_sections"][:5])))
    ep = info.get("entry_point_section")
    if info.get("entry_point") and (ep is None or ep.lower() not in
                                    {".text", "code", ".code", "text", ".itext", "init", "page"}):
        out.append(_ind("pe_entry_unusual", "Entry point outside the code section", "Packing & obfuscation",
                        "medium", 15, "Execution starting outside .text is typical of packers and file infectors.",
                        f"entry point in {ep or 'no section'}"))
    if flags.get("virtual_gap_sections"):
        out.append(_ind("pe_virtual_gap", "Empty section reserved for unpacking", "Packing & obfuscation", "medium",
                        10, "A section with no file data but large memory size is filled at runtime.",
                        ", ".join(flags["virtual_gap_sections"][:5])))
    if f["num_exec_sections"] > 3:
        out.append(_ind("pe_many_exec_sections", "Many executable sections", "Structure anomalies", "low", 8,
                        "Unusual number of executable sections.", f"{f['num_exec_sections']} executable sections"))
    ts = info.get("timestamp")
    now = now or time.time()
    if ts is not None and (ts == 0 or ts > now + 86400):
        out.append(_ind("pe_timestamp_anomaly", "Anomalous compile timestamp", "Structure anomalies", "low", 5,
                        "Zeroed or future timestamps can indicate tampering (reproducible builds also do this).",
                        f"timestamp {ts}"))
    inj = sorted(apis & INJECTION_APIS)
    if len(inj) >= 3:
        out.append(_ind("api_injection_combo", "Process-injection API combination", "Process injection", "high", 30,
                        "Imports that together allow writing and running code inside other processes.", ", ".join(inj)))
    elif inj:
        out.append(_ind("api_process_manipulation", "Process-manipulation APIs", "Process injection", "low", 8,
                        "APIs that can modify other processes; also used by debuggers and security tools.",
                        ", ".join(inj)))
    if apis & HOOK_APIS and apis & KEYSTATE_APIS:
        out.append(_ind("api_keylogging", "Keyboard hooking APIs", "Spying", "medium", 20,
                        "Global hooks combined with key-state polling are typical of keyloggers.",
                        ", ".join(sorted(apis & (HOOK_APIS | KEYSTATE_APIS)))))
    anti = sorted(apis & ANTI_DEBUG_APIS)
    if len(anti) >= 2:
        out.append(_ind("api_anti_debug", "Anti-debugging APIs", "Anti-analysis", "low", 5,
                        "Checks for debuggers to resist analysis.", ", ".join(anti)))
    if apis & DOWNLOAD_APIS:
        out.append(_ind("api_download", "URL download API", "Download & execute", "medium", 15,
                        "Imports an API that downloads files from the internet.", ", ".join(sorted(apis & DOWNLOAD_APIS))))
    if "winexec" in apis:
        out.append(_ind("api_winexec", "Legacy WinExec command execution", "Download & execute", "low", 5,
                        "WinExec runs commands; rare in modern legitimate software.", "WinExec"))
    return out


def evaluate(mode, features, details, filename, text_matches):
    """Return indicator dicts (sorted, strongest first) from extracted evidence only."""
    out = []
    if mode == "pe":
        if details.get("pe_parsed"):
            out += _pe_indicators(features, details)
        else:
            out.append(_ind("pe_parse_error", "Malformed PE structure", "Malformed structure", "medium", 15,
                            "Has an MZ header but the PE structure could not be parsed (corrupted or crafted).",
                            details.get("pe_error") or "invalid PE header"))
    if features.get("extension_mismatch"):
        claimed = details.get("extension") or "none"
        actual = "Windows executable" if mode == "pe" else "non-executable content"
        out.append(_ind("extension_mismatch", "Extension does not match content", "Masquerading", "high", 25,
                        "The file name claims one type while the file signature shows another.",
                        f".{claimed} file containing {actual}"))
    parts = filename.lower().split(".")
    if len(parts) >= 3 and parts[-2] in DOC_EXTS and parts[-1] in EXEC_EXTS:
        out.append(_ind("double_extension", "Deceptive double extension", "Masquerading", "high", 20,
                        "Names like 'invoice.pdf.exe' trick users into running executables.", filename))
    urls, ips = details.get("urls", []), details.get("ips", [])
    if len(urls) + len(ips) > 5:
        out.append(_ind("many_network_refs", "Many embedded URLs/IP addresses", "Network", "low", 5,
                        "Numerous network endpoints embedded in the file.", f"{len(urls)} URLs, {len(ips)} IPs"))
    raw_ip_urls = [u for u in urls if re.match(r"https?://\d{1,3}(?:\.\d{1,3}){3}", u)]
    if raw_ip_urls:
        out.append(_ind("raw_ip_url", "URL pointing to a raw IP address", "Network", "medium", 10,
                        "Malware often contacts servers by IP to avoid DNS-based blocking.", raw_ip_urls[0][:80]))
    rules = {r[0]: r for r in TEXT_RULES}
    for m in text_matches:
        r = rules.get(m["code"])
        if r:
            out.append(_ind(r[0], r[1], r[2], r[3], r[4], r[6], m.get("evidence", "")))
    out.sort(key=lambda i: (-i["weight"], -SEVERITY_ORDER[i["severity"]], i["code"]))
    return out


def heuristic_score(indicators):
    per_cat = {}
    for i in indicators:
        per_cat[i["category"]] = per_cat.get(i["category"], 0) + i["weight"]
    capped = {c: min(w, CATEGORY_CAPS.get(c, 20)) for c, w in per_cat.items()}
    return min(100.0, float(sum(capped.values()))), capped


def rules_catalog():
    """Static description of every rule, for the documentation / insights page."""
    pe = [("pe_high_entropy", "High overall entropy", "Packing & obfuscation", "medium", 15),
          ("pe_section_entropy", "High-entropy section", "Packing & obfuscation", "medium", 15),
          ("pe_few_imports", "Very few imports", "Packing & obfuscation", "low", 10),
          ("pe_wx_section", "Writable + executable section", "Packing & obfuscation", "high", 20),
          ("pe_packer_section", "Known packer section names", "Packing & obfuscation", "medium", 15),
          ("pe_entry_unusual", "Entry point outside the code section", "Packing & obfuscation", "medium", 15),
          ("pe_virtual_gap", "Empty section reserved for unpacking", "Packing & obfuscation", "medium", 10),
          ("pe_many_exec_sections", "Many executable sections", "Structure anomalies", "low", 8),
          ("pe_timestamp_anomaly", "Anomalous compile timestamp", "Structure anomalies", "low", 5),
          ("pe_parse_error", "Malformed PE structure", "Malformed structure", "medium", 15),
          ("api_injection_combo", "Process-injection API combination", "Process injection", "high", 30),
          ("api_process_manipulation", "Process-manipulation APIs", "Process injection", "low", 8),
          ("api_keylogging", "Keyboard hooking APIs", "Spying", "medium", 20),
          ("api_anti_debug", "Anti-debugging APIs", "Anti-analysis", "low", 5),
          ("api_download", "URL download API", "Download & execute", "medium", 15),
          ("api_winexec", "Legacy WinExec command execution", "Download & execute", "low", 5),
          ("extension_mismatch", "Extension does not match content", "Masquerading", "high", 25),
          ("double_extension", "Deceptive double extension", "Masquerading", "high", 20),
          ("many_network_refs", "Many embedded URLs/IP addresses", "Network", "low", 5),
          ("raw_ip_url", "URL pointing to a raw IP address", "Network", "medium", 10)]
    rows = [dict(zip(("code", "title", "category", "severity", "weight"), r)) for r in pe]
    rows += [dict(zip(("code", "title", "category", "severity", "weight"), r[:5])) for r in TEXT_RULES]
    return {"rules": rows, "category_caps": CATEGORY_CAPS}
