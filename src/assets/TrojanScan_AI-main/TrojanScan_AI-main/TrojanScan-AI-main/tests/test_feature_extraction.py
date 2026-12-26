import pytest

from ml.feature_extraction import FEATURES, extract_features, network_indicators, shannon_entropy
from tests.pe_builder import benign_pe, packed_pe


def write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1000) == 0.0
    assert shannon_entropy(bytes(range(256)) * 16) == pytest.approx(8.0)


def test_benign_pe_features(tmp_path):
    feats, details = extract_features(write(tmp_path, "a.upload", benign_pe()), "agent.exe")
    assert list(feats) == FEATURES
    assert feats["is_pe"] == 1 and feats["num_sections"] == 2 and feats["num_exec_sections"] == 1
    assert feats["extension_mismatch"] == 0 and feats["entropy"] < 7
    assert details["pe_parsed"] and details["pe_info"]["entry_point_section"] == ".text"
    assert details["section_flags"]["wx_sections"] == []


def test_packed_pe_flags(tmp_path):
    feats, details = extract_features(write(tmp_path, "p.upload", packed_pe()), "update.exe")
    flags = details["section_flags"]
    assert feats["max_section_entropy"] > 7.5
    assert set(flags["packer_sections"]) == {"UPX0", "UPX1"} and "UPX1" in flags["wx_sections"]
    assert details["pe_info"]["entry_point_section"] == "UPX1"


def test_extension_mismatch_both_directions(tmp_path):
    f1, _ = extract_features(write(tmp_path, "x", benign_pe()), "notes.txt")
    f2, _ = extract_features(write(tmp_path, "y", b"just text"), "setup.exe")
    assert f1["extension_mismatch"] == 1 and f2["extension_mismatch"] == 1


def test_malformed_pe_records_error(tmp_path):
    feats, details = extract_features(write(tmp_path, "m", b"MZ" + b"\x00" * 200), "broken.exe")
    assert feats["is_pe"] == 0 and details["pe_error"] and not details["pe_parsed"]


def test_utf16_script_strings_detected(tmp_path):
    feats, details = extract_features(write(tmp_path, "s", "cmd.exe /c whoami".encode("utf-16")), "run.ps1")
    assert "cmd.exe /c" in details["suspicious_strings"] and feats["suspicious_string_count"] == 1


def test_network_indicators_filter_noise():
    text = ("http://203.0.113.7/a https://evil.example.org:8080/p 10.20.0.5 version 6.0.0.0 oid 2.5.29.14 "
            "http://ocsp.digicert.com0a http://crl.microsoft.com/x 999.1.1.1")
    urls, ips = network_indicators(text)
    assert urls == ["http://203.0.113.7/a", "https://evil.example.org:8080/p"]
    assert ips == ["10.20.0.5", "203.0.113.7"]


def test_unreadable_file_raises(tmp_path):
    with pytest.raises(ValueError):
        extract_features(str(tmp_path / "missing.upload"), "x.exe")
    with pytest.raises(ValueError):
        extract_features(write(tmp_path, "e", b""), "x.exe")
