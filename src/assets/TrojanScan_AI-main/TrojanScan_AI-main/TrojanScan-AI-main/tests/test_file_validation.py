import hashlib
import io
import os

import pytest

from backend import file_validation as fv
from backend.security import ApiError
from tests.pe_builder import benign_pe


class FakeUpload:
    def __init__(self, data):
        self.stream = io.BytesIO(data)


def test_validate_name_strips_path_traversal():
    name, ext = fv.validate_name("../../windows/system32/evil.exe")
    assert "/" not in name and ".." not in name and name.endswith("evil.exe") and ext == "exe"


@pytest.mark.parametrize("raw", ["", None, "../..", "///"])
def test_validate_name_rejects_missing(raw):
    with pytest.raises(ApiError) as e:
        fv.validate_name(raw)
    assert e.value.status == 400


@pytest.mark.parametrize("raw", ["photo.jpg", "archive.zip", "report.pdf", "noextension"])
def test_validate_name_rejects_unsupported_extension(raw):
    with pytest.raises(ApiError) as e:
        fv.validate_name(raw)
    assert e.value.status == 415 and e.value.code == "unsupported_type"


@pytest.mark.parametrize("head,code", [
    (benign_pe()[:8192], "pe"), (b"MZ" + b"\x00" * 100, "mz"), (b"PK\x03\x04rest", "zip"), (b"%PDF-1.7", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1....", "ole"), (b"\x7fELF\x02\x01", "elf"), (b"Write-Host 'hi'\r\n", "text"),
    ("Write-Host 'hi'".encode("utf-16"), "text"), (bytes(range(256)) * 4, "unknown"), (b"", "empty"),
])
def test_detect_signature(head, code):
    assert fv.detect_signature(head)[0] == code


def test_analysis_mode_by_signature_not_extension():
    assert fv.analysis_mode("txt", "pe", "PE") == "pe"          # executable disguised as text is analysed as PE
    assert fv.analysis_mode("ps1", "text", "Text") == "script"
    assert fv.analysis_mode("log", "text", "Text") == "text"
    with pytest.raises(ApiError) as e:
        fv.analysis_mode("exe", "zip", "ZIP archive")             # ZIP named .exe is refused, not guessed
    assert e.value.status == 415 and "named as a Windows executable" in e.value.message


def test_save_upload_hashes_and_random_name(tmp_path):
    data = benign_pe()
    path, size, hashes, head = fv.save_upload(FakeUpload(data), str(tmp_path), 10 * 1024 * 1024)
    assert size == len(data) and head == data[:8192]
    assert hashes["sha256"] == hashlib.sha256(data).hexdigest() == fv.sha256_of(path)
    assert hashes["md5"] == hashlib.md5(data).hexdigest() and hashes["sha1"] == hashlib.sha1(data).hexdigest()
    assert path.endswith(".upload") and len(os.path.basename(path)) == 32 + len(".upload")


def test_save_upload_enforces_size_limit_and_cleans_up(tmp_path):
    with pytest.raises(ApiError) as e:
        fv.save_upload(FakeUpload(b"A" * 2000), str(tmp_path), 1000)
    assert e.value.status == 413
    assert list(tmp_path.iterdir()) == []


def test_save_upload_rejects_empty(tmp_path):
    with pytest.raises(ApiError) as e:
        fv.save_upload(FakeUpload(b""), str(tmp_path), 1000)
    assert e.value.status == 400 and e.value.code == "empty_file"
    assert list(tmp_path.iterdir()) == []
