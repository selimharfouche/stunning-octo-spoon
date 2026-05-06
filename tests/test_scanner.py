import shutil
import tempfile
from pathlib import Path

import pytest

from pan_hunter.scanner import (
    MAX_FILE_SIZE,
    ALLOWED_EXTENSIONS,
    get_files,
    redact_file,
    scan_file,
    should_scan,
)


FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# should_scan
# ---------------------------------------------------------------------------

def test_should_scan_txt(tmp_path):
    f = tmp_path / "test.txt"
    f.write_text("hello")
    assert should_scan(f) is True


def test_should_scan_no_extension(tmp_path):
    f = tmp_path / "datafile"
    f.write_text("hello")
    assert should_scan(f) is True


def test_should_scan_rejects_binary_extension(tmp_path):
    f = tmp_path / "image.png"
    f.write_bytes(b"\x89PNG\r\n")
    assert should_scan(f) is False


def test_should_scan_rejects_oversized(tmp_path):
    f = tmp_path / "big.txt"
    # Write exactly MAX_FILE_SIZE + 1 bytes
    f.write_bytes(b"x" * (MAX_FILE_SIZE + 1))
    assert should_scan(f) is False


def test_should_scan_accepts_max_size_boundary(tmp_path):
    f = tmp_path / "edge.txt"
    f.write_bytes(b"x" * MAX_FILE_SIZE)
    assert should_scan(f) is True


def test_should_scan_rejects_directory(tmp_path):
    assert should_scan(tmp_path) is False


# ---------------------------------------------------------------------------
# scan_file — fixture-based
# ---------------------------------------------------------------------------

def test_scan_valid_pans_file():
    detections = scan_file(FIXTURES / "valid_pans.txt")
    pans = {d.raw_pan for d in detections}
    assert "4111111111111111" in pans
    assert "378282246310005" in pans
    assert "6011111111111117" in pans
    # All detections from this file should be Luhn-valid
    for d in detections:
        assert d.luhn_valid, f"Expected {d.raw_pan} to pass Luhn"


def test_scan_invalid_pans_file():
    detections = scan_file(FIXTURES / "invalid_pans.txt")
    # The bad-Luhn numbers should be detected but marked invalid
    invalid = {d.raw_pan for d in detections if not d.luhn_valid}
    assert "4111111111111112" in invalid
    # No valid PAN shapes in this file
    valid_pans = [d for d in detections if d.luhn_valid]
    assert valid_pans == []


def test_scan_mixed_csv():
    detections = scan_file(FIXTURES / "mixed.csv")
    valid = [d for d in detections if d.luhn_valid]
    invalid = [d for d in detections if not d.luhn_valid]
    assert len(valid) >= 5   # 5 real test card numbers in mixed.csv
    assert len(invalid) >= 1  # at least the bad-Luhn and random rows


def test_scan_line_numbers():
    detections = scan_file(FIXTURES / "valid_pans.txt")
    # All line numbers should be positive
    assert all(d.line_number >= 1 for d in detections)


def test_scan_masked_pan_format():
    detections = scan_file(FIXTURES / "valid_pans.txt")
    for d in detections:
        assert d.raw_pan[:6] == d.masked_pan[:6]
        assert d.raw_pan[-4:] == d.masked_pan[-4:]
        assert all(c == "*" for c in d.masked_pan[6:-4])


def test_scan_empty_file(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("")
    assert scan_file(f) == []


def test_scan_file_no_pans(tmp_path):
    f = tmp_path / "clean.txt"
    f.write_text("No card numbers here. Just text. 1234 5678.")
    assert scan_file(f) == []


def test_scan_latin1_fallback(tmp_path):
    f = tmp_path / "latin1.txt"
    # Write a file with a valid PAN and a latin-1 character (é = 0xe9)
    content = "caf\xe9 4111111111111111 end"
    f.write_bytes(content.encode("latin-1"))
    detections = scan_file(f)
    assert any(d.raw_pan == "4111111111111111" for d in detections)


# ---------------------------------------------------------------------------
# get_files
# ---------------------------------------------------------------------------

def test_get_files_single_file():
    files = list(get_files(FIXTURES / "valid_pans.txt"))
    assert len(files) == 1


def test_get_files_directory_recursive():
    files = list(get_files(FIXTURES, recursive=True))
    names = {f.name for f in files}
    assert "valid_pans.txt" in names
    assert "mixed.csv" in names


def test_get_files_directory_nonrecursive(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    (tmp_path / "top.txt").write_text("a")
    (sub / "nested.txt").write_text("b")
    files = list(get_files(tmp_path, recursive=False))
    names = {f.name for f in files}
    assert "top.txt" in names
    assert "nested.txt" not in names


def test_get_files_skips_unsupported(tmp_path):
    (tmp_path / "file.txt").write_text("ok")
    (tmp_path / "image.jpg").write_bytes(b"\xff\xd8")
    files = list(get_files(tmp_path))
    assert all(f.suffix != ".jpg" for f in files)


# ---------------------------------------------------------------------------
# redact_file
# ---------------------------------------------------------------------------

def test_redact_replaces_luhn_valid(tmp_path):
    f = tmp_path / "secret.txt"
    f.write_text("card: 4111111111111111 end")

    from pan_hunter.detector import Detection
    d = Detection(
        file_path=str(f),
        line_number=1,
        raw_pan="4111111111111111",
        masked_pan="411111******1111",
        network="Visa",
        luhn_valid=True,
    )
    redact_file(f, [d])
    assert f.read_text() == "card: 411111******1111 end"


def test_redact_skips_luhn_invalid(tmp_path):
    f = tmp_path / "data.txt"
    original = "4111111111111112"
    f.write_text(original)

    from pan_hunter.detector import Detection
    d = Detection(
        file_path=str(f),
        line_number=1,
        raw_pan="4111111111111112",
        masked_pan="411111******1112",
        network="Visa",
        luhn_valid=False,
    )
    redact_file(f, [d])
    assert f.read_text() == original  # unchanged


def test_redact_no_detections_noop(tmp_path):
    f = tmp_path / "clean.txt"
    f.write_text("nothing to redact")
    redact_file(f, [])
    assert f.read_text() == "nothing to redact"
