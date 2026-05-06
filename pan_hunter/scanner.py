from __future__ import annotations

from pathlib import Path
from typing import Iterator, Optional

from .detector import Detection, detect_in_line, luhn_check, mask_pan

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({
    ".txt", ".log", ".csv", ".json", ".xml", ".sql",
    ".py", ".js", ".env", ".conf", ".yaml", ".yml", ".html", "",
})

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB


def should_scan(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return False
    except OSError:
        return False
    return path.suffix.lower() in ALLOWED_EXTENSIONS


def _read_lines(file_path: Path) -> Optional[list[str]]:
    """Return lines from *file_path* trying UTF-8 then latin-1; None on failure."""
    for encoding in ("utf-8", "latin-1"):
        try:
            return file_path.read_text(encoding=encoding, errors="strict").splitlines()
        except UnicodeDecodeError:
            continue
        except OSError:
            return None
    return None


def scan_file(file_path: Path) -> list[Detection]:
    lines = _read_lines(file_path)
    if lines is None:
        return []

    detections: list[Detection] = []
    for line_num, line in enumerate(lines, start=1):
        for raw_pan, network in detect_in_line(line):
            detections.append(Detection(
                file_path=str(file_path),
                line_number=line_num,
                raw_pan=raw_pan,
                masked_pan=mask_pan(raw_pan),
                network=network,
                luhn_valid=luhn_check(raw_pan),
            ))
    return detections


def get_files(path: Path, recursive: bool = True) -> Iterator[Path]:
    if path.is_file():
        if should_scan(path):
            yield path
        return
    glob = "**/*" if recursive else "*"
    for candidate in path.glob(glob):
        if should_scan(candidate):
            yield candidate


def redact_file(file_path: Path, detections: list[Detection]) -> None:
    """Replace Luhn-valid raw PANs in *file_path* with their masked forms."""
    valid = [d for d in detections if d.luhn_valid]
    if not valid:
        return

    for encoding in ("utf-8", "latin-1"):
        try:
            content = file_path.read_text(encoding=encoding, errors="strict")
            break
        except (UnicodeDecodeError, OSError):
            continue
    else:
        return

    for d in valid:
        content = content.replace(d.raw_pan, d.masked_pan)

    file_path.write_text(content, encoding="utf-8")
