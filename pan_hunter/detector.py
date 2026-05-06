import re
from dataclasses import dataclass

# Card network regex patterns — all use (?<!\d) / (?!\d) to avoid matching
# substrings inside longer digit runs.
CARD_PATTERNS: dict[str, re.Pattern[str]] = {
    # Visa: 13-digit (4 + 12) or 16-digit (4 + 15)
    "Visa": re.compile(r"(?<!\d)4\d{12}(?:\d{3})?(?!\d)"),
    # Mastercard: 51–55 prefix (16 digits) or 2221–2720 IIN range (16 digits)
    "Mastercard": re.compile(
        r"(?<!\d)(?:"
        r"5[1-5]\d{14}"
        r"|222[1-9]\d{12}"
        r"|22[3-9]\d{13}"
        r"|2[3-6]\d{14}"
        r"|27[01]\d{13}"
        r"|2720\d{12}"
        r")(?!\d)"
    ),
    # Amex: 34xx or 37xx, 15 digits total
    "Amex": re.compile(r"(?<!\d)3[47]\d{13}(?!\d)"),
    # Discover: 6011, 65xx, 644–649, 622xxx — all 16 digits
    "Discover": re.compile(
        r"(?<!\d)(?:"
        r"6011\d{12}"
        r"|65\d{14}"
        r"|64[4-9]\d{13}"
        r"|622\d{13}"
        r")(?!\d)"
    ),
    # JCB: 3528–3589, 16 digits
    "JCB": re.compile(r"(?<!\d)35(?:2[89]|[3-8]\d)\d{12}(?!\d)"),
}


@dataclass
class Detection:
    file_path: str
    line_number: int
    raw_pan: str
    masked_pan: str
    network: str
    luhn_valid: bool


def luhn_check(number: str) -> bool:
    """Return True if *number* (digits only) satisfies the Luhn algorithm."""
    digits = [int(d) for d in number]
    digits.reverse()
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask_pan(pan: str) -> str:
    """Return PAN with first 6 and last 4 digits visible, middle starred."""
    return pan[:6] + "*" * (len(pan) - 10) + pan[-4:]


def detect_in_line(line: str) -> list[tuple[str, str]]:
    """Return (raw_pan, network) pairs found in *line*, de-duplicated."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for network, pattern in CARD_PATTERNS.items():
        for match in pattern.finditer(line):
            pan = match.group()
            if pan not in seen:
                seen.add(pan)
                results.append((pan, network))
    return results
