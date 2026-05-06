import pytest

from pan_hunter.detector import (
    CARD_PATTERNS,
    Detection,
    detect_in_line,
    luhn_check,
    mask_pan,
)


# ---------------------------------------------------------------------------
# luhn_check
# ---------------------------------------------------------------------------

LUHN_VALID = [
    "4111111111111111",   # Visa 16
    "4012888888881881",   # Visa 16
    "4222222222222",      # Visa 13
    "5105105105105100",   # Mastercard
    "378282246310005",    # Amex
    "371449635398431",    # Amex
    "6011111111111117",   # Discover
    "3566002020360505",   # JCB
]

LUHN_INVALID = [
    "4111111111111112",   # Visa shape, bad check digit
    "5105105105105101",   # MC shape, bad check digit
    "371449635398432",    # Amex shape, bad check digit
    "6011111111111118",   # Discover shape, bad check digit
    "1234567890123456",   # random digits
    "0000000000000001",   # near-zero, bad check digit
]


@pytest.mark.parametrize("number", LUHN_VALID)
def test_luhn_valid(number):
    assert luhn_check(number) is True


@pytest.mark.parametrize("number", LUHN_INVALID)
def test_luhn_invalid(number):
    assert luhn_check(number) is False


def test_luhn_single_zero():
    assert luhn_check("0") is True


def test_luhn_ignores_nothing_extra():
    # luhn_check operates on a clean digit string
    assert luhn_check("4111111111111111") is True


# ---------------------------------------------------------------------------
# mask_pan
# ---------------------------------------------------------------------------

def test_mask_pan_16_digits():
    assert mask_pan("4111111111111111") == "411111******1111"


def test_mask_pan_15_digits():
    assert mask_pan("371449635398431") == "371449*****8431"


def test_mask_pan_13_digits():
    assert mask_pan("4222222222222") == "422222***2222"


def test_mask_pan_preserves_first6_last4():
    pan = "6011111111111117"
    masked = mask_pan(pan)
    assert masked[:6] == pan[:6]
    assert masked[-4:] == pan[-4:]
    assert all(c == "*" for c in masked[6:-4])


# ---------------------------------------------------------------------------
# detect_in_line — network classification
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pan,expected_network", [
    ("4111111111111111", "Visa"),
    ("4222222222222",    "Visa"),
    ("5105105105105100", "Mastercard"),
    ("378282246310005",  "Amex"),
    ("371449635398431",  "Amex"),
    ("6011111111111117", "Discover"),
    ("3566002020360505", "JCB"),
])
def test_detect_network(pan, expected_network):
    results = detect_in_line(pan)
    assert len(results) == 1
    raw, network = results[0]
    assert raw == pan
    assert network == expected_network


def test_detect_multiple_pans_in_line():
    line = "card1=4111111111111111 card2=378282246310005"
    results = detect_in_line(line)
    pans = {r[0] for r in results}
    assert "4111111111111111" in pans
    assert "378282246310005" in pans


def test_detect_no_pans():
    assert detect_in_line("no card numbers here 1234 5678") == []


def test_detect_deduplicates():
    line = "4111111111111111 4111111111111111"
    results = detect_in_line(line)
    assert len(results) == 1


def test_detect_ignores_longer_run():
    # A 17-digit string starting with 4 should NOT match Visa
    results = detect_in_line("41111111111111119")
    assert results == []


def test_detect_ignores_shorter_run():
    results = detect_in_line("411111111111")  # only 12 digits
    assert results == []


# ---------------------------------------------------------------------------
# Pattern-level smoke tests per network
# ---------------------------------------------------------------------------

def test_visa_13_digit_pattern():
    assert CARD_PATTERNS["Visa"].search("4222222222222") is not None


def test_visa_16_digit_pattern():
    assert CARD_PATTERNS["Visa"].search("4111111111111111") is not None


def test_mastercard_51_prefix():
    assert CARD_PATTERNS["Mastercard"].search("5105105105105100") is not None


def test_amex_37_prefix():
    assert CARD_PATTERNS["Amex"].search("378282246310005") is not None


def test_discover_6011_prefix():
    assert CARD_PATTERNS["Discover"].search("6011111111111117") is not None


def test_jcb_35_prefix():
    assert CARD_PATTERNS["JCB"].search("3566002020360505") is not None
