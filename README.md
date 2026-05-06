# pan-hunter

A CLI tool that scans files and directories for exposed **Primary Account Numbers (PANs)** — credit and debit card numbers. It uses network-specific regex patterns combined with the **Luhn algorithm** to eliminate false positives, and produces rich terminal output, JSON, or CSV reports.

## PCI DSS Relevance

PCI DSS **Requirement 3** mandates that stored cardholder data must be protected. A core sub-requirement is that PANs must be rendered unreadable at rest (via strong encryption, truncation, hashing, or tokenisation). `pan-hunter` supports this requirement by:

- **Discovery** — scanning code repos, log files, exports, and configuration files for accidentally stored PANs before they are flagged in a QSA audit.
- **Remediation** — the `--redact` flag replaces discovered PANs with their masked equivalents (`XXXXXX******XXXX`) directly in source files.
- **Evidence collection** — JSON and CSV export modes produce artefacts suitable for audit documentation.

> **Note:** `pan-hunter` detects PANs in plaintext. Encrypted or tokenised values will not be matched by design. Run it against unencrypted data stores, backups, and source repositories.

---

## Installation

```bash
cd pan-hunter
pip install .
```

For development (includes pytest):

```bash
pip install ".[dev]"
```

---

## Usage

```
pan-hunter [OPTIONS] PATH
```

| Argument / Option | Description |
|---|---|
| `PATH` | File or directory to scan |
| `--output`, `-o` | Output format: `terminal` (default), `json`, `csv` |
| `--recursive / --no-recursive` | Recurse into subdirectories (default: recursive) |
| `--redact` | Rewrite files, replacing Luhn-valid PANs with masked forms |
| `--luhn-only` | Report only PANs that pass Luhn validation |

---

## Examples

### Scan a directory, display rich table

```bash
pan-hunter /var/log/app/
```

```
╭──────────────────────┬──────┬──────────────────────┬────────────┬───────╮
│ File                 │ Line │ Masked PAN           │ Network    │ Luhn  │
├──────────────────────┼──────┼──────────────────────┼────────────┼───────┤
│ /var/log/app/api.log │  142 │ 411111******1111     │ Visa       │ ✓     │
│ /var/log/app/api.log │  389 │ 378282*****0005      │ Amex       │ ✓     │
│ exports/batch.csv    │    5 │ 601111******1117     │ Discover   │ ✓     │
╰──────────────────────┴──────┴──────────────────────┴────────────┴───────╯
╭─────────────── Scan Summary ───────────────╮
│ Files scanned:  47                         │
│ PANs found:     3 (3 Luhn-valid, 0 invalid)│
│ By network:     Amex: 1  Discover: 1  Visa: 1 │
╰────────────────────────────────────────────╯
```

### Export to JSON

```bash
pan-hunter /path/to/data --output json > results.json
```

```json
{
  "scan_summary": {
    "total_files_scanned": 47,
    "total_pans_found": 3,
    "luhn_valid": 3,
    "by_network": {"Amex": 1, "Discover": 1, "Visa": 1}
  },
  "detections": [
    {
      "file_path": "/var/log/app/api.log",
      "line_number": 142,
      "masked_pan": "411111******1111",
      "network": "Visa",
      "luhn_valid": true
    }
  ]
}
```

### Export to CSV

```bash
pan-hunter /path/to/data --output csv > results.csv
```

### Scan a single file

```bash
pan-hunter backup.sql --luhn-only
```

### Redact discovered PANs in place

```bash
pan-hunter /path/to/exports --redact
```

This replaces every Luhn-valid PAN in every scanned file with its masked form (`411111******1111`). **Back up your data before using `--redact`.**

### Scan without recursing into subdirectories

```bash
pan-hunter /path/to/dir --no-recursive
```

---

## Detected Card Networks

| Network | IIN / Prefix | Lengths |
|---|---|---|
| Visa | `4` | 13, 16 |
| Mastercard | `51–55`, `2221–2720` | 16 |
| Amex | `34`, `37` | 15 |
| Discover | `6011`, `65xx`, `644–649`, `622xxx` | 16 |
| JCB | `3528–3589` | 16 |

---

## Scanned File Types

`.txt` `.log` `.csv` `.json` `.xml` `.sql` `.py` `.js` `.env` `.conf` `.yaml` `.yml` `.html` and files with no extension.

Files larger than **50 MB** are skipped. Binary files (unrecognised extensions) are skipped. Encoding is handled by trying UTF-8 first, then falling back to latin-1.

> **Limitation:** PANs formatted with spaces or dashes (e.g. `4111 1111 1111 1111`) are not currently detected. Only contiguous digit sequences are matched.

---

## Running Tests

```bash
pytest tests/
```

---

## How the Luhn Algorithm Works

The Luhn algorithm is a simple checksum formula used by card networks to distinguish valid card numbers from mistyped or random digit sequences:

1. Starting from the rightmost digit, double every second digit.
2. If doubling produces a value greater than 9, subtract 9.
3. Sum all digits.
4. If the total is divisible by 10, the number is valid.

`pan-hunter` applies this check after regex matching, so only structurally plausible card numbers that also satisfy the checksum are flagged as `Luhn-valid`.
