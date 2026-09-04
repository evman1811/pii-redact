#!/usr/bin/env python3
"""Scrub sensitive text before sending to an AI, restore it after.

Usage (PowerShell):
  Get-Clipboard | python redact.py scrub   | Set-Clipboard   # before pasting into Claude/GPT
  Get-Clipboard | python redact.py unscrub | Set-Clipboard   # after pasting the reply back

Or with files:
  python redact.py scrub   < prompt.txt   > scrubbed.txt
  python redact.py unscrub < ai_reply.txt > reply.txt

Custom terms (your business/client names, product names, etc.) go one per
line in terms.txt next to this script. Regex catches emails, phone numbers,
money amounts, SSNs, and IP addresses automatically.

Mapping is stored in pii_map.json next to this script. It never gets sent
anywhere — it's the local key that lets `unscrub` turn placeholders back
into real values.

To encrypt pii_map.json at rest (AES via the `cryptography` package), set
PII_REDACT_PASSWORD before running:
  $env:PII_REDACT_PASSWORD = 'your passphrase'
Without it, the map is stored as plain JSON (today's default behavior).
"""
import base64
import json
import os
import re
import sys
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# PyInstaller onefile unpacks to a temp dir; __file__ would point there and
# lose all saved state between runs, so use the real .exe location instead.
HERE = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
TERMS_FILE = HERE / "terms.txt"
MAP_FILE = HERE / "pii_map.json"
SALT_FILE = HERE / "pii_map.salt"


def _get_fernet():
    password = os.environ.get("PII_REDACT_PASSWORD")
    if not password:
        return None
    if SALT_FILE.exists():
        salt = SALT_FILE.read_bytes()
    else:
        salt = os.urandom(16)
        SALT_FILE.write_bytes(salt)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000).derive(
        password.encode("utf-8")
    )
    return Fernet(base64.urlsafe_b64encode(key))

# tag -> (regex, region). Region "ANY" always applies; "US"/"UK" only apply
# when that region is selected (see scrub()'s `regions` argument).
PATTERNS = [
    ("EMAIL", r"[\w.+-]+@[\w-]+\.[\w.-]+", "ANY"),
    ("NI_NUMBER", r"\b(?i:[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D])\b", "UK"),
    ("UK_POSTCODE", r"\b(?i:[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2})\b", "UK"),
    ("UK_MOBILE", r"\b07\d{3}\s?\d{6}\b", "UK"),
    ("UK_PHONE", r"\b0\d{2,4}\s?\d{3,4}\s?\d{3,4}\b", "UK"),
    ("PHONE", r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", "US"),
    ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", "US"),
    ("IP", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "ANY"),
    ("AMOUNT", r"[$£€]\s?\d[\d,]*(?:\.\d+)?\s?[MKk]?\b", "ANY"),
]
REGIONS = {"US", "UK"}


class DecryptError(Exception):
    pass


def load_map():
    if not MAP_FILE.exists():
        return {}
    raw = MAP_FILE.read_bytes()
    fernet = _get_fernet()
    if fernet:
        try:
            raw = fernet.decrypt(raw)
        except Exception:
            raise DecryptError(
                "Can't decrypt pii_map.json — wrong password, or the file "
                "predates encryption. Delete pii_map.json (and pii_map.salt) to start fresh."
            )
    return json.loads(raw.decode("utf-8"))


def save_map(mapping):
    raw = json.dumps(mapping, indent=2).encode("utf-8")
    fernet = _get_fernet()
    if fernet:
        raw = fernet.encrypt(raw)
    MAP_FILE.write_bytes(raw)


def load_terms():
    if not TERMS_FILE.exists():
        return []
    return [line.strip() for line in TERMS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]


def scrub(text, mapping, regions=REGIONS):
    # reverse map (real value -> placeholder) built from existing mapping, kept stable across runs
    reverse = {v: k for k, v in mapping.items()}
    counters = {}
    for placeholder in mapping:
        tag = placeholder.strip("[]").rsplit("_", 1)[0]
        n = int(placeholder.strip("[]").rsplit("_", 1)[1])
        counters[tag] = max(counters.get(tag, 0), n)

    def next_placeholder(tag):
        counters[tag] = counters.get(tag, 0) + 1
        return f"[{tag}_{counters[tag]}]"

    def replace_value(tag, value):
        if value in reverse:
            return reverse[value]
        placeholder = next_placeholder(tag)
        mapping[placeholder] = value
        reverse[value] = placeholder
        return placeholder

    # custom terms first (longest first so substrings don't shadow full names)
    for term in sorted(load_terms(), key=len, reverse=True):
        if term in text:
            placeholder = replace_value("TERM", term)
            text = text.replace(term, placeholder)

    for tag, pattern, region in PATTERNS:
        if region != "ANY" and region not in regions:
            continue
        def sub(m, tag=tag):
            return replace_value(tag, m.group(0))
        text = re.sub(pattern, sub, text)

    return text


def unscrub(text, mapping):
    for placeholder, value in mapping.items():
        text = text.replace(placeholder, value)
    return text


def _selftest():
    mapping = {}
    original = "Contact john@acme.com or call 555-123-4567 about the $4,200 invoice."
    scrubbed = scrub(original, mapping)
    assert "john@acme.com" not in scrubbed
    assert "555-123-4567" not in scrubbed
    assert "$4,200" not in scrubbed
    restored = unscrub(scrubbed, mapping)
    assert restored == original, restored
    # same value scrubbed twice reuses the same placeholder
    scrubbed2 = scrub("Email again: john@acme.com", mapping)
    assert scrubbed2.count("[EMAIL_1]") == 1

    # UK payroll fields: NI number, postcode, mobile
    uk_mapping = {}
    uk_original = "Jane Doe, AB123456C, 12 High St, Leeds, LS1 4DY, mobile 07911 123456."
    uk_scrubbed = scrub(uk_original, uk_mapping)
    assert "AB123456C" not in uk_scrubbed
    assert "LS1 4DY" not in uk_scrubbed
    assert "07911 123456" not in uk_scrubbed
    assert unscrub(uk_scrubbed, uk_mapping) == uk_original

    # encrypted round-trip
    raw = json.dumps(mapping).encode("utf-8")
    os.environ["PII_REDACT_PASSWORD"] = "test-pass-only"
    try:
        if SALT_FILE.exists():
            SALT_FILE.unlink()
        fernet = _get_fernet()
        encrypted = fernet.encrypt(raw)
        assert fernet.decrypt(encrypted) == raw
    finally:
        del os.environ["PII_REDACT_PASSWORD"]
        if SALT_FILE.exists():
            SALT_FILE.unlink()

    print("selftest OK")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("scrub", "unscrub", "selftest"):
        print(__doc__)
        sys.exit(1)

    if sys.argv[1] == "selftest":
        _selftest()
        return

    text = sys.stdin.read()
    try:
        mapping = load_map()
    except DecryptError as e:
        sys.exit(str(e))

    if sys.argv[1] == "scrub":
        result = scrub(text, mapping)
        save_map(mapping)
    else:
        result = unscrub(text, mapping)

    sys.stdout.write(result)


if __name__ == "__main__":
    main()
