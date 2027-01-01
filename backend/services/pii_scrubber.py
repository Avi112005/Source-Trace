"""Redact personal numbers and emails from document text before it is indexed.

Precision matters as much as recall: this text is what gets stored, so a false
match destroys data for good (re-audit M4: whole revenue tables were replaced by
"[REDACTED_CC]"). A card number must look like a card (13-19 digits, one run or
the usual groups), start with a real card-network prefix, AND pass the Luhn
checksum. The grouped form ("4111 1111 1111 1111") also needs a card word nearby,
since a row of four 4-digit figures in a table can pass the other checks by chance.
"""

import re

_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# One run of 13-19 digits, or 4-digit groups joined by single spaces/dashes (4-4-4-4, 4-4-4-1..7, Amex 4-6-5).
_CARD = re.compile(
    r"(?<!\d)(?<!\d[.,])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}|\d{4}([ -])\d{6}\2\d{5})(?!\d|[.,]\d)"
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Visa, Mastercard (51-55, 2221-2720), Amex, Discover, Diners, JCB, UnionPay, Maestro, RuPay.
_IIN = re.compile(r"^(4|5[1-5]|2(2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)|3[47]|6011|65|64[4-9]|3(0[0-5]|[689])|35(2[89]|[3-8]\d)|62|5[06-9]|6[0-9]|60|81|82|508)")
_CARD_WORDS = re.compile(r"(?i)\b(card|credit|debit|visa|master\s*card|amex|american express|discover|rupay|maestro|cc|pan|card\s*no|card\s*number)\b")


def _card(m: re.Match) -> str:
    raw = m.group(0)
    digits = re.sub(r"\D", "", raw)
    if not (13 <= len(digits) <= 19 and _luhn_ok(digits) and len(set(digits)) > 1 and _IIN.match(digits)):
        return raw
    if not raw.isdigit():  # grouped: needs a card word within 40 characters
        window = m.string[max(0, m.start() - 40) : m.end() + 40]
        if not _CARD_WORDS.search(window):
            return raw
    return "[REDACTED_CC]"


def scrub_pii(text: str) -> str:
    if not text:
        return text
    text = _SSN.sub("[REDACTED_SSN]", text)
    text = _CARD.sub(_card, text)
    return _EMAIL.sub("[REDACTED_EMAIL]", text)
