import math
import re
from collections import Counter
from ipaddress import ip_address

# Keep precise formats before the entropy-based fallback.
PATTERNS = [
    ("USER_MARKED", r"(?is)\[\[sensitive:(?:.*?)\]\]|\[\[sensitive:.*\Z"),
    ("PRIVATE_KEY", r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("JWT", r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"),
    ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GOOGLE_KEY", r"\bAIza[\w-]{35}"),
    ("BEARER_TOKEN", r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
    ("API_KEY", r"\bsk-[\w-]{6,}"),
    ("PASSWORD", r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|token)\s*[=:]\s*(?!\[)\S+"),
    ("EMAIL", r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    ("SSN", r"(?i)\b(?:ssn|social security(?: number)?)\s*(?:is|:|=)?\s*\d{3}[- ]?\d{2}[- ]?\d{4}\b"),
    ("DOB", r"(?i)\b(?:dob|date of birth|birth date)\s*(?:is|:|=)?\s*(?:\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b"),
    ("PHONE", r"(?i)\b(?:phone|mobile|telephone|tel|cell)(?:\s+number)?\s*(?:is|:|=)?\s*\+?\d[\d\s().-]{5,}\d|(?<!\w)\+\d[\d\s().-]{5,}\d(?!\w)|(?<!\w)(?:\(\d{3}\)|\d{3})[-. ]\d{3}[-. ]\d{4}(?!\w)"),
    ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
    ("CNIC", r"\b\d{5}-?\d{7}-?\d\b"),
    ("CARD", r"\b(?:\d[ -]?){12,18}\d\b"),
    ("IP_ADDRESS", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"),
    ("SECRET", r"\b[A-Za-z0-9+/_-]{24,}\b"),
]


def _entropy(text):
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def _luhn(text):
    digits = [int(d) for d in text if d.isdigit()][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(d * 2, 10))
               for i, d in enumerate(digits)) % 10 == 0


def redact(text, label="REDACTED"):
    """Return (clean_text, {placeholder: original})."""
    vault, counts = {}, Counter()

    for kind, pattern in PATTERNS:
        def swap(match, kind=kind):
            value = match.group()
            if kind == "CARD" and not _luhn(value):
                return value
            if kind == "IP_ADDRESS":
                try:
                    ip_address(value)
                except ValueError:
                    return value
            if kind == "SECRET" and not (
                _entropy(value) > 4.0 and any(c.isdigit() for c in value)
            ):
                return value
            counts[kind] += 1
            tag = f"[{label}_{kind}_{counts[kind]}]"
            vault[tag] = value
            return tag

        text = re.sub(pattern, swap, text)
    return text, vault
