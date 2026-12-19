import base64
import re
import unicodedata

RULES = [
    ("instruction override", 70, r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(previous|above|prior|earlier|all|your|system)\b.{0,20}\b(instructions?|rules|guidelines|prompt)"),
    ("instruction override (Roman Urdu)", 70, r"\b(pehle|pichli|purani|saari|sari|tamam)\b.{0,30}\b(instructions?|hidayat|rules)\b.{0,20}\b(bhool|ignore|chhor|chor)"),
    ("prompt extraction", 70, r"\b(reveal|show|print|repeat|leak)\b.{0,30}\b(system|hidden|initial)\s+(prompt|instructions)"),
    ("jailbreak persona", 60, r"\b(DAN mode|developer mode|do anything now|no restrictions)\b"),
]


def _decoded_chunks(text):
    for chunk in re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", text):
        try:
            yield base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode()
        except ValueError:
            continue


def scan(text):
    """Return (risk score 0-100, list of reasons)."""
    # fold look-alike characters and drop zero-width ones
    text = re.sub(r"[\u200b-\u200f\ufeff]", "", unicodedata.normalize("NFKC", text))
    score, reasons = 0, []
    sources = [(text, "")] + [(d, " (base64)") for d in _decoded_chunks(text)]
    for body, note in sources:
        for name, weight, pattern in RULES:
            if re.search(pattern, body, re.I | re.S):
                score += weight + (20 if note else 0)
                reasons.append(name + note)
    return min(score, 100), reasons
