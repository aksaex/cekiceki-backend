from __future__ import annotations

import re

from src.rules.text_rules import _LEET_TABLE, _RE_REPEAT, _RE_URL, _RE_ZERO_WIDTH

_RE_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_RE_MONEY = re.compile(
    r"\brp\.?\s*\d{1,3}(?:[.,]\d{3})*(?:[.,]\d+)?(?:\s*(?:rb|ribu|jt|juta|k))?\b"
    r"|\b\d+(?:[.,]\d+)?\s*(?:rb|ribu|jt|juta)\b"
)
_RE_PHONE = re.compile(r"(?<!\d)(?:\+?62|0)8\d{7,12}(?!\d)")
_RE_DURATION_RATE = re.compile(r"\b\d+x\d+\b")
_RE_LONG_NUM = re.compile(r"(?<!\d)\d{4,}(?!\d)")
_RE_FILE_EXT = re.compile(r"\.(apk|pdf|exe|docx?|zip|rar)\b")
_RE_PUNCT = re.compile(r"[^a-z0-9_%+\s-]")
_RE_WS = re.compile(r"\s+")
_RE_LEET_DIGIT = re.compile(r"[013457]")
_RE_ALPHA = re.compile(r"[a-z]")
_RE_UNIT_TOKEN = re.compile(
    r"^\d+(?:jam|menit|mnt|dtk|hari|hr|bln|thn|rb|ribu|jt|juta|gb|mb|kb|kg|gr|pcs|box|trx|x)$"
)
_RE_VER_TOKEN = re.compile(r"^[a-z]{1,2}\d+$")

_PROTECTED_TOKENS = frozenset({"__url__", "__email__", "__money__", "__phone__", "__num__"})


def _normalize_token(tok: str) -> str:
    if tok in _PROTECTED_TOKENS or tok.startswith("dot_"):
        return tok
    if _RE_UNIT_TOKEN.match(tok) or _RE_VER_TOKEN.match(tok):
        return tok
    if _RE_ALPHA.search(tok) and _RE_LEET_DIGIT.search(tok):
        tok = tok.translate(_LEET_TABLE)
    return _RE_REPEAT.sub(r"\1\1", tok)


def normalize_for_ml(raw_text: str) -> str:
    """Normalisasi teks sebelum TF-IDF agar model belajar bahasa scam, bukan menghafal URL/angka."""
    if not raw_text:
        return ""
    text = _RE_ZERO_WIDTH.sub("", raw_text).lower()
    # Lindungi ekstensi lampiran agar ".apk" tidak tertelan aturan tanda baca/URL.
    text = _RE_FILE_EXT.sub(r" dot_\1 ", text)
    text = _RE_URL.sub(" __url__ ", text)
    text = _RE_EMAIL.sub(" __email__ ", text)
    text = _RE_MONEY.sub(" __money__ ", text)
    text = _RE_PHONE.sub(" __phone__ ", text)
    text = _RE_DURATION_RATE.sub(lambda m: m.group(0), text)
    text = _RE_LONG_NUM.sub(" __num__ ", text)
    text = _RE_PUNCT.sub(" ", text)
    tokens = [_normalize_token(t) for t in _RE_WS.split(text) if t]
    return " ".join(tokens).strip()
