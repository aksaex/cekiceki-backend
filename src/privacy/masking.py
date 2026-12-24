from __future__ import annotations

import re
from urllib.parse import urlsplit

_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_PHONE_ID = re.compile(r"(?<!\d)(?:\+?62|0)8\d{7,12}(?!\d)")
_RE_LONG_DIGITS = re.compile(r"(?<!\d)\d{6,}(?!\d)")


def mask_host(host: str, max_len: int = 120) -> str:
    safe = host.strip().lower().replace(".", "[.]")
    return safe[:max_len]


def defang_url(raw_url: str, max_len: int = 200) -> str:
    """Sensor URL untuk output JSON: defang skema/titik dan buang query string."""
    u = raw_url.strip()
    if not u:
        return ""
    has_scheme = "://" in u
    parse_target = u if has_scheme else f"http://{u}"
    try:
        parts = urlsplit(parse_target)
        host = (parts.hostname or "").lower()
    except ValueError:
        return u.replace(".", "[.]")[:max_len]

    if parts.scheme.lower() == "https":
        scheme_out = "hxxps://"
    elif parts.scheme.lower() == "http":
        scheme_out = "hxxp://"
    else:
        scheme_out = ""

    host_out = mask_host(host, max_len=100) if host else ""
    if "@" in parts.netloc:
        host_out = f"[userinfo]@{host_out}"
    path_out = parts.path if parts.path else "/"
    # Query string bisa memuat email, token reset, atau OTP -> selalu disensor.
    query_out = "?<redacted>" if parts.query else ""
    result = f"{scheme_out}{host_out}{path_out}{query_out}"
    return result[:max_len]


def mask_pii_text(text: str, max_len: int = 120) -> str:
    masked = _RE_EMAIL.sub("[EMAIL]", text)
    masked = _RE_PHONE_ID.sub("[NO_HP]", masked)
    masked = _RE_LONG_DIGITS.sub("[ANGKA_SENSITIF]", masked)
    masked = re.sub(r"\s+", " ", masked).strip()
    return masked[:max_len]
