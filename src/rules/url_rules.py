from __future__ import annotations

import math
import re
from collections import Counter

from src.core.scoring import Signal
from src.privacy.masking import defang_url, mask_host
from src.rules.threat_lookup import CanonicalURL, LookupStatus, ThreatLookup, canonicalize_url
from src.schemas.assessment import Modality, SignalSource

_LEET_TABLE = str.maketrans("013457@$", "oieastas")

# TLD murah: STRICTLY WEAK_RULE agar UMKM/dev Indonesia tidak kena false positive.
SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "xyz", "fun", "top", "click", "site", "online", "icu", "vip", "cyou",
        "monster", "shop", "buzz", "live", "info", "cfd", "sbs", "tk", "ml",
        "ga", "cf", "gq", "rest", "mom", "beauty",
    }
)

SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "s.id", "t.co", "cutt.ly", "rb.gy", "is.gd",
        "shorturl.at", "forms.gle", "ow.ly", "lnkd.in",
    }
)

OFFICIAL_DOMAINS: tuple[str, ...] = (
    "bca.co.id", "bri.co.id", "bni.co.id", "bankmandiri.co.id", "bankbsi.co.id",
    "dana.id", "ovo.id", "gopay.co.id", "shopeepay.co.id", "linkaja.id",
    "tokopedia.com", "shopee.co.id", "bukalapak.com", "lazada.co.id",
    "blibli.com", "jne.co.id", "jet.co.id", "sicepat.com", "posindonesia.co.id",
    "pajak.go.id", "ojk.go.id", "bi.go.id", "polri.go.id", "komdigi.go.id",
)

# Brand spesifik yang jarang dipakai sebagai kata umum Bahasa Indonesia.
UNAMBIGUOUS_BRAND_TOKENS: frozenset[str] = frozenset(
    {
        "bca", "klikbca", "mybca", "bri", "brimo", "bni", "wondr", "livin",
        "bsi", "ovo", "gopay", "shopeepay", "linkaja", "shopee", "tokopedia",
        "bukalapak", "lazada", "jne", "jnt", "sicepat", "posindonesia",
        "etle", "tilang", "bpjs", "prakerja", "pln", "djp", "ojk", "polri",
        "komdigi", "telkomsel", "indihome", "paypal", "microsoft", "netflix",
    }
)

# Kata brand yang juga merupakan kosakata umum ID -> wajib berpasangan dengan umpan risiko tinggi.
AMBIGUOUS_BRAND_TOKENS: frozenset[str] = frozenset({"mandiri", "dana"})
BRAND_TOKENS: frozenset[str] = UNAMBIGUOUS_BRAND_TOKENS | AMBIGUOUS_BRAND_TOKENS

TYPOSQUAT_CORES: tuple[str, ...] = (
    "tokopedia", "bukalapak", "shopeepay", "shopee", "mandiri", "bankmandiri",
    "posindonesia", "sicepat", "komdigi", "prakerja", "pertamina", "telkomsel",
    "indihome", "linkaja", "paypal", "microsoft", "facebook", "instagram",
    "whatsapp", "netflix", "klikbca",
)

HIGH_RISK_LURE_TOKENS: frozenset[str] = frozenset(
    {
        "login", "signin", "verify", "verifikasi", "aktivasi", "kaget",
        "hadiah", "klaim", "claim", "tarif", "kupon", "tilang", "etle",
        "refund", "otp", "pin", "blokir", "suspend", "confirm", "konfirmasi",
        "apk", "pinjol", "cair",
        "validasi", "spt", "npwp", "pulihkan", "dibatasi",
    }
)

GENERIC_LURE_TOKENS: frozenset[str] = frozenset(
    {
        "undangan", "paket", "resi", "secure", "update", "bantuan", "bansos",
        "daftar", "gratis", "promo", "akun", "batal", "ubah", "cs", "admin",
        "helpdesk",
        "cek",
    }
)

LURE_TOKENS: frozenset[str] = HIGH_RISK_LURE_TOKENS | GENERIC_LURE_TOKENS

# Kata konteks yang masih wajar bersama brand spesifik, bukan otomatis phishing.
_SAFE_WITH_BRAND: frozenset[str] = frozenset({"daftar", "promo", "gratis", "bantuan", "undangan"})

PHRASE_LURES: tuple[str, ...] = (
    "dana-kaget", "cek-resi", "cek-hadiah", "ubah-tarif", "tarif-baru",
    "undangan-nikah", "undangan-pernikahan", "surat-tilang", "klaim-hadiah",
    "bantuan-sosial", "refund-dana", "cair-cepat",
)

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_SENSITIVE_PATH = re.compile(r"(login|signin|verify|verifikasi|otp|pin|password|rekening|kartu)")
_APK_PATH = re.compile(r"\.apk(?:$|[?#])", re.IGNORECASE)


def _fold_leet(text: str) -> str:
    return text.lower().translate(_LEET_TABLE)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = curr
    return prev[-1]


def _extract_tokens(text: str) -> set[str]:
    raw_tokens = {t for t in _TOKEN_SPLIT.split(text.lower()) if t}
    folded_tokens = {_fold_leet(t) for t in raw_tokens}
    return raw_tokens | folded_tokens


def _has_embedded_official_domain(parsed: CanonicalURL) -> str | None:
    sub = parsed.subdomain.lower()
    path = parsed.path.lower()
    for dom in OFFICIAL_DOMAINS:
        if dom in sub:
            return dom
        if dom in path and _SENSITIVE_PATH.search(path):
            return dom
    return None


def _detect_typosquat(domain_label: str) -> str | None:
    folded = _fold_leet(domain_label)
    if len(folded) < 6:
        return None
    for core in TYPOSQUAT_CORES:
        if folded == core and domain_label != core:
            return core
        if domain_label != core and _levenshtein(folded, core) == 1:
            return core
    return None


def evaluate_url(raw_url: str, lookup: ThreatLookup) -> tuple[list[Signal], float]:
    parsed = canonicalize_url(raw_url)
    if parsed is None:
        return [], 0.0

    signals: list[Signal] = []
    safe_url = defang_url(raw_url)
    safe_host = mask_host(parsed.host)
    res = lookup.check(parsed)

    # 1. Exact threat feed match (selalu menang).
    if res.status == LookupStatus.THREAT_EXACT:
        signals.append(
            Signal(
                code="URL_THREAT_EXACT_MATCH",
                modality=Modality.URL,
                source=SignalSource.THREAT_INTEL,
                probability=0.97,
                weight=1.0,
                reliability=0.96,
                message=f"URL terdaftar aktif dalam database ancaman ({res.detail}).",
                evidence_masked=safe_url,
            )
        )
        return signals, 1.0

    # 2. Userinfo @ trick harus dicek SEBELUM allowlist (cegah evil.xyz@bca.co.id).
    if parsed.has_userinfo:
        signals.append(
            Signal(
                code="URL_USERINFO_AT_TRICK",
                modality=Modality.URL,
                source=SignalSource.HARD_RULE,
                probability=0.92,
                weight=0.92,
                reliability=0.94,
                message="URL memakai karakter '@' untuk menyamarkan domain tujuan sebenarnya.",
                evidence_masked=safe_url,
            )
        )

    # 3. Allowlist resmi Indonesia (aman jika tidak ada trik userinfo@).
    if res.status == LookupStatus.OFFICIAL_ALLOWLIST and not parsed.has_userinfo:
        return [], 1.0

    # 4. Host ancaman non-shared.
    if res.status == LookupStatus.THREAT_HOST:
        signals.append(
            Signal(
                code="URL_THREAT_HOST_MATCH",
                modality=Modality.URL,
                source=SignalSource.THREAT_INTEL,
                probability=0.95,
                weight=0.95,
                reliability=0.93,
                message=f"Domain/host terdaftar sebagai sumber phishing/malware ({res.detail}).",
                evidence_masked=safe_host,
            )
        )
        return signals, 1.0

    # 5. File .apk langsung dari domain non-resmi (modus #1 Indonesia).
    if _APK_PATH.search(parsed.path):
        signals.append(
            Signal(
                code="URL_APK_DIRECT_LURE",
                modality=Modality.URL,
                source=SignalSource.HARD_RULE,
                probability=0.93,
                weight=0.95,
                reliability=0.92,
                message="Tautan mengarah langsung ke file aplikasi (.apk) di luar toko resmi.",
                evidence_masked=safe_url,
            )
        )

    # 6. Domain resmi disisipkan sebagai subdomain/path milik domain asing.
    embedded_dom = _has_embedded_official_domain(parsed)
    if embedded_dom:
        signals.append(
            Signal(
                code="URL_EMBEDDED_BRAND_DOMAIN",
                modality=Modality.URL,
                source=SignalSource.HARD_RULE,
                probability=0.93,
                weight=0.95,
                reliability=0.92,
                message=f"Menyisipkan nama domain resmi ({embedded_dom}) di atas domain asing.",
                evidence_masked=safe_host,
            )
        )

    # 7. Brand + kata umpan ketat (hindari FP pada "klinik-sehat-mandiri.id/daftar-pasien").
    host_tokens = _extract_tokens(parsed.host)
    path_tokens = _extract_tokens(parsed.path)
    brand_scope = host_tokens | (path_tokens if parsed.is_shared else set())
    lure_scope = host_tokens | path_tokens

    unamb_brands = sorted(UNAMBIGUOUS_BRAND_TOKENS & brand_scope)
    amb_brands = sorted(AMBIGUOUS_BRAND_TOKENS & brand_scope)
    high_lures = sorted(HIGH_RISK_LURE_TOKENS & lure_scope)
    strict_lures = sorted((LURE_TOKENS - _SAFE_WITH_BRAND) & lure_scope)

    brand_hit: str | None = None
    lure_hit: str | None = None
    if unamb_brands and strict_lures:
        brand_hit, lure_hit = unamb_brands[0], strict_lures[0]
    elif amb_brands and high_lures:
        brand_hit, lure_hit = amb_brands[0], high_lures[0]

    if brand_hit and lure_hit:
        signals.append(
            Signal(
                code="URL_BRAND_LURE_COMBO",
                modality=Modality.URL,
                source=SignalSource.HARD_RULE,
                probability=0.90,
                weight=0.90,
                reliability=0.88,
                message=f"Kombinasi nama merek ({brand_hit}) dan kata umpan ({lure_hit}) di domain tidak resmi.",
                evidence_masked=safe_host,
            )
        )

    # 8. Typosquatting label domain (skip situs Tranco top 2000).
    is_top_tranco = res.status == LookupStatus.POPULAR_BENIGN and (res.tranco_rank or 999999) <= 2000
    if not parsed.is_ip and not parsed.is_shared and not is_top_tranco:
        typo_target = _detect_typosquat(parsed.domain_label)
        if typo_target:
            signals.append(
                Signal(
                    code="URL_TYPOSQUAT_BRAND",
                    modality=Modality.URL,
                    source=SignalSource.HARD_RULE,
                    probability=0.90,
                    weight=0.90,
                    reliability=0.87,
                    message=f"Ejaan domain sangat menyerupai merek resmi ({typo_target}).",
                    evidence_masked=safe_host,
                )
            )

    # 9. IP literal.
    if parsed.is_ip:
        if _SENSITIVE_PATH.search(parsed.path):
            signals.append(
                Signal(
                    code="URL_IP_LITERAL_LURE",
                    modality=Modality.URL,
                    source=SignalSource.HARD_RULE,
                    probability=0.90,
                    weight=0.88,
                    reliability=0.89,
                    message="Menggunakan alamat IP langsung untuk halaman login/verifikasi.",
                    evidence_masked=safe_host,
                )
            )
        else:
            signals.append(
                Signal(
                    code="URL_IP_LITERAL_HOST",
                    modality=Modality.URL,
                    source=SignalSource.WEAK_RULE,
                    probability=0.50,
                    weight=0.65,
                    reliability=0.70,
                    message="Tautan memakai alamat IP mentah alih-alih nama domain resmi.",
                    evidence_masked=safe_host,
                )
            )

    # 10. Weak rules (capped di scoring engine agar tidak meledakkan false positive UMKM).
    if parsed.host.startswith("xn--") or ".xn--" in parsed.host:
        signals.append(
            Signal(
                code="URL_PUNYCODE_IDN",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.55,
                weight=0.70,
                reliability=0.72,
                message="Domain memakai pengodean Punycode (IDN) yang rawan menyamarkan huruf.",
                evidence_masked=safe_host,
            )
        )

    if parsed.host in SHORTENER_DOMAINS or parsed.reg_domain in SHORTENER_DOMAINS:
        signals.append(
            Signal(
                code="URL_SHORTENER_HOST",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.35,
                weight=0.50,
                reliability=0.65,
                message="Tautan dipendekkan sehingga domain tujuan asli tersembunyi.",
                evidence_masked=safe_host,
            )
        )
    elif parsed.suffix in SUSPICIOUS_TLDS and not is_top_tranco:
        signals.append(
            Signal(
                code="URL_SUSPICIOUS_TLD",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.45,
                weight=0.55,
                reliability=0.60,
                message=f"Menggunakan ekstensi domain (.{parsed.suffix}) yang sering disalahgunakan, perlu verifikasi tambahan.",
                evidence_masked=safe_host,
            )
        )

    host_path_lower = f"{parsed.host}{parsed.path}".lower()
    if any(p in host_path_lower for p in PHRASE_LURES) and not (brand_hit and lure_hit):
        signals.append(
            Signal(
                code="URL_LURE_KEYWORD_HOST",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.60,
                weight=0.80,
                reliability=0.70,
                message="Alamat URL mengandung frasa umpan yang umum dipakai pada penipuan online.",
                evidence_masked=safe_host,
            )
        )

    if parsed.subdomain and len(parsed.subdomain.split(".")) >= 3:
        signals.append(
            Signal(
                code="URL_EXCESSIVE_SUBDOMAINS",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.45,
                weight=0.60,
                reliability=0.68,
                message="Struktur subdomain terlalu dalam dan tidak lazim.",
                evidence_masked=safe_host,
            )
        )

    if not parsed.is_ip and not is_top_tranco and len(parsed.domain_label) >= 10:
        if _entropy(parsed.domain_label) >= 3.65:
            signals.append(
                Signal(
                    code="URL_HIGH_ENTROPY_DOMAIN",
                    modality=Modality.URL,
                    source=SignalSource.WEAK_RULE,
                    probability=0.40,
                    weight=0.55,
                    reliability=0.62,
                    message="Nama domain terlihat acak seperti hasil generator otomatis.",
                    evidence_masked=safe_host,
                )
            )

    if parsed.scheme == "http" and _SENSITIVE_PATH.search(parsed.path):
        signals.append(
            Signal(
                code="URL_SENSITIVE_PATH_HTTP",
                modality=Modality.URL,
                source=SignalSource.WEAK_RULE,
                probability=0.65,
                weight=0.75,
                reliability=0.75,
                message="Halaman login/verifikasi berjalan tanpa enkripsi HTTPS.",
                evidence_masked=safe_url,
            )
        )

    return signals, 1.0
