from __future__ import annotations

import re

from src.core.scoring import Signal
from src.schemas.assessment import Modality, SignalSource

_LEET_TABLE = str.maketrans("013457@$", "oieastas")
_RE_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\ufeff\u2060]")
_RE_REPEAT = re.compile(r"(.)\1{2,}")

# Ekstraksi URL: hindari email (negative lookbehind '@') & angka desimal seperti "rp.150".
_RE_URL = re.compile(
    r"(?<![@\w.-])("
    r"https?://[^\s<>\"')\]\}]+|"
    r"www\.[^\s<>\"')\]\}]+|"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:co\.id|go\.id|ac\.id|my\.id|biz\.id|web\.id|or\.id|id|com|net|org|xyz|fun|"
    r"top|click|site|online|icu|vip|cyou|shop|buzz|live|info|cfd|sbs|ly|me|io|app|"
    r"dev|gle|tk|ml|ga|cf|gq)(?:/[^\s<>\"')\]\}]*)?"
    r")",
    re.IGNORECASE,
)

# Guard anti-false-positive SMS OTP asli ("JANGAN BERIKAN kode OTP...").
_RE_OTP_NEGATION = re.compile(
    r"\b(?:jangan|jgn|dilarang|tidak\s+pernah|tdk\s+pernah|bukan)\s+"
    r"(?:pernah\s+)?(?:berikan|memberikan|kasih|kirim|kirimkan|sebut|sebutkan|"
    r"bagikan|share|beritahu|meminta|minta|input|masukkan|diinformasikan)\b"
)

# Guard negasi tepat sebelum frasa biaya/deposit ("tanpa biaya admin", "bebas deposit").
_RE_FEE_NEGATION_PREFIX = re.compile(
    r"\b(?:tanpa|bebas|gratis|tidak\s+ada|tdk\s+ada|ga\s+ada|gak\s+ada|"
    r"tidak\s+perlu|tdk\s+perlu|ga\s+perlu|gak\s+perlu|nol|free)\s+"
    r"(?:ada\s+|dipungut\s+|kena\s+|dikenakan\s+)?$"
)

# Guard PSA / Edukasi anti-penipuan (hanya berlaku bila tidak ada URL & tidak meminta OTP/PIN).
_RE_PSA_WARNING = re.compile(
    r"\b(?:hati[\s-]?hati\s+(?:penipuan|modus|hoaks|hoax)|"
    r"waspada\s+(?:penipuan|modus|hoaks|hoax)|"
    r"itu\s+hoaks|itu\s+hoax|beredar\s+(?:hoaks|hoax|penipuan)|"
    r"berita\s+palsu|tips\s+keamanan\s+digital|penipuan\s+berkedok|"
    r"jangan\s+klik\s+tautan|abaikan\s+pesan\s+(?:hadiah|penipuan))\b"
)

_RE_CRED_TERM = re.compile(
    r"\b(?:otp|pin|mpin|cvv|password|kata\s+sandi|kode\s+verifikasi|kode\s+rahasia|passphrase)\b"
)
_RE_CRED_ASK = re.compile(
    r"\b(?:kirim|kirimkan|berikan|sebutkan|sebut|masukkan|input|balas|reply|"
    r"isi|share|konfirmasi|lampirkan|validasi|verifikasi)\b"
)

_RE_APK_TERM = re.compile(r"(?:\.apk\b|\bfile\s+apk\b|\baplikasi\s+apk\b|\binstall\s+(?:aplikasi|file)\b)")
_RE_APK_LURE = re.compile(r"\b(?:undangan|tilang|etle|resi|paket|kurir|foto|tagihan|surat|pajak|tarif|cek|buka|lihat|klik)\b")

_RE_PRIZE = re.compile(r"\b(?:menang|terpilih|hadiah|undian|giveaway|dana\s+kaget|bansos|cashback|bonus\s+saldo)\b")
_RE_UPFRONT_FEE = re.compile(
    r"\b(?:biaya\s+adm(?:in)?|transfer\s+dulu|trf\s+(?:dulu|adm(?:in)?)|"
    r"tf\s+(?:dulu|adm(?:in)?)|pajak\s+hadiah|tebus|deposit|uang\s+jaminan|"
    r"top\s*up|biaya\s+aktivasi|registrasi\s+ulang)\b"
)

_RE_TARIF_HOAX = re.compile(
    r"(?:perubahan\s+tarif|ganti\s+tarif|konfirmasi\s+tarif|tarif\s+transaksi|"
    r"150\.?000\s*/\s*bulan|150\s*rb\s*/\s*bulan|6\.?500\s*/\s*transaksi|tarif\s+lama)"
)

_RE_URGENCY = re.compile(
    r"\b(?:segera|hari\s+ini\s+juga|diblokir|suspend|nonaktif|1x24\s*jam|"
    r"batas\s+waktu|terakhir\s+hari\s+ini|tindakan\s+hukum|somasi|terancam)\b"
)

_RE_BRAND_ID = re.compile(
    r"\b(?:bri|brimo|bca|mybca|bni|mandiri|livin|bsi|dana|ovo|gopay|shopeepay|"
    r"shopee|tokopedia|jne|j&t|jnt|sicepat|etle|tilang|djp|pajak|ojk|bpjs|polri|pln)\b"
)
_RE_OFFICIAL_CLAIM = re.compile(
    r"\b(?:pihak\s+kami|cs\s+resmi|call\s+center|customer\s+service|nasabah|yth|"
    r"pelanggan\s+yang\s+terhormat|admin\s+resmi)\b"
)

_RE_PINJOL_STRONG = re.compile(
    r"\b(?:tanpa\s+slik|tanpa\s+bi\s+checking|bunga\s+0%|galbay|"
    r"jasa\s+hapus\s+data|pelunasan\s+hutang|pinjol\s+ilegal)\b"
)
_RE_PINJOL_CAIR = re.compile(
    r"\b(?:langsung\s+cair|cair\s+5\s+menit|modal\s+ktp|tanpa\s+jaminan|tanpa\s+agunan)\b"
)
_RE_LOAN_CTX = re.compile(
    r"\b(?:pinjol|pinjaman|pinjam|kredit|dana\s+tunai|limit|tenor|angsuran|"
    r"cicilan|bunga|hutang|utang|ktp|slik|bi\s+checking|kta)\b"
)


def _is_pinjol_lure(clean: str, leet: str) -> bool:
    if _RE_PINJOL_STRONG.search(clean) or _RE_PINJOL_STRONG.search(leet):
        return True
    return bool(_RE_PINJOL_CAIR.search(leet) and _RE_LOAN_CTX.search(leet))

_RE_PERSONAL_ACCT = re.compile(
    r"\b(?:transfer\s+ke\s+rekening\s+pribadi|rekening\s+pribadi|kirim\s+ke\s+(?:dana|ovo|gopay)\s+admin)\b"
)

_RE_INVEST_JOB = re.compile(
    r"\b(?:titip\s+dana|profit\s+pasti|garansi\s+untung|tanpa\s+rugi|"
    r"misi\s+like|follow\s+tiktok\s+dibayar|komisi\s+harian|saldo\s+terkunci|naikkan\s+level)\b"
)


def _clean_text(text: str) -> str:
    no_zw = _RE_ZERO_WIDTH.sub("", text).lower()
    return re.sub(r"\s+", " ", no_zw).strip()


def _fold_leet_text(clean: str) -> str:
    folded = clean.translate(_LEET_TABLE)
    return _RE_REPEAT.sub(r"\1\1", folded)


def extract_urls(text: str) -> list[str]:
    clean = _RE_ZERO_WIDTH.sub("", text)
    found: list[str] = []
    seen: set[str] = set()
    for match in _RE_URL.findall(clean):
        candidate = match.rstrip(".,;:!?)\"]'")
        key = candidate.lower()
        if len(candidate) >= 5 and key not in seen:
            seen.add(key)
            found.append(candidate)
    return found


def _has_unnegated_credential_ask(clean: str, leet: str) -> bool:
    for match in _RE_CRED_TERM.finditer(leet):
        start = max(0, match.start() - 65)
        end = min(len(clean), match.end() + 65)
        if _RE_OTP_NEGATION.search(clean[start:end]):
            continue
        if _RE_CRED_ASK.search(leet[start:end]):
            return True
    return False


def _has_unnegated_upfront_fee(leet: str) -> bool:
    for match in _RE_UPFRONT_FEE.finditer(leet):
        prefix = leet[max(0, match.start() - 35) : match.start()]
        if _RE_FEE_NEGATION_PREFIX.search(prefix):
            continue
        return True
    return False


def evaluate_text(raw_text: str) -> tuple[list[Signal], float]:
    clean = _clean_text(raw_text)
    if len(clean) < 8:
        return [], 0.25

    leet = _fold_leet_text(clean)
    coverage = min(1.0, len(clean) / 60.0)
    signals: list[Signal] = []

    cred_ask = _has_unnegated_credential_ask(clean, leet)
    if cred_ask:
        signals.append(
            Signal(
                code="TEXT_CREDENTIAL_HARVEST",
                modality=Modality.TEXT,
                source=SignalSource.HARD_RULE,
                probability=0.91,
                weight=0.92,
                reliability=0.88,
                message="Pesan meminta kode rahasia (OTP/PIN/CVV/password) secara langsung.",
                evidence_masked=None,
            )
        )

    # Pesan edukasi/peringatan anti-scam murni (tanpa URL & tanpa permintaan kredensial)
    # tidak boleh dipicu sebagai ancaman oleh regex modus.
    if _RE_PSA_WARNING.search(clean) and not cred_ask and not extract_urls(raw_text):
        return signals, coverage

    if _RE_APK_TERM.search(clean) and _RE_APK_LURE.search(leet):
        signals.append(
            Signal(
                code="TEXT_APK_INSTALL_LURE",
                modality=Modality.TEXT,
                source=SignalSource.HARD_RULE,
                probability=0.92,
                weight=0.95,
                reliability=0.90,
                message="Pesan membujuk pengguna membuka/menginstal file aplikasi (.apk).",
                evidence_masked=None,
            )
        )

    if _RE_TARIF_HOAX.search(clean):
        signals.append(
            Signal(
                code="TEXT_TARIF_BANK_HOAX",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.64,
                weight=0.82,
                reliability=0.78,
                message="Pola pesan menyerupai modus hoax perubahan tarif transaksi bank.",
                evidence_masked=None,
            )
        )

    if _RE_PRIZE.search(leet) and _has_unnegated_upfront_fee(leet):
        signals.append(
            Signal(
                code="TEXT_TRANSFER_FEE_PRIZE",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.62,
                weight=0.80,
                reliability=0.76,
                message="Menjanjikan hadiah/bantuan namun meminta biaya admin atau transfer di muka.",
                evidence_masked=None,
            )
        )

    if _RE_INVEST_JOB.search(leet):
        signals.append(
            Signal(
                code="TEXT_INVEST_JOB_SCAM",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.58,
                weight=0.78,
                reliability=0.73,
                message="Mengandung pola iming-iming profit pasti, titip dana, atau tugas berbayar.",
                evidence_masked=None,
            )
        )

    if _RE_PERSONAL_ACCT.search(leet):
        signals.append(
            Signal(
                code="TEXT_PERSONAL_REMITTANCE",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.55,
                weight=0.75,
                reliability=0.72,
                message="Mengarahkan pembayaran ke rekening/e-wallet pribadi.",
                evidence_masked=None,
            )
        )

    if _is_pinjol_lure(clean, leet):
        signals.append(
            Signal(
                code="TEXT_PINJOL_LURE",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.52,
                weight=0.70,
                reliability=0.70,
                message="Pola promosi menyerupai pinjaman online ilegal atau jasa galbay.",
                evidence_masked=None,
            )
        )

    if _RE_URGENCY.search(leet):
        signals.append(
            Signal(
                code="TEXT_URGENCY_PRESSURE",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.42,
                weight=0.55,
                reliability=0.65,
                message="Menggunakan bahasa urgensi atau ancaman pemblokiran untuk menekan korban.",
                evidence_masked=None,
            )
        )

    if _RE_BRAND_ID.search(clean) and _RE_OFFICIAL_CLAIM.search(leet):
        signals.append(
            Signal(
                code="TEXT_BRAND_IMPERSONATION_CTX",
                modality=Modality.TEXT,
                source=SignalSource.WEAK_RULE,
                probability=0.40,
                weight=0.55,
                reliability=0.64,
                message="Menyebut instansi/brand resmi dengan gaya klaim petugas.",
                evidence_masked=None,
            )
        )

    return signals, coverage
