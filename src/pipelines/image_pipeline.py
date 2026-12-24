from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

import cv2
import numpy as np
from PIL import Image, ImageOps

from src.core.scoring import Signal
from src.privacy.masking import defang_url
from src.rules.text_rules import extract_urls
from src.schemas.assessment import Modality, SignalSource

# Proteksi decompression bomb (maks ~40 MP & 10 MB payload).
Image.MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_IMAGE_SIDE = 1600

_EDITOR_MARKERS = (
    "photoshop", "canva", "picsart", "gimp", "snapseed",
    "pixellab", "lightroom", "illustrator", "corel", "figma",
)

_RE_RECEIPT_CTX = re.compile(
    r"\b(?:bukti\s+transfer|transaksi\s+berhasil|transfer\s+berhasil|"
    r"nominal\s+transfer|rekening\s+tujuan|bi[\s-]?fast|no\.?\s*ref(?:erensi)?|"
    r"berhasil\s+dikirim|mutasi\s+rekening)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class ImageExtractionResult:
    ocr_text: str = ""
    ocr_confidence: float = 0.0
    ocr_lines: int = 0
    qr_urls: list[str] = field(default_factory=list)
    qr_texts: list[str] = field(default_factory=list)
    qris_merchants: list[str] = field(default_factory=list)
    forensic_signals: list[Signal] = field(default_factory=list)
    coverage: float = 0.0


def parse_qris_emvco(payload: str) -> dict[str, str] | None:
    """Parse tag EMVCo QRIS dasar (59=Merchant Name, 60=City) secara aman."""
    if not payload.startswith("000201"):
        return None
    tags: dict[str, str] = {}
    idx = 0
    n = len(payload)
    while idx + 4 <= n:
        tag = payload[idx : idx + 2]
        len_str = payload[idx + 2 : idx + 4]
        if not len_str.isdigit():
            break
        val_len = int(len_str)
        val_start = idx + 4
        val_end = val_start + val_len
        if val_end > n:
            break
        tags[tag] = payload[val_start:val_end]
        idx = val_end
    if "59" in tags or "ID.CO.QRIS" in payload.upper():
        return tags
    return None


def _decode_qr_codes(img_rgb: np.ndarray, img_bgr: np.ndarray) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    # 1. Utamakan zxing-cpp (kuat pada screenshot miring / QRIS padat).
    try:
        import zxingcpp  # type: ignore[import-not-found]

        for bc in zxingcpp.read_barcodes(img_rgb):
            txt = (bc.text or "").strip()
            if txt and txt not in seen:
                seen.add(txt)
                found.append(txt)
    except Exception:
        pass

    # 2. Fallback OpenCV QRCodeDetector (tanpa dependency tambahan).
    if not found:
        detector = cv2.QRCodeDetector()
        try:
            ok, decoded_info, _, _ = detector.detectAndDecodeMulti(img_bgr)
            if ok and decoded_info:
                for item in decoded_info:
                    txt = (item or "").strip()
                    if txt and txt not in seen:
                        seen.add(txt)
                        found.append(txt)
        except cv2.error:
            pass
        if not found:
            try:
                single, _, _ = detector.detectAndDecode(img_bgr)
                txt = (single or "").strip()
                if txt and txt not in seen:
                    seen.add(txt)
                    found.append(txt)
            except cv2.error:
                pass

    return found


class ImagePipeline:
    """Ekstraktor gambar 100% in-memory: QR/QRIS + RapidOCR (ONNX CPU) + cek EXIF ringan."""

    def __init__(self, enable_ocr: bool = True) -> None:
        self._enable_ocr = enable_ocr
        self._ocr = None

    def _get_ocr(self):
        if self._ocr is None and self._enable_ocr:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-not-found]

            self._ocr = RapidOCR()
        return self._ocr

    def extract(self, image_bytes: bytes) -> ImageExtractionResult:
        if not image_bytes:
            raise ValueError("Payload gambar kosong.")
        if len(image_bytes) > MAX_IMAGE_BYTES:
            raise ValueError(f"Ukuran gambar melebihi batas {MAX_IMAGE_BYTES // (1024 * 1024)} MB.")

        with Image.open(io.BytesIO(image_bytes)) as raw_img:
            exif_software = ""
            try:
                exif = raw_img.getexif()
                if exif and 305 in exif:
                    exif_software = str(exif.get(305, "")).strip()
            except Exception:
                exif_software = ""

            img = ImageOps.exif_transpose(raw_img).convert("RGB")
            w, h = img.size
            if max(w, h) > MAX_IMAGE_SIDE:
                scale = MAX_IMAGE_SIDE / float(max(w, h))
                img = img.resize(
                    (max(1, int(w * scale)), max(1, int(h * scale))),
                    Image.Resampling.LANCZOS,
                )
            img_rgb = np.asarray(img, dtype=np.uint8)

        img_bgr = np.ascontiguousarray(img_rgb[:, :, ::-1])
        out = ImageExtractionResult()

        # 1. Decode QR / QRIS
        qr_payloads = _decode_qr_codes(img_rgb, img_bgr)
        for payload in qr_payloads:
            qris = parse_qris_emvco(payload)
            if qris is not None:
                merchant = qris.get("59", "").strip()
                city = qris.get("60", "").strip()
                label = f"{merchant} ({city})" if merchant and city else (merchant or "QRIS")
                out.qris_merchants.append(label)
                continue

            urls = extract_urls(payload)
            if urls:
                for u in urls:
                    if u not in out.qr_urls:
                        out.qr_urls.append(u)
            elif len(payload) >= 4:
                out.qr_texts.append(payload)

        # 2. OCR teks dengan RapidOCR (ONNX CPU)
        ocr_engine = self._get_ocr()
        if ocr_engine is not None:
            raw_ocr, _ = ocr_engine(img_bgr)
            if raw_ocr:
                lines: list[str] = []
                confs: list[float] = []
                for item in raw_ocr:
                    if len(item) >= 3:
                        txt = str(item[1]).strip()
                        try:
                            conf = float(item[2])
                        except (TypeError, ValueError):
                            conf = 0.0
                        if txt and conf >= 0.45:
                            lines.append(txt)
                            confs.append(conf)
                if lines:
                    out.ocr_text = " ".join(lines)
                    out.ocr_lines = len(lines)
                    out.ocr_confidence = round(sum(confs) / len(confs), 3)

        # 3. Cek EXIF editor hanya jika gambar terdeteksi sebagai struk transfer (sinyal lemah/forensik).
        if exif_software and out.ocr_text and _RE_RECEIPT_CTX.search(out.ocr_text):
            sw_lower = exif_software.lower()
            matched_editor = next((m for m in _EDITOR_MARKERS if m in sw_lower), None)
            if matched_editor:
                out.forensic_signals.append(
                    Signal(
                        code="IMAGE_RECEIPT_EDITOR_META",
                        modality=Modality.IMAGE,
                        source=SignalSource.FORENSIC,
                        probability=0.60,
                        weight=0.72,
                        reliability=0.75,
                        message="Metadata gambar bukti transfer menunjukkan jejak aplikasi pengedit gambar.",
                        evidence_masked=f"exif_software: {matched_editor}",
                    )
                )

        # 4. Sinyal info/lemah jika gambar memuat QR menuju tautan eksternal.
        if out.qr_urls:
            out.forensic_signals.append(
                Signal(
                    code="IMAGE_QR_URL_DETECTED",
                    modality=Modality.IMAGE,
                    source=SignalSource.WEAK_RULE,
                    probability=0.25,
                    weight=0.45,
                    reliability=0.80,
                    message="Gambar memuat kode QR yang mengarah ke tautan eksternal.",
                    evidence_masked=defang_url(out.qr_urls[0]),
                )
            )

        # Coverage modalitas gambar berdasarkan keberhasilan ekstraksi OCR/QR.
        if out.ocr_lines > 0:
            out.coverage = max(0.50, min(1.0, out.ocr_confidence))
        elif out.qr_urls or out.qris_merchants or out.qr_texts:
            out.coverage = 0.85
        else:
            out.coverage = 0.30

        return out
