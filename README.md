---
title: CekiCeki Anti-Scam API
emoji: "🛡️"
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---

# CekiCeki Anti-Scam & Phishing API (`cekiceki-mvp-0.3.0`)

API deteksi penipuan & phishing multimodal Indonesia (**URL, Teks, Gambar, Video**) berbasis CPU-only dengan prinsip *zero raw-payload retention*.

## Endpoint Utama
- `GET /health` — cek status server & versi model.
- `POST /v1/analyze/url` — body JSON: `{"url": "https://contoh.com"}`.
- `POST /v1/analyze/text` — body JSON: `{"text": "isi pesan"}`.
- `POST /v1/analyze/image` — multipart form field `file` (PNG/JPG, maks 10 MB).
- `POST /v1/analyze/video` — multipart form field `file` (MP4, maks 25 MB).

## Environment Variable Penting
- `CEKICEKI_CORS_ORIGINS` — isi dengan domain frontend kamu (contoh: `https://nama-app.vercel.app`).
- `CEKICEKI_ENABLE_OCR` — `1` (aktif) / `0` (nonaktif).
- `CEKICEKI_ENABLE_ASR` — `1` (aktif) / `0` (nonaktif).
- `CEKICEKI_WHISPER_SIZE` — default `tiny`.
