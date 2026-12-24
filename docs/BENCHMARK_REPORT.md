# CekiCeki MVP — Laporan Benchmark & Batasan (`cekiceki-mvp-0.3.0`)

Tanggal build: 24 Desember 2026 (CPU-only, Zero Raw-Payload Retention)

## 1. Cakupan Sistem & Privasi
- **Modalitas:** URL, Teks, Gambar (QR/QRIS + RapidOCR ONNX + EXIF struk), Video (`ffmpeg` keyframes + `faster-whisper tiny` INT8).
- **Threat Intelligence lokal (`threat_index.db`):** `40,202` exact URLs · `7,785` threat hosts (dengan proteksi `SHARED_HOST` untuk Adobe Express, Google Sites, qrco.de, R2, Google Maps `maps.app.goo.gl`, dll.).
- **Arsitektur privasi:** URL/Teks/Gambar diproses `in_memory`; Video diproses di `/dev/shm` (`ephemeral_tmpfs`) dengan *auto-wipe* paksa di blok `finally` (`0` sisa folder terverifikasi). Kontrak JSON `AssessmentResponse` memakai `extra="forbid"`.

## 2. Hasil Evaluasi Kuantitatif (Jujur & Reproducible)

### A. Pipeline URL (`url-lgbm-v0.2.0-hostonly`, 26 fitur host/subdomain murni)
Split: `GroupShuffleSplit` disjoint `reg_domain` (Train `17,608` · Val `3,782` · Test `3,765` | `5,031` phish / `20,124` benign). Tanpa fitur TLD & path untuk mencegah *shortcut*.
- **ROC-AUC / PR-AUC (holdout):** `0.7325` / `0.5646`
- **@0.50 (dekat `ML_GATE=0.55`):** Prec `0.8391` · Rec `0.2916` · F1 `0.4328` · **FPR `0.0139`** (`42` FP dari `3,014` benign)
- **@thr=0.40 (batas val FPR <= 3%):** Prec `0.7568` · Rec `0.3356` · F1 `0.4649` · **FPR `0.0269`** (`81` FP dari `3,014` benign)
- **Latensi CPU model:** `2.92 ms` mean (`5.25 ms` p95) | Waktu train: `2.14 dtk`
- **Uji Adversarial 16 kasus:** `10/10` benign `AMAN` (`0` FP), `6/6` phishing `BAHAYA`.

### B. Pipeline Teks (`text-tfidf-lr-v0.1.0`, `word 1-2` + `char_wb 3-5` + LR)
Split: `100` grup template sintetis disjoint (Train `1,722` / 68g · Val `349` / 16g · Test `423` / 16g).
- **Unseen Groups Test (`@thr=0.70`):** ROC-AUC `0.9363` · PR-AUC `0.9241` · Prec `1.0000` · Rec `0.4589` · F1 `0.6291` · FPR `0.0000`
- **Golden Eval Eksternal (36 kasus, model ML saja `@thr=0.70`):** ROC-AUC `0.9753` · PR-AUC `0.9776` · Prec `1.0000` · Rec `0.7222` · F1 `0.8387` · FPR `0.0000`
- **Golden Eval Hybrid (Tier-0 + Tier-1, pasca patch):** **`36/36` lulus (`0` FP, `0` FN)** — Scam `14 BAHAYA`, `4 HATI_HATI`; Benign `18 AMAN`.
- **Latensi CPU model:** `2.28 ms` mean (`3.13 ms` p95) | Waktu train: `0.43 dtk`

### C. Smoke Test Endpoint FastAPI & Multimodal (CPU)
- `POST /v1/analyze/url`: `137 ms` (cold) / `0 ms` (warm)
- `POST /v1/analyze/text`: `4–7 ms`
- `POST /v1/analyze/image`: `601–669 ms` (warm) / `3,707 ms` (cold-start ONNX pertama)
- `POST /v1/analyze/video`: `2.04 dtk` (warm) / `14.25 dtk` (cold-start Whisper pertama) pasca optimasi dedup keyframe (`ephemeral_tmpfs`, sisa `/dev/shm: 0`)

## 3. Batasan Jujur & Backlog Tahap 5 (8 Jan – 7 Feb 2027)
1. **Data teks masih sintetis:** Evaluasi `36/36` hanya memvalidasi *sanity check* & logika *hybrid*. Wajib ditambah/diganti dataset SMS/WA spam Indonesia publik dan sampel anonim riil sebelum rilis publik.
2. **Peran realistis ML URL:** Model leksikal host-only adalah *jaring pengaman* untuk domain acak/baru (~29–34% recall mandiri pada FPR 1.4–2.7%), bukan pengganti `threat_index.db` dan Tier-0 rules.
3. **[SELESAI] Presisi konteks `TEXT_PINJOL_LURE`:** Frasa `"langsung cair"` tanpa konteks pinjaman dapat ikut terpicu pada teks hadiah; persempit regex agar berpasangan dengan konteks kredit/pinjaman/KTP.
4. **Pantauan FP domain panjang:** Domain UMKM panjang bernilai `ml_p ~ 0.40` (seperti `klinik-sehat-mandiri.id`) perlu dimasukkan ke daftar pantau *error analysis*.
5. **Penyegaran threat feed:** Jadwalkan *cron job* harian/mingguan untuk rebuild `threat_index.db` dari feed URLhaus/PhishTank/OpenPhish & Tranco terbaru.
