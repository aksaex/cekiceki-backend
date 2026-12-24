from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

import pandas as pd

_RE_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_RE_PHONE = re.compile(r"(?:\+62|62|0)8\d{7,11}\b")
_RE_LONG_DIGITS = re.compile(r"\b\d{10,18}\b")
_RE_OTP_CODE = re.compile(r"(?i)(\b(?:otp|pin|kode\s+verifikasi|kode\s+rahasia)\D{0,15})\b\d{4,8}\b")
_RE_NON_ALNUM = re.compile(r"[^a-z0-9\s]+")
_RE_SPACES = re.compile(r"\s+")

_POS_LABELS = {"1", "spam", "scam", "penipuan", "phishing", "fraud", "bahaya", "promo_spam", "penipu"}
_NEG_LABELS = {"0", "ham", "safe", "aman", "normal", "legit", "valid", "bukan_spam"}


def scrub_pii(text: str) -> str:
    s = _RE_EMAIL.sub("<EMAIL>", text)
    s = _RE_PHONE.sub("<PHONE>", s)
    s = _RE_OTP_CODE.sub(r"\1<OTP>", s)
    s = _RE_LONG_DIGITS.sub("<NUM>", s)
    return _RE_SPACES.sub(" ", s).strip()


def map_label(raw: object) -> int | None:
    key = str(raw).strip().lower()
    if key in _POS_LABELS:
        return 1
    if key in _NEG_LABELS:
        return 0
    return None


def make_template_group(text: str, label: int, source: str) -> str:
    clean = _RE_NON_ALNUM.sub(" ", text.lower())
    tokens = [t for t in clean.split() if len(t) >= 3 and t not in {"yang", "dan", "ini", "itu", "untuk", "dari", "ke", "di", "ada", "bisa", "aja"}]
    sig = " ".join(tokens[:6]) if tokens else clean[:32]
    digest = hashlib.sha1(f"{label}|{sig}".encode("utf-8")).hexdigest()[:10]
    return f"{source}_{label}_{digest}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Gabung/bersihkan CSV SMS/WA riil untuk train_text.py.")
    parser.add_argument("--real-csv", required=True, type=Path)
    parser.add_argument("--text-col", default="text")
    parser.add_argument("--label-col", default="label")
    parser.add_argument("--source-name", default="real_id")
    parser.add_argument("--synthetic-pool", type=Path, default=None)
    parser.add_argument("--drop-synthetic", action="store_true")
    parser.add_argument("--scrub-pii", action="store_true", help="Sensor nomor HP, email, rekening & kode OTP di CSV output.")
    parser.add_argument("--out-csv", required=True, type=Path)
    args = parser.parse_args()

    df_real = pd.read_csv(args.real_csv)
    assert args.text_col in df_real.columns, f"Kolom teks '{args.text_col}' tidak ada: {list(df_real.columns)}"
    assert args.label_col in df_real.columns, f"Kolom label '{args.label_col}' tidak ada: {list(df_real.columns)}"

    rows = []
    skipped = 0
    for txt, lbl_raw in zip(df_real[args.text_col], df_real[args.label_col]):
        lbl = map_label(lbl_raw)
        s = str(txt).strip()
        if lbl is None or len(s) < 8:
            skipped += 1
            continue
        if args.scrub_pii:
            s = scrub_pii(s)
        rows.append(
            {
                "text": s,
                "label": lbl,
                "template_group": make_template_group(s, lbl, args.source_name),
                "source": args.source_name,
            }
        )

    out_df = pd.DataFrame(rows)
    if out_df.empty:
        raise ValueError("Tidak ada baris valid setelah mapping label & filter panjang.")

    if args.synthetic_pool and not args.drop_synthetic and args.synthetic_pool.exists():
        syn_df = pd.read_csv(args.synthetic_pool)
        if "source" not in syn_df.columns:
            syn_df["source"] = "synthetic"
        out_df = pd.concat([syn_df[["text", "label", "template_group", "source"]], out_df], ignore_index=True)

    # Deduplikasi berdasarkan teks ter-normalisasi huruf kecil & spasi
    out_df["_dedup"] = out_df["text"].astype(str).str.lower().str.replace(r"\s+", " ", regex=True).str.strip()
    before = len(out_df)
    out_df = out_df.drop_duplicates(subset=["_dedup"], keep="last").drop(columns=["_dedup"]).reset_index(drop=True)

    args.out_csv.parent.mkdir(parents=True, exist_ok=True)
    out_df.to_csv(args.out_csv, index=False)

    print(f"[OK] Saved -> {args.out_csv} | rows={len(out_df):,} (dedup={before - len(out_df):,}, skipped={skipped:,})")
    for lbl in (0, 1):
        sub = out_df[out_df["label"] == lbl]
        ng = sub["template_group"].nunique()
        warn = " [WARN: <6 grup, split disjoint bisa terlalu sempit!]" if ng < 6 else ""
        print(f"  label={lbl}: {len(sub):,} rows | {ng:,} template_group{warn}")


if __name__ == "__main__":
    main()
