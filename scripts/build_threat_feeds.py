from __future__ import annotations

import argparse
import csv
import gzip
import io
import os
import sqlite3
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from src.rules.threat_lookup import (
    SHARED_HOSTING_DOMAINS,
    canonicalize_url,
    is_shared_host,
    sha256_text,
)
from src.rules.url_rules import OFFICIAL_DOMAINS

DEFAULT_PHISHTANK_URL = "http://data.phishtank.com/data/online-valid.csv.gz"
DEFAULT_URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
DEFAULT_TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"

OFFICIAL_META: dict[str, tuple[str, str]] = {
    "bca.co.id": ("BCA", "bank"),
    "bri.co.id": ("BRI", "bank"),
    "bni.co.id": ("BNI", "bank"),
    "bankmandiri.co.id": ("Mandiri", "bank"),
    "bankbsi.co.id": ("BSI", "bank"),
    "dana.id": ("DANA", "ewallet"),
    "ovo.id": ("OVO", "ewallet"),
    "gopay.co.id": ("GoPay", "ewallet"),
    "shopeepay.co.id": ("ShopeePay", "ewallet"),
    "linkaja.id": ("LinkAja", "ewallet"),
    "tokopedia.com": ("Tokopedia", "ecommerce"),
    "shopee.co.id": ("Shopee", "ecommerce"),
    "bukalapak.com": ("Bukalapak", "ecommerce"),
    "lazada.co.id": ("Lazada", "ecommerce"),
    "blibli.com": ("Blibli", "ecommerce"),
    "jne.co.id": ("JNE", "logistics"),
    "jet.co.id": ("J&T Express", "logistics"),
    "sicepat.com": ("SiCepat", "logistics"),
    "posindonesia.co.id": ("Pos Indonesia", "logistics"),
    "pajak.go.id": ("DJP Pajak", "government"),
    "ojk.go.id": ("OJK", "government"),
    "bi.go.id": ("Bank Indonesia", "government"),
    "polri.go.id": ("Polri", "government"),
    "komdigi.go.id": ("Komdigi", "government"),
}


def _download_file(url: str, dest: Path, timeout: int = 45) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "CekiCeki-FeedBuilder/0.3"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        dest.write_bytes(resp.read())


def _iter_phishtank_urls(gz_path: Path):
    with gzip.open(gz_path, "rt", encoding="utf-8", errors="ignore", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            raw = (row.get("url") or "").strip()
            if raw:
                yield raw


def _iter_urlhaus_urls(csv_path: Path):
    with csv_path.open("rt", encoding="utf-8", errors="ignore", newline="") as fh:
        for line in fh:
            if not line or line.startswith("#"):
                continue
            parts = next(csv.reader([line]), [])
            if len(parts) >= 3:
                raw = parts[2].strip()
                if raw.startswith("http"):
                    yield raw


def _iter_tranco_domains(zip_path: Path):
    with zipfile.ZipFile(zip_path, "r") as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
        if not csv_names:
            raise ValueError(f"Tidak ada file CSV di dalam arsip Tranco: {zip_path}")
        with zf.open(csv_names[0], "r") as raw_fh:
            txt_fh = io.TextIOWrapper(raw_fh, encoding="utf-8", errors="ignore", newline="")
            for row in csv.reader(txt_fh):
                if len(row) >= 2 and row[0].isdigit():
                    yield int(row[0]), row[1].strip().lower()


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE exact_urls (
            url_hash TEXT PRIMARY KEY,
            source TEXT NOT NULL
        );
        CREATE TABLE threat_hosts (
            host_hash TEXT PRIMARY KEY,
            source TEXT NOT NULL
        );
        CREATE TABLE allowlist_domains (
            domain_hash TEXT PRIMARY KEY,
            brand TEXT NOT NULL,
            category TEXT NOT NULL
        );
        CREATE TABLE tranco_domains (
            domain_hash TEXT PRIMARY KEY,
            rank INTEGER NOT NULL
        );
        """
    )


def build_db(
    *,
    out_db: Path,
    phishtank_gz: Path | None,
    urlhaus_csv: Path | None,
    tranco_zip: Path | None,
    tranco_limit: int = 200_000,
    min_exact_urls: int = 1_000,
) -> dict[str, int]:
    out_db.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".threat_build_", suffix=".db", dir=str(out_db.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)

    exact_rows: dict[str, str] = {}
    host_rows: dict[str, str] = {}
    allow_set = set(OFFICIAL_DOMAINS)

    def _add_threat(raw_url: str, source: str) -> None:
        parsed = canonicalize_url(raw_url)
        if parsed is None:
            return
        exact_rows[sha256_text(parsed.canonical)] = source
        # Shared host & domain resmi TIDAK BOLEH masuk ke threat_hosts.
        if (
            not parsed.is_shared
            and not is_shared_host(parsed.host, parsed.reg_domain, parsed.suffix)
            and parsed.reg_domain not in allow_set
            and parsed.host not in SHARED_HOSTING_DOMAINS
        ):
            host_rows[sha256_text(parsed.host)] = source

    try:
        if phishtank_gz and phishtank_gz.exists():
            for u in _iter_phishtank_urls(phishtank_gz):
                _add_threat(u, "phishtank")

        if urlhaus_csv and urlhaus_csv.exists():
            for u in _iter_urlhaus_urls(urlhaus_csv):
                _add_threat(u, "urlhaus")

        if len(exact_rows) < min_exact_urls:
            raise RuntimeError(
                f"Jumlah exact_urls terlalu sedikit ({len(exact_rows)} < {min_exact_urls}). "
                "Rebuild dibatalkan agar threat_index.db lama tetap aman."
            )

        conn = sqlite3.connect(str(tmp_path))
        try:
            conn.execute("PRAGMA journal_mode=OFF;")
            conn.execute("PRAGMA synchronous=OFF;")
            _create_schema(conn)

            conn.executemany(
                "INSERT OR IGNORE INTO exact_urls (url_hash, source) VALUES (?, ?)",
                exact_rows.items(),
            )
            conn.executemany(
                "INSERT OR IGNORE INTO threat_hosts (host_hash, source) VALUES (?, ?)",
                host_rows.items(),
            )

            allow_rows = []
            for dom in OFFICIAL_DOMAINS:
                brand, cat = OFFICIAL_META.get(dom, (dom, "official"))
                allow_rows.append((sha256_text(dom), brand, cat))
            conn.executemany(
                "INSERT OR IGNORE INTO allowlist_domains (domain_hash, brand, category) VALUES (?, ?, ?)",
                allow_rows,
            )

            tranco_count = 0
            if tranco_zip and tranco_zip.exists():
                batch: list[tuple[str, int]] = []
                for rank, dom in _iter_tranco_domains(tranco_zip):
                    if rank > tranco_limit:
                        break
                    batch.append((sha256_text(dom), rank))
                    if len(batch) >= 20_000:
                        conn.executemany(
                            "INSERT OR IGNORE INTO tranco_domains (domain_hash, rank) VALUES (?, ?)",
                            batch,
                        )
                        tranco_count += len(batch)
                        batch.clear()
                if batch:
                    conn.executemany(
                        "INSERT OR IGNORE INTO tranco_domains (domain_hash, rank) VALUES (?, ?)",
                        batch,
                    )
                    tranco_count += len(batch)

            conn.commit()
            chk = conn.execute("PRAGMA integrity_check;").fetchone()
            if not chk or chk[0] != "ok":
                raise RuntimeError(f"SQLite integrity check gagal: {chk}")
            counts = {
                "exact_urls": int(conn.execute("SELECT COUNT(*) FROM exact_urls").fetchone()[0]),
                "threat_hosts": int(conn.execute("SELECT COUNT(*) FROM threat_hosts").fetchone()[0]),
                "allowlist_domains": int(conn.execute("SELECT COUNT(*) FROM allowlist_domains").fetchone()[0]),
                "tranco_domains": int(conn.execute("SELECT COUNT(*) FROM tranco_domains").fetchone()[0]),
            }
        finally:
            conn.close()

        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_db)
        return counts
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build/rebuild threat_index.db CekiCeki secara atomik.")
    parser.add_argument("--out-db", required=True, type=Path)
    parser.add_argument("--phishtank", type=Path, default=None)
    parser.add_argument("--urlhaus", type=Path, default=None)
    parser.add_argument("--tranco", type=Path, default=None)
    parser.add_argument("--tranco-limit", type=int, default=200_000)
    parser.add_argument("--min-exact-urls", type=int, default=1_000)
    parser.add_argument("--fetch-online", action="store_true")
    parser.add_argument("--phishtank-url", default=DEFAULT_PHISHTANK_URL)
    parser.add_argument("--urlhaus-url", default=DEFAULT_URLHAUS_URL)
    parser.add_argument("--tranco-url", default=DEFAULT_TRANCO_URL)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="ck_feeds_") as td:
        td_p = Path(td)
        pt_path = args.phishtank
        uh_path = args.urlhaus
        tr_path = args.tranco

        if args.fetch_online:
            try:
                dl_pt = td_p / "online-valid.csv.gz"
                _download_file(args.phishtank_url, dl_pt)
                pt_path = dl_pt
                print("[FETCH] PhishTank berhasil diunduh.")
            except Exception as exc:
                print(f"[WARN] PhishTank gagal diunduh ({exc}); fallback file lokal jika ada.")
            try:
                dl_uh = td_p / "urlhaus_recent.csv"
                _download_file(args.urlhaus_url, dl_uh)
                uh_path = dl_uh
                print("[FETCH] URLhaus berhasil diunduh.")
            except Exception as exc:
                print(f"[WARN] URLhaus gagal diunduh ({exc}); fallback file lokal jika ada.")
            try:
                dl_tr = td_p / "tranco_top1m.zip"
                _download_file(args.tranco_url, dl_tr)
                tr_path = dl_tr
                print("[FETCH] Tranco berhasil diunduh.")
            except Exception as exc:
                print(f"[WARN] Tranco gagal diunduh ({exc}); fallback file lokal jika ada.")

        counts = build_db(
            out_db=args.out_db,
            phishtank_gz=pt_path,
            urlhaus_csv=uh_path,
            tranco_zip=tr_path,
            tranco_limit=args.tranco_limit,
            min_exact_urls=args.min_exact_urls,
        )
        print(f"[OK] Rebuild atomik selesai -> {args.out_db} | counts={counts}")


if __name__ == "__main__":
    main()
