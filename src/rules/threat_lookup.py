from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import tldextract

# Snapshot bundled offline agar inferensi TIDAK pernah mengakses internet.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SHARED_HOSTING_DOMAINS: frozenset[str] = frozenset(
    {
        # Shortener & QR redirector
        "bit.ly", "tinyurl.com", "s.id", "t.co", "cutt.ly", "rb.gy", "is.gd",
        "shorturl.at", "shorturl.asia", "surl.li", "rebrand.ly", "ow.ly",
        "qrco.de", "q-r.to", "ead.me", "me-qr.com", "qr.codes", "uqr.to",
        "linktr.ee", "forms.gle",
        "goo.gl", "maps.app.goo.gl", "g.co", "g.page", "wa.link",
        "s.shopee.co.id", "tokopedia.link", "s.lazada.co.id",
        # Cloud / dokumen / hosting bersama (BOLEH exact_urls, HARAM threat_hosts)
        "google.com", "sites.google.com", "docs.google.com", "drive.google.com",
        "googleusercontent.com", "appspot.com", "firebaseapp.com", "web.app",
        "blogspot.com", "wordpress.com", "medium.com", "github.io", "gitlab.io",
        "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app",
        "weebly.com", "wixsite.com", "canva.com", "canva.site", "notion.site",
        "adobe.com", "sharepoint.com", "onedrive.live.com", "dropbox.com",
        "dropboxusercontent.com", "mediafire.com", "s3.amazonaws.com",
        "blob.core.windows.net", "campaign-archive.com", "mailchi.mp",
        "sendgrid.net", "duckdns.org", "ngrok-free.app", "trycloudflare.com",
        # Sosial / pesan
        "telegram.me", "t.me", "wa.me", "whatsapp.com", "facebook.com",
        "instagram.com", "tiktok.com", "youtube.com", "youtu.be",
    }
)


class LookupStatus(StrEnum):
    THREAT_EXACT = "THREAT_EXACT"
    THREAT_HOST = "THREAT_HOST"
    OFFICIAL_ALLOWLIST = "OFFICIAL_ALLOWLIST"
    SHARED_HOST = "SHARED_HOST"
    POPULAR_BENIGN = "POPULAR_BENIGN"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class CanonicalURL:
    canonical: str
    scheme: str
    netloc: str
    host: str
    reg_domain: str
    subdomain: str
    domain_label: str
    suffix: str
    path: str
    query: str
    has_userinfo: bool
    is_ip: bool
    is_shared: bool


@dataclass(frozen=True, slots=True)
class LookupResult:
    status: LookupStatus
    detail: str = ""
    tranco_rank: int | None = None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_ip_literal(host: str) -> bool:
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


def is_shared_host(host: str, reg_domain: str, suffix: str = "") -> bool:
    """Cek host, reg_domain, dan suffix (menangani domain di Public Suffix List)."""
    return (
        host in SHARED_HOSTING_DOMAINS
        or reg_domain in SHARED_HOSTING_DOMAINS
        or (bool(suffix) and suffix in SHARED_HOSTING_DOMAINS)
    )


def canonicalize_url(raw_url: str) -> CanonicalURL | None:
    if not raw_url:
        return None
    u = raw_url.strip()
    if len(u) < 4 or len(u) > 2048:
        return None
    if "://" not in u:
        u = "http://" + u
    try:
        parts = urlsplit(u)
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None

    try:
        raw_host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None

    if not raw_host or raw_host == "localhost":
        return None
    host = raw_host[4:] if raw_host.startswith("www.") and len(raw_host) > 4 else raw_host
    ip_flag = is_ip_literal(host)
    if "." not in host and not ip_flag:
        return None

    default_port = 80 if scheme == "http" else 443
    host_fmt = f"[{host}]" if ":" in host else host
    clean_netloc = f"{host_fmt}:{port}" if (port and port != default_port) else host_fmt
    path = parts.path if parts.path else "/"
    canonical = urlunsplit((scheme, clean_netloc, path, parts.query, ""))

    if ip_flag:
        reg_domain, subdomain, domain_label, suffix = host, "", host, ""
    else:
        ext = _EXTRACTOR(host)
        domain_label = ext.domain.lower()
        suffix = ext.suffix.lower()
        subdomain = ext.subdomain.lower()
        reg_domain = f"{domain_label}.{suffix}" if (domain_label and suffix) else host

    return CanonicalURL(
        canonical=canonical,
        scheme=scheme,
        netloc=parts.netloc,
        host=host,
        reg_domain=reg_domain,
        subdomain=subdomain,
        domain_label=domain_label,
        suffix=suffix,
        path=path,
        query=parts.query,
        has_userinfo=("@" in parts.netloc),
        is_ip=ip_flag,
        is_shared=is_shared_host(host, reg_domain, suffix),
    )


class ThreatLookup:
    """Reader read-only SQLite threat_index.db (<0.5 ms per lookup)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve()
        if not self.db_path.exists():
            raise FileNotFoundError(f"threat_index.db tidak ditemukan: {self.db_path}")
        uri = f"{self.db_path.as_uri()}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)

    def close(self) -> None:
        self._conn.close()

    def check(self, parsed: CanonicalURL) -> LookupResult:
        # 1. Exact threat URL selalu menang (termasuk path berbahaya di shared hosting).
        row = self._conn.execute(
            "SELECT source FROM exact_urls WHERE url_hash = ?",
            (sha256_text(parsed.canonical),),
        ).fetchone()
        if row:
            return LookupResult(LookupStatus.THREAT_EXACT, detail=row[0])

        # 2. Shared hosting TIDAK BOLEH mewarisi threat_hosts, allowlist, atau ranking Tranco.
        if parsed.is_shared:
            return LookupResult(LookupStatus.SHARED_HOST, detail=parsed.reg_domain)

        # 3. Allowlist domain resmi Indonesia (aman jika tanpa trik userinfo@).
        if not parsed.has_userinfo:
            row = self._conn.execute(
                "SELECT brand, category FROM allowlist_domains WHERE domain_hash = ?",
                (sha256_text(parsed.reg_domain),),
            ).fetchone()
            if row:
                return LookupResult(
                    LookupStatus.OFFICIAL_ALLOWLIST, detail=f"{row[0]} ({row[1]})"
                )

        # 4. Threat host (non-shared).
        row = self._conn.execute(
            "SELECT source FROM threat_hosts WHERE host_hash = ?",
            (sha256_text(parsed.host),),
        ).fetchone()
        if row:
            return LookupResult(LookupStatus.THREAT_HOST, detail=row[0])

        # 5. Tranco hanya sebagai sinyal populer lemah.
        row = self._conn.execute(
            "SELECT rank FROM tranco_domains WHERE domain_hash = ?",
            (sha256_text(parsed.reg_domain),),
        ).fetchone()
        if row:
            return LookupResult(
                LookupStatus.POPULAR_BENIGN, detail=f"rank={row[0]}", tranco_rank=int(row[0])
            )

        return LookupResult(LookupStatus.UNKNOWN)
