from __future__ import annotations

import re

import numpy as np

from src.rules.threat_lookup import CanonicalURL
from src.rules.url_rules import (
    AMBIGUOUS_BRAND_TOKENS,
    BRAND_TOKENS,
    HIGH_RISK_LURE_TOKENS,
    OFFICIAL_DOMAINS,
    PHRASE_LURES,
    TYPOSQUAT_CORES,
    UNAMBIGUOUS_BRAND_TOKENS,
    _entropy,
    _extract_tokens,
    _fold_leet,
    _levenshtein,
)

_VOWELS = frozenset("aeiou")
_RE_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxyz]+")
_RE_EMBEDDED_TLD_SUB = re.compile(
    r"(?:^|\.)(?:com|net|org|gov|co\.id|go\.id|ac\.id|or\.id|my\.id|biz\.id)(?:\.|$)"
)

# MURNI fitur host/domain/subdomain:
# - TANPA is_suspicious_tld (supaya tidak menembus weak_rule_cap pada UMKM .xyz)
# - TANPA fitur path (karena data Tranco benign hanya root "/", path akan bocor menjadi shortcut)
FEATURE_NAMES: tuple[str, ...] = (
    "domain_label_len",
    "domain_digit_count",
    "domain_digit_ratio",
    "domain_hyphen_count",
    "domain_entropy",
    "domain_vowel_ratio",
    "domain_max_consonant_run",
    "domain_has_alnum_mix",
    "domain_has_digit_sub",
    "is_ip_literal",
    "has_punycode",
    "has_userinfo",
    "is_typosquat_dist1",
    "is_typosquat_dist2",
    "has_unambiguous_brand_dom",
    "has_high_lure_dom",
    "brand_lure_combo_host",
    "has_phrase_lure_host",
    "has_brand_in_subdomain",
    "has_high_lure_in_subdomain",
    "has_embedded_tld_sub",
    "has_embedded_official_sub",
    "subdomain_depth_ge_3",
    "subdomain_digit_heavy",
    "subdomain_high_entropy",
    "num_hyphens_host_excess",
)


def extract_url_features(parsed: CanonicalURL) -> np.ndarray:
    """Ekstrak 26 fitur host/subdomain float32 terurut (identik antara train & serve)."""
    label = parsed.domain_label.lower()
    folded_label = _fold_leet(label)
    label_len = len(label)
    label_alpha = [c for c in label if c.isalpha()]
    label_digits = sum(c.isdigit() for c in label)
    label_hyphens = label.count("-")

    consonant_runs = _RE_CONSONANT_RUN.findall(label)
    max_cons_run = max((len(r) for r in consonant_runs), default=0)
    vowel_ratio = (sum(c in _VOWELS for c in label_alpha) / len(label_alpha)) if label_alpha else 0.0

    has_digit_sub = 0.0
    if folded_label != label and (
        folded_label in BRAND_TOKENS
        or folded_label in TYPOSQUAT_CORES
        or folded_label in HIGH_RISK_LURE_TOKENS
    ):
        has_digit_sub = 1.0

    is_typo_d1 = 0.0
    is_typo_d2 = 0.0
    if not parsed.is_ip and len(folded_label) >= 6:
        for core in TYPOSQUAT_CORES:
            if label == core:
                continue
            if folded_label == core:
                is_typo_d1 = 1.0
                break
            d = _levenshtein(folded_label, core)
            if d == 1:
                is_typo_d1 = 1.0
                break
            if d == 2:
                is_typo_d2 = 1.0

    domain_tokens = _extract_tokens(label)
    sub = parsed.subdomain.lower()
    sub_labels = [p for p in sub.split(".") if p] if sub else []
    sub_tokens = _extract_tokens(sub) if sub else set()
    host_tokens = domain_tokens | sub_tokens

    unamb_brand_dom = 1.0 if (UNAMBIGUOUS_BRAND_TOKENS & domain_tokens) else 0.0
    high_lure_dom = 1.0 if (HIGH_RISK_LURE_TOKENS & domain_tokens) else 0.0
    brand_sub = 1.0 if (BRAND_TOKENS & sub_tokens) else 0.0
    high_lure_sub = 1.0 if (HIGH_RISK_LURE_TOKENS & sub_tokens) else 0.0

    combo_host = 1.0 if (
        (UNAMBIGUOUS_BRAND_TOKENS & host_tokens or AMBIGUOUS_BRAND_TOKENS & host_tokens)
        and (HIGH_RISK_LURE_TOKENS & host_tokens)
    ) else 0.0

    host_lower = parsed.host.lower()
    has_phrase_lure_host = 1.0 if any(p in host_lower for p in PHRASE_LURES) else 0.0
    has_embedded_official_sub = 1.0 if any(dom in sub for dom in OFFICIAL_DOMAINS) else 0.0

    sub_digits = sum(c.isdigit() for c in sub)
    sub_alnum = max(1, sum(c.isalnum() for c in sub))
    sub_digit_heavy = 1.0 if (sub and (sub_digits >= 4 or (sub_digits / sub_alnum) >= 0.4)) else 0.0
    sub_high_ent = 1.0 if any(len(p) >= 10 and _entropy(p) >= 3.65 for p in sub_labels) else 0.0

    values = (
        float(min(63, label_len)),
        float(label_digits),
        float(label_digits / max(1, label_len)),
        float(label_hyphens),
        float(_entropy(label)),
        float(vowel_ratio),
        float(max_cons_run),
        1.0 if (label_digits > 0 and bool(label_alpha)) else 0.0,
        has_digit_sub,
        1.0 if parsed.is_ip else 0.0,
        1.0 if (parsed.host.startswith("xn--") or ".xn--" in parsed.host) else 0.0,
        1.0 if parsed.has_userinfo else 0.0,
        is_typo_d1,
        is_typo_d2,
        unamb_brand_dom,
        high_lure_dom,
        combo_host,
        has_phrase_lure_host,
        brand_sub,
        high_lure_sub,
        1.0 if (sub and _RE_EMBEDDED_TLD_SUB.search(sub)) else 0.0,
        has_embedded_official_sub,
        1.0 if len(sub_labels) >= 3 else 0.0,
        sub_digit_heavy,
        sub_high_ent,
        float(max(0, parsed.host.count("-") - 1)),
    )
    return np.asarray(values, dtype=np.float32)
